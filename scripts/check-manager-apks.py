#!/usr/bin/env python3
"""Exercise the actual kernel manager parser with official APKs and bad inputs."""
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
APK_DIR = Path(sys.argv[1])
source = (ROOT / 'kernel/manager/apk_sign.c').read_text()
parser = source[source.index('static bool read_exact('):source.index('\n#ifdef CONFIG_KSU_DEBUG\n\nint ksu_debug_manager_appid')]
identity = (ROOT / 'kernel/manager/apk_sign.h').read_text()
enum = re.search(r'enum ksu_manager_type \{.*?\};', identity, re.S)[0]
makefile = (ROOT / 'kernel/Makefile').read_text()
cert_size = re.search(r'^KSU_EXPECTED_SIZE := (.*)$', makefile, re.M)[1]
cert_hash = re.search(r'^KSU_EXPECTED_HASH := (.*)$', makefile, re.M)[1]
prelude = r'''
#define _GNU_SOURCE
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>
#include <openssl/sha.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define KERNEL_VERSION(a,b,c) (((a)<<16)|((b)<<8)|(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(4,19,325)
#define SHA256_DIGEST_SIZE 32
#define __offstack(size) = __builtin_alloca(size)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define pr_info(...) ((void)0)
#define pr_err(...) ((void)0)
#define IS_ERR(p) (!(p))
#define PTR_ERR(p) (-errno)
struct file { int fd; };
struct fake_dentry { void *d_inode; };
struct path { struct fake_dentry *dentry; };
static unsigned int opens, hashes;
static bool late_started, late_fault_fired;
static int kern_path(const char *s, int flags, struct path *p) {
    static struct fake_dentry d;
    p->dentry = &d;
    return access(s, R_OK) ? -errno : 0;
}
static bool inode_is_locked(void *p) { return getenv("KSU_TEST_LOCKED") != NULL; }
static void path_put(struct path *p) {}
static struct file *ksu_filp_open_nonotify(const char *s, int flags) {
    struct file *p = malloc(sizeof(*p));
    if (!p) return NULL;
    p->fd = open(s, O_RDONLY);
    if (p->fd < 0) { free(p); return NULL; }
    opens++;
    return p;
}
static ssize_t kernel_read(struct file *fp, void *buf, size_t n, loff_t *pos) {
    if (getenv("KSU_TEST_IO")) return -EIO;
    if (getenv("KSU_TEST_SHORT")) return 0;
    /* Only inject after recognition, in the final local-ZIP-prefix scan. */
    const char *fault = getenv("KSU_TEST_LATE");
    bool header = hashes == 1 && *pos == 0 && n == 30;
    if (header) late_started = true;
    bool filename = late_started && n == sizeof("META-INF/MANIFEST.MF") - 1;
    if (fault && !late_fault_fired &&
        ((header && !strncmp(fault, "header-", 7)) ||
         (filename && !strncmp(fault, "filename-", 9)))) {
        late_fault_fired = true;
        if (strstr(fault, "error")) return -EIO;
        if (strstr(fault, "zero")) return 0;
        if (strstr(fault, "short")) n--;
    }
    ssize_t got = pread(fp->fd, buf, n, *pos);
    if (got > 0) *pos += got;
    return got < 0 ? -errno : got;
}
static loff_t vfs_llseek(struct file *p, loff_t offset, int mode) { return lseek(p->fd, offset, mode); }
static int filp_close(struct file *p, int flags) { close(p->fd); free(p); return 0; }
static int ksu_sha256(const unsigned char *data, unsigned int n, unsigned char *digest) {
    hashes++;
    if (getenv("KSU_TEST_HASH")) return -ENOMEM;
    return SHA256(data, n, digest) ? 0 : -1;
}
static char *bin2hex(char *dst, const void *src, size_t n) {
    const unsigned char *p = src;
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) { dst[2*i] = digits[p[i] >> 4]; dst[2*i+1] = digits[p[i] & 15]; }
    return dst + 2*n;
}
'''
main = r'''
int main(int argc, char **argv) {
    for (int i = 1; i + 1 < argc; i += 2) {
        opens = hashes = 0;
        late_started = late_fault_fired = false;
        int expected = atoi(argv[i]);
        u8 index = 254;
        int status = is_manager_apk(argv[i+1], &index);
        int got = status > 0 ? index : (status < 0 ? status - 1000 : -1);
        if (got != expected || (expected >= 0 && (opens != 1 || hashes != 1))) {
            fprintf(stderr, "%s: expected %d, got %d, opens=%u hashes=%u\n", argv[i+1], expected, got, opens, hashes);
            return 1;
        }
        if (getenv("KSU_TEST_LATE") &&
            (!late_fault_fired || opens != 1 || hashes != 1 || status != -EIO || index != 254)) {
            fprintf(stderr, "late phase not rejected cleanly: fired=%d opens=%u hashes=%u status=%d index=%u\n",
                    late_fault_fired, opens, hashes, status, index);
            return 1;
        }
    }
    return 0;
}
'''

def blocks(data):
    eocd = data.rfind(b'PK\x05\x06')
    cd = struct.unpack_from('<I', data, eocd + 16)[0]
    size = struct.unpack_from('<Q', data, cd - 24)[0]
    begin = cd - size - 8
    at = begin + 8
    pairs = []
    while at < cd - 24:
        length, kind = struct.unpack_from('<QI', data, at)
        pairs.append((kind, data[at+12:at+8+length]))
        at += 8 + length
    return begin, cd, eocd, pairs

def rebuild(data, pairs):
    begin, cd, eocd, _ = blocks(data)
    contents = b''.join(struct.pack('<QI', len(val) + 4, kind) + val for kind, val in pairs)
    size = len(contents) + 24
    signing = struct.pack('<Q', size) + contents + struct.pack('<Q', size) + b'APK Sig Block 42'
    result = bytearray(data[:begin] + signing + data[cd:])
    delta = len(result) - len(data)
    struct.pack_into('<I', result, eocd + delta + 16, cd + delta)
    return result

with tempfile.TemporaryDirectory(prefix='manager-apks-', dir=os.environ.get('TMPDIR', '/tmp/opencode')) as temporary:
    temp = Path(temporary)
    program = prelude + '\n' + enum + '\n'
    identity = (ROOT / 'kernel/manager/manager_identity.h').read_text()
    program += '\n'.join(line for line in identity.splitlines() if line.startswith('#define KSU_SIGNATURE_INDEX_')) + '\n'
    program += 'static bool ksu_match_dynamic_manager(unsigned int size, const char *hash, u8 *index) { if (!getenv("KSU_TEST_DYNAMIC")) return false; if (index) *index = KSU_SIGNATURE_INDEX_DYNAMIC_MANAGER; return true; }\n'
    for suffix in ['BAKASU', 'KSUN', 'KAZESU']:
        size = re.search(r'^KSU_EXPECTED_SIZE_' + suffix + r' := (.*)$', makefile, re.M)[1]
        digest = re.search(r'^KSU_EXPECTED_HASH_' + suffix + r' := (.*)$', makefile, re.M)[1]
        program += f'#define EXPECTED_SIZE_{suffix} {size}\n#define EXPECTED_HASH_{suffix} "{digest}"\n'
    program += f'#define EXPECTED_SIZE {cert_size}\n#define EXPECTED_HASH "{cert_hash}"\n'
    # Exercise the actual tri-state entrypoint, not just a harness translation.
    start = source.index('int is_manager_apk(')
    entrypoint = source[start:source.index('\n}\n', start) + 3]
    (temp / 'parser.c').write_text(program + parser + entrypoint + main)
    subprocess.run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
                    '-fno-omit-frame-pointer', str(temp / 'parser.c'), '-lcrypto', '-o', str(temp / 'parser')], check=True)
    cases = []
    for name, expected in [('KernelSU_v*.apk', 1), ('KernelSU_Next_v*.apk', 2), ('BakaSU_*.apk', 0),
                           ('KazeSU_*.apk', 3)]:
        files = sorted(APK_DIR.glob(name))
        assert files, name
        cases.extend((path.name, expected, path) for path in files)
    data = next(APK_DIR.glob('BakaSU_*.apk')).read_bytes()
    begin, cd, eocd, pairs = blocks(data)
    v2 = pairs[0][1]
    mutations = {
        'empty': b'', 'short-header': b'PK\x03\x04', 'truncated-eocd': data[:-1],
        'missing-v2': rebuild(data, pairs[1:]),
        'duplicate-v2': rebuild(data, [pairs[0], pairs[0], *pairs[1:]]),
        'unknown-block': rebuild(data, [(0x12345678, b'x'), *pairs]),
        'v3-block': rebuild(data, [(0xf05368c0, b'x'), *pairs]),
    }
    changed = bytearray(v2)
    # A second signer must not be silently ignored.
    signer_len = struct.unpack_from('<I', changed)[0]
    changed += b'\0\0\0\0'
    struct.pack_into('<I', changed, 0, signer_len + 4)
    mutations['multiple-signers'] = rebuild(data, [(pairs[0][0], changed), *pairs[1:]])
    for label, offset, payload in [
        ('bad-header-size', begin, b'\xff'*8),
        ('short-pair', begin+8, struct.pack('<Q', 3)),
        ('huge-pair', begin+8, b'\xff'*8),
        ('truncated-signers', begin+20, b'\xff'*4),
        ('bad-block-magic', cd-1, b'x'),
        ('zip64-locator', eocd-20, b'PK\x06\x07'),
    ]:
        changed = bytearray(data); changed[offset:offset+len(payload)] = payload
        mutations[label] = changed
    # Change one byte of the trusted certificate, keeping all lengths valid.
    changed = bytearray(v2)
    signed = 12
    digests_len = struct.unpack_from('<I', changed, signed)[0]
    certificate = signed + 4 + digests_len + 8
    changed[certificate + 20] ^= 1
    mutations['unknown-certificate'] = rebuild(data, [(pairs[0][0], changed), *pairs[1:]])
    kaze_data = next(APK_DIR.glob('KazeSU_*.apk')).read_bytes()
    _, _, _, kaze_pairs = blocks(kaze_data)
    kaze_v2_index = next(i for i, (kind, _) in enumerate(kaze_pairs) if kind == 0x7109871a)
    kind, value = kaze_pairs[kaze_v2_index]
    changed = bytearray(value)
    digests_len = struct.unpack_from('<I', changed, 12)[0]
    certificate = 12 + 4 + digests_len + 8
    changed[certificate + 20] ^= 1
    kaze_pairs[kaze_v2_index] = (kind, changed)
    mutations['kazesu-unknown-certificate'] = rebuild(kaze_data, kaze_pairs)
    for name, contents in mutations.items():
        path = temp / (name + '.apk'); path.write_bytes(contents)
        cases.append((name, -1, path))
    subprocess.run([str(temp / 'parser'), *(arg for _, expected, path in cases for arg in [str(expected), str(path)])], check=True, timeout=30)
    dynamic_env = dict(os.environ, KSU_TEST_DYNAMIC='1')
    subprocess.run([str(temp / 'parser'), '255', str(temp / 'unknown-certificate.apk')],
                   env=dynamic_env, check=True, timeout=30)
    for variable, expected in [('KSU_TEST_IO', -1005), ('KSU_TEST_SHORT', -1005),
                               ('KSU_TEST_HASH', -1012), ('KSU_TEST_LOCKED', -1011)]:
        subprocess.run([str(temp / 'parser'), str(expected), str(next(APK_DIR.glob('BakaSU_*.apk')))],
                       env=dict(os.environ, **{variable: '1'}), check=True, timeout=30)
    subprocess.run([str(temp / 'parser'), '-1002', str(temp / 'missing.apk')], check=True, timeout=30)
    late_cases = [phase + '-' + result for phase in ['header', 'filename']
                  for result in ['zero', 'short', 'error']]
    for case in late_cases:
        subprocess.run([str(temp / 'parser'), '-1005', str(next(APK_DIR.glob('KernelSU_v*.apk')))],
                       env=dict(os.environ, KSU_TEST_LATE=case), check=True, timeout=30)
    print(json.dumps({'passed': True, 'cases': [{'name': name, 'expected_manager': expected} for name, expected, _ in cases],
                      'sanitizers': ['address', 'undefined'], 'official_apk_single_open_and_hash': True,
                      'late_phase_actual_entrypoint_cases': late_cases,
                      'transient_errors': ['EIO', 'short-read EIO', 'ENOMEM', 'EAGAIN', 'ENOENT']}, indent=2))
