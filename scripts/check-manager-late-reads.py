#!/usr/bin/env python3
"""ASan/UBSan tests for the actual late ZIP-prefix reader; no crypto calls.

The full recognition/caller fault tests are in check-manager-apks.py. Use
--source to test a retained pre-fix apk_sign.c as a negative control.
"""
import argparse
from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--source', type=Path, default=ROOT / 'kernel/manager/apk_sign.c')
parser.add_argument('--output', type=Path)
args = parser.parse_args()
out = args.output or Path(tempfile.mkdtemp(prefix='manager-late-reads-', dir='/tmp/opencode'))
out.mkdir(parents=True, exist_ok=True)
source = args.source.read_text()
start = source.index('static bool read_exact(')
read_exact = source[start:source.index('\n}\n', start) + 3]
start = source.index('struct zip_entry_header {')
helper = source[start:source.index('static bool check_v2_signature(', start)]
# The pre-fix helper has no bound parameter; retain its body unchanged.
call = 'has_v1_signature_file(f, end, error)' if 'loff_t prefix_end' in helper else 'has_v1_signature_file(f, error)'
prelude = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
typedef uint64_t u64;
struct file {
    const unsigned char *data;
    size_t available, target;
    int fault, reads;
};
/* 1=zero, 2=positive short, 3=EIO, 4=EAGAIN; only at the selected offset. */
static ssize_t kernel_read(struct file *f, void *buf, size_t n, loff_t *pos) {
    f->reads++;
    if (f->fault && *pos == f->target) {
        if (f->fault == 1) return 0;
        if (f->fault == 3) return -EIO;
        if (f->fault == 4) return -EAGAIN;
        n--;
    }
    if (*pos < 0 || (size_t)*pos > f->available) return -EIO;
    if (n > f->available - *pos) n = f->available - *pos;
    memcpy(buf, f->data + *pos, n);
    *pos += n;
    return n;
}
'''
main = r'''
static int cases;
static void expect(const char *label, struct file f, loff_t end, bool found, int error, int reads) {
    int actual_error = 0;
    bool actual = probe(&f, end, &actual_error);
    if (actual != found || actual_error != error || f.reads != reads) {
        fprintf(stderr, "%s: found=%d/%d error=%d/%d reads=%d/%d\n",
                label, actual, found, actual_error, error, f.reads, reads);
    }
    assert(actual == found && actual_error == error && f.reads == reads);
    cases++;
}
int main(void) {
    unsigned char bytes[128] = {0};
    struct zip_entry_header h = {.signature=0x04034b50, .file_name_length=20};
    memcpy(bytes, &h, sizeof(h));
    memset(bytes + sizeof(h), 'x', 20);
    struct file f = {.data=bytes, .available=50};
    for (int fault=1; fault<=4; fault++) {
        f.fault=fault;f.target=0;
        expect("header fault", f, 50, false, fault==4?-EAGAIN:-EIO, 1);
        f.target=30;
        expect("filename fault", f, 50, false, fault==4?-EAGAIN:-EIO, 2);
    }
    f.fault=0;
    expect("complete prefix", f, 50, false, 0, 2);
    f.available=sizeof(bytes);
    expect("known prefix ends before remaining container", f, 50, false, 0, 2);
    expect("exact empty prefix", f, 0, false, 0, 0);
    expect("bounded partial header", f, 29, false, -EIO, 0);
    expect("bounded partial filename", f, 49, false, -EIO, 1);
    f.available=0;
    expect("file truncated to zero after earlier scan", f, 50, false, -EIO, 1);
    f.available=29;
    expect("file truncated inside header", f, 50, false, -EIO, 1);
    f.available=49;
    expect("file truncated inside filename", f, 50, false, -EIO, 2);
    f.available=50;
    memcpy(bytes + 30, "META-INF/MANIFEST.MF", 20);
    expect("manifest still detected", f, 50, true, 0, 2);
    memset(bytes + 30, 'x', 20);
    memcpy(bytes + 50, bytes, 50);f.available=100;f.target=50;f.fault=2;
    expect("second header short", f, 100, false, -EIO, 3);
    f.target=80;
    expect("second filename short", f, 100, false, -EIO, 4);
    f.fault=0;f.available=38;
    h.file_name_length=1;h.extra_field_length=2;h.compressed_size=5;
    memcpy(bytes, &h, sizeof(h));
    expect("skip fields end at known bound", f, 38, false, 0, 1);
    expect("skip crosses known bound", f, 37, false, -EIO, 1);
    memset(bytes, 0, sizeof(h));
    expect("complete non-local-header end", f, 30, false, 0, 1);
    printf("PASS actual late ZIP-prefix helper: %d bounds/EOF/short/error/filename cases; no crypto calls\n", cases);
    return 0;
}
'''
program = prelude + read_exact + helper
program += f'static bool probe(struct file *f, loff_t end, int *error) {{return {call};}}\n'
(out / 'late-helper.c').write_text(program + main)
command = [os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-g',
           '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
           '-fno-omit-frame-pointer', str(out / 'late-helper.c'), '-o', str(out / 'late-helper')]
for name, command in [('compile', command), ('run', [str(out / 'late-helper')])]:
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    (out / (name + '.log')).write_text(result.stdout + f'\nexit={result.returncode}\n')
    print(result.stdout, end='')
    if result.returncode:
        raise SystemExit(result.returncode)
print('Artifacts:', out)
