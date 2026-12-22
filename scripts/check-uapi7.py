#!/usr/bin/env python3
"""Targeted ABI/security regressions, actual C bodies with single-thread shims.

No kernel, Android build or device access. All artifacts go to /tmp/opencode.
Pass --output DIR to retain them, otherwise a new temporary directory is used.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
args = argparse.ArgumentParser(description=__doc__)
args.add_argument('--output', type=Path)
opts = args.parse_args()
OUT = opts.output or Path(tempfile.mkdtemp(prefix='uapi7-', dir='/tmp/opencode'))
OUT.mkdir(parents=True, exist_ok=True)

def read(path):
    return (ROOT / path).read_text()

def body(source, name):
    match = re.search(r'^(?:static )?[^\n;{}]+\b' + name + r'\([^;]*?\)\n\{', source, re.M)
    assert match, name
    at, depth = match.end(), 1
    while depth:
        depth += (source[at] == '{') - (source[at] == '}')
        at += 1
    return source[match.start():at] + '\n'

def noincludes(source):
    return re.sub(r'^#include .*\n', '', source, flags=re.M)

def run(command, name):
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90)
    (OUT / (name + '.log')).write_text(result.stdout)
    if result.returncode:
        raise RuntimeError(f'{name}: {result.returncode}\n{result.stdout}')
    return result.stdout

def host(name, source):
    path = OUT / (name + '.c')
    path.write_text(source)
    run([os.environ.get('CC', 'cc'), '-std=gnu11', '-O1', '-g', '-fsanitize=address,undefined',
         '-fno-omit-frame-pointer', '-I' + str(ROOT), str(path), '-o', str(OUT / name)], name + '-compile')
    print(run([str(OUT / name)], name), end='')

PRELUDE = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/epoll.h>
#include "kernel/include/uapi/supercall.h"
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
#define __user
#define __init
#define __exit
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define smp_wmb() ((void)0)
#define min_t(t,a,b) ((t)(a)<(t)(b)?(t)(a):(t)(b))
#define GFP_KERNEL 0
#define U16_MAX 65535
#define THIS_MODULE NULL
#define pr_warn_ratelimited(...) ((void)0)
#define pr_info_ratelimited(...) ((void)0)
#define pr_info(...) ((void)0)
#define pr_err(...) ((void)0)
struct mutex {int held;};
#define DEFINE_MUTEX(x) struct mutex x
static void mutex_init(struct mutex*m){m->held=0;}
static void mutex_lock(struct mutex*m){assert(!m->held);m->held=1;}
static void mutex_unlock(struct mutex*m){assert(m->held);m->held=0;}
static bool mutex_trylock(struct mutex*m){if(m->held)return false;m->held=1;return true;}
static int mutex_lock_interruptible(struct mutex*m){mutex_lock(m);return 0;}
#define lockdep_assert_held(m) assert((m)->held)
typedef struct {u64 value;} atomic64_t;
#define ATOMIC64_INIT(v) {v}
static u64 atomic64_read(atomic64_t*a){return a->value;}
static void atomic64_set(atomic64_t*a,u64 v){a->value=v;}
static void atomic64_inc(atomic64_t*a){a->value++;}
#define DECLARE_WAIT_QUEUE_HEAD(x) int x
#define wake_up_interruptible_poll(a,b) ((void)0)
#define wait_event_interruptible(a,b) (-EINTR)
typedef unsigned int __poll_t; typedef void poll_table;
struct inode {int unused;};
struct file {void*private_data;int f_flags;};
struct file_operations {void*owner;ssize_t(*read)(struct file*,char*,size_t,loff_t*);__poll_t(*poll)(struct file*,poll_table*);int(*release)(struct inode*,struct file*);};
#define poll_wait(a,b,c) ((void)0)
static int live_allocations,fail_allocation,fail_copy,change_during_copy;
static size_t last_capacity;
static void*host_alloc(size_t n){if(fail_allocation)return NULL;void*p=calloc(1,n);if(p)live_allocations++;return p;}
#define kzalloc(n,f) host_alloc(n)
static void*kvmalloc_array(size_t n,size_t s,int flags){last_capacity=n;return host_alloc(n*s);}
static void kfree(void*p){if(p){live_allocations--;free(p);}}
#define kvfree(p) kfree(p)
void ksu_uid_policy_changed(void);
extern struct mutex ksu_uid_policy_mutex;
static int copy_from_user(void*d,const void*s,size_t n){if(fail_copy||!s||!d)return 1;memcpy(d,s,n);return 0;}
static int copy_to_user(void*d,const void*s,size_t n){if(fail_copy||!s||!d)return 1;memcpy(d,s,n);if(change_during_copy){change_during_copy=0;mutex_lock(&ksu_uid_policy_mutex);ksu_uid_policy_changed();mutex_unlock(&ksu_uid_policy_mutex);}return 0;}
#define u64_to_user_ptr(v) ((void*)(uintptr_t)(v))
static struct file installed;static int fd_error;
static int anon_inode_getfd(const char*n,const struct file_operations*f,void*p,int flags){if(fd_error)return fd_error;installed=(struct file){p,flags};return 42;}
static u32 caller_uid=12345;
struct uid_wrapper {u32 val;};
static struct uid_wrapper current_uid(void){return(struct uid_wrapper){caller_uid};}
static int strscpy(char*d,const char*s,size_t n){size_t l=strlen(s);if(n){size_t c=l<n?l:n-1;memcpy(d,s,c);d[c]=0;}return l<n?(int)l:-E2BIG;}
'''

dispatch = read('kernel/supercall/dispatch.c')
allow = read('kernel/policy/allowlist.c')
source = PRELUDE + read('kernel/manager/manager_identity.h')
source += 'int ksu_get_uid_policy_snapshot(struct ksu_get_uid_policy_snapshot_cmd*,struct ksu_uid_policy*);\n'
source += noincludes(read('kernel/policy/uid_policy.c'))
source += noincludes(read('kernel/manager/manager.c'))
source += 'static DEFINE_MUTEX(throne_tracker_mutex);\n#define TRACK_THRONE_FORCE_SYNCHRONOUS 4\nstatic int scans;static unsigned int scan_flags;static void track_throne(unsigned int f){scans++;scan_flags=f;}\n'
source += noincludes(read('kernel/feature/dynamic_manager.c'))
source += body(read('kernel/manager/throne_tracker.c'), 'is_supported_manager_package')
source += body(read('kernel/manager/throne_tracker.c'), 'manager_package_matches_signature')
source += 'static bool allow_shell;static struct non_root_profile default_non_root_profile={true};\n'
source += allow[allow.index('static inline bool forbid_system_uid'):allow.index('static bool profile_valid')]
source += '''
struct perm_data {struct app_profile profile;};
static struct perm_data profiles[16];static int profile_count;
#define KSU_APP_PROFILE_PRESERVE_UID 9999
#define hash_for_each(table,bucket,p,list) for(int it=0;it<profile_count&&((p)=&profiles[it],1);it++)
'''
source += body(allow, 'ksu_get_uid_policy_snapshot')
source += '''
static bool grant_current;static int real_sid,load_perm;
static int current_sid(void){return real_sid;}
#define SECINITSID_SECURITY 1
#define SECCLASS_SECURITY 2
#define SECURITY__LOAD_POLICY 4
static int ksu_avc_has_perm_compat(int sid,int a,int b,int c,void*d){return sid==9&&load_perm?0:-EACCES;}
static bool ksu_is_allow_uid_for_current(uid_t uid){return grant_current;}
'''
source += read('kernel/supercall/perm.c')
source += '''
struct mount_entry {char*umountable;unsigned int flags;};
static struct mount_entry mount_entries[2];static int mount_count,mount_list_lock;
static bool compat;
#define CONFIG_COMPAT 1
#define in_compat_syscall() (compat)
#define down_read(p) ((void)0)
#define up_read(p) ((void)0)
#define list_for_each_entry(p,head,member) for(int mi=0;mi<mount_count&&((p)=&mount_entries[mi],1);mi++)
'''
source += body(dispatch, 'ksu_umount_list_getsize') + body(dispatch, 'ksu_umount_list_getlist')
source += 'static int ksu_copy_to_user(void*d,const void*s,size_t n,const char*name){return copy_to_user(d,s,n)?-EFAULT:0;}\n'
source += body(dispatch, 'do_dynamic_manager')
table = dispatch[dispatch.index('static const struct ksu_ioctl_cmd_map ksu_ioctl_handlers[]'):dispatch.index('\nlong ksu_supercall_handle_ioctl')]
real = {'ksu_uid_policy_get_snapshot', 'ksu_uid_policy_get_event_fd', 'do_dynamic_manager'}
for handler in sorted(set(re.findall(r'\.handler = (\w+)', table)) - real - {'NULL'}):
    source += f'static int {handler}(void*p){{return 73;}}\n'
source += '''
struct ksu_ioctl_cmd_map {unsigned int cmd;const char*name;int(*handler)(void*);bool(*perm_check)(void);bool allow_su_session;};
static bool session;static bool ksu_is_su_session_fd(const struct file*f){return session;}
'''
source += table + body(dispatch, 'ksu_supercall_handle_ioctl')
source += r'''
static void bump(void){mutex_lock(&ksu_uid_policy_mutex);ksu_uid_policy_changed();mutex_unlock(&ksu_uid_policy_mutex);}
static void test_events(void){
 struct ksu_get_uid_policy_event_fd_cmd c={0};struct ksu_uid_policy_event e;
 assert(ksu_uid_policy_get_event_fd(&c)==42);assert(installed.f_flags&O_CLOEXEC);
 assert(uid_policy_poll(&installed,NULL)&EPOLLIN);
 assert(uid_policy_read(&installed,(void*)&e,0,NULL)==0);assert(uid_policy_read(&installed,(void*)&e,7,NULL)==-EINVAL);
 assert(uid_policy_read(&installed,(void*)&e,8,NULL)==8);installed.f_flags|=O_NONBLOCK;
 assert(!uid_policy_poll(&installed,NULL));assert(uid_policy_read(&installed,(void*)&e,8,NULL)==-EAGAIN);
 bump();fail_copy=1;assert(uid_policy_read(&installed,(void*)&e,8,NULL)==-EFAULT);fail_copy=0;
 assert(uid_policy_poll(&installed,NULL)&EPOLLIN);change_during_copy=1;
 assert(uid_policy_read(&installed,(void*)&e,8,NULL)==8);assert(uid_policy_poll(&installed,NULL)&EPOLLIN);
 assert(uid_policy_read(&installed,(void*)&e,8,NULL)==8);assert(!uid_policy_poll(&installed,NULL));
 struct uid_policy_reader*r=installed.private_data;mutex_lock(&r->read_mutex);
 assert(uid_policy_read(&installed,(void*)&e,8,NULL)==-EAGAIN);mutex_unlock(&r->read_mutex);
 assert(!uid_policy_release(NULL,&installed));assert(!live_allocations);
 c.generation=ksu_uid_policy_generation()+1;assert(ksu_uid_policy_get_event_fd(&c)==-EINVAL);
 c.generation=0;c.reserved=1;assert(ksu_uid_policy_get_event_fd(&c)==-EINVAL);c.reserved=0;c.flags=1;
 assert(ksu_uid_policy_get_event_fd(&c)==-EINVAL);c.flags=0;fail_allocation=1;
 assert(ksu_uid_policy_get_event_fd(&c)==-ENOMEM);fail_allocation=0;fd_error=-EMFILE;
 assert(ksu_uid_policy_get_event_fd(&c)==-EMFILE);fd_error=0;assert(!live_allocations);
 puts("PASS event cursors/nonblocking/short/EFAULT/racing-change/fd-errors/release");
}
static void test_managers(void){
 assert(ksu_add_manager_with_signature(10001,1,1));assert(!ksu_add_manager_with_signature(110001,1,1));
 assert(ksu_add_manager_with_signature(10002,2,2));assert(is_uid_manager(110002));
 struct {struct ksu_get_managers_cmd c;struct ksu_manager_entry e[8];u32 canary;} b={.c.count=8,.canary=0xdeadbeef};
 assert(!ksu_handle_get_managers_cmd(&b.c,&b.c));assert(b.c.total_count==2&&b.c.count==2);assert(b.canary==0xdeadbeef);
 b.c.count=1;assert(!ksu_handle_get_managers_cmd(&b.c,&b.c));assert(b.c.count==1&&b.c.total_count==2);
 b.c.count=0;assert(!ksu_handle_get_managers_cmd(&b.c,&b.c));assert(!b.c.count&&b.c.total_count==2);
 ksu_pending_reset();ksu_pending_add(10002,2,2);ksu_commit_pending();assert(!is_uid_manager(10001));
 b.c.count=8;assert(!ksu_handle_get_managers_cmd(&b.c,&b.c));assert(b.c.count==1&&b.c.total_count==1);
 ksu_pending_reset();ksu_commit_pending();assert(!ksu_manager_count);assert(ksu_get_manager_appid()==(uid_t)-1);
 for(int i=0;i<8;i++)assert(ksu_add_manager_with_signature(10001+i,1,1));assert(!ksu_add_manager(10009,1));
 ksu_unregister_all_manager();puts("PASS manager actual-count/truncation/probe/removal/empty/max-slots/multiuser");
}
static void test_dynamic(void){
 struct ksu_dynamic_manager_cmd c={.operation=1};assert(ksu_handle_dynamic_manager(&c)==-ENODATA);
 c.operation=0;c.size=255;memset(c.hash,'a',64);assert(ksu_handle_dynamic_manager(&c)==-EINVAL);
 c.size=4097;assert(ksu_handle_dynamic_manager(&c)==-EINVAL);c.size=768;c.hash[63]='A';
 assert(ksu_handle_dynamic_manager(&c)==-EINVAL);c.hash[63]='a';c.operation=3;
 assert(!ksu_handle_dynamic_manager(&c));assert(scans==1&&scan_flags==4);
 assert(!is_supported_manager_package("example.custom.manager"));assert(is_supported_manager_package("com.resukisu.resukisu"));
 assert(is_supported_manager_package("com.resukisu.resukisu.dev"));
 /* Baka35341 keeps its applicationId; its org.bakasu JNI namespace is not one. */
  assert(!is_supported_manager_package("org.bakasu.bakasu"));
  assert(!is_supported_manager_package("com.resukisu.resukisu.evil"));
  assert(is_supported_manager_package("com.kazesu.manager"));
  assert(!is_supported_manager_package("com.kazesu.manager.dev"));
  assert(!is_supported_manager_package("com.kazesu.manager.evil"));
  for(int i=0;i<256;i++)assert(manager_package_matches_signature("com.kazesu.manager",i)==(i==KSU_SIGNATURE_INDEX_KAZESU));
  assert(!manager_package_matches_signature("me.weishu.kernelsu",KSU_SIGNATURE_INDEX_KAZESU));
  assert(!manager_package_matches_signature("com.resukisu.resukisu",KSU_SIGNATURE_INDEX_KAZESU));
  assert(!manager_package_matches_signature("com.rifsxd.ksunext",KSU_SIGNATURE_INDEX_KAZESU));
 char digest[65];memset(digest,'a',64);digest[64]=0;u8 index=0;
 assert(ksu_match_dynamic_manager(768,digest,&index)&&index==255);assert(!ksu_match_dynamic_manager(769,digest,&index));
 ksu_add_manager_with_signature(10001,1,1);ksu_add_manager_with_signature(10002,0,255);
 c.operation=1;assert(!ksu_handle_dynamic_manager(&c));c.operation=2;assert(!ksu_handle_dynamic_manager(&c));
 assert(!is_uid_manager(10002)&&is_uid_manager(10001));c.operation=99;assert(ksu_handle_dynamic_manager(&c)==-EINVAL);
 ksu_unregister_all_manager();puts("PASS dynamic validation/revocation; package restrictions unchanged");
}
static void test_snapshot(void){
 struct ksu_uid_policy entries[16];memset(entries,0x55,sizeof(entries));
 profiles[0].profile=(struct app_profile){.curr_uid=10001,.allow_su=true};
 profiles[1].profile=(struct app_profile){.curr_uid=10002};profiles[2].profile=(struct app_profile){.curr_uid=9999};profile_count=3;
 struct ksu_get_uid_policy_snapshot_cmd c={.entries=(uintptr_t)entries};
 assert(ksu_uid_policy_get_snapshot(&c)==-ENOSPC);assert(c.count==2&&c.manager_appid==(u32)-1);
 c.capacity=1;assert(ksu_uid_policy_get_snapshot(&c)==-ENOSPC);assert(entries[0].uid==0x55555555);
 c.capacity=2;assert(!ksu_uid_policy_get_snapshot(&c));assert(entries[0].allow_su&&!entries[0].umount_modules&&!entries[0].reserved);
 ksu_add_manager_with_signature(10002,1,1);assert(!ksu_uid_policy_get_snapshot(&c));assert(entries[1].allow_su&&!entries[1].umount_modules);
 c.capacity=UINT32_MAX;assert(!ksu_uid_policy_get_snapshot(&c));assert(last_capacity==U16_MAX);
 c.reserved[0]=1;assert(ksu_uid_policy_get_snapshot(&c)==-EINVAL);c.reserved[0]=0;
 fail_allocation=1;assert(ksu_uid_policy_get_snapshot(&c)==-ENOMEM);fail_allocation=0;
 c.entries=0;assert(ksu_uid_policy_get_snapshot(&c)==-EFAULT);assert(!live_allocations);
 assert(!uid_policy_allow_su(0,NULL));ksu_unregister_all_manager();profile_count=0;c.capacity=0;
 assert(!ksu_uid_policy_get_snapshot(&c));assert(!c.count);puts("PASS snapshot bounds/reserved/ENOSPC-no-partials/default/manager-policy");
}
static void test_dispatch(void){
 struct file f={0};caller_uid=12345;unsigned commands[]={KSU_IOCTL_GET_UID_POLICY_SNAPSHOT,KSU_IOCTL_GET_UID_POLICY_EVENT_FD,KSU_IOCTL_DYNAMIC_MANAGER,KSU_IOCTL_GET_MANAGERS,KSU_IOCTL_GET_KERNEL_PATCH_IMPLEMENT,KSU_IOCTL_CHECK_FASTBOOTD,KSU_IOCTL_ADD_TRY_UMOUNT};
 for(int i=0;i<7;i++)assert(ksu_supercall_handle_ioctl(&f,commands[i],NULL)==-EPERM);
 session=true;for(int i=0;i<7;i++)assert(ksu_supercall_handle_ioctl(&f,commands[i],NULL)==-EPERM);session=false;
  assert(ksu_supercall_handle_ioctl(&f,KSU_IOCTL_GET_UID_POLICY_SNAPSHOT^0x10000,NULL)==-ENOTTY);
  assert(ksu_supercall_handle_ioctl(&f,_IOR('K',23,u8),NULL)==-ENOTTY);
  assert(ksu_supercall_handle_ioctl(&f,_IOW('K',24,u8),NULL)==-ENOTTY);
 assert(ksu_supercall_handle_ioctl(&f,_IOR('K',29,char[64]),NULL)==-ENOTTY);
 ksu_add_manager_with_signature(caller_uid,1,1);
 assert(ksu_supercall_handle_ioctl(&f,KSU_IOCTL_GET_UID_POLICY_SNAPSHOT,NULL)==-EFAULT);
 assert(ksu_supercall_handle_ioctl(&f,KSU_IOCTL_DYNAMIC_MANAGER,NULL)==-EFAULT);
 assert(ksu_supercall_handle_ioctl(&f,KSU_IOCTL_CHECK_FASTBOOTD,NULL)==-EPERM);
  caller_uid=0;assert(ksu_supercall_handle_ioctl(&f,KSU_IOCTL_CHECK_FASTBOOTD,NULL)==73);
  assert(ksu_supercall_handle_ioctl(&f,_IOR('K',23,u8),NULL)==-ENOTTY);
  assert(ksu_supercall_handle_ioctl(&f,_IOW('K',24,u8),NULL)==-ENOTTY);
 real_sid=0;load_perm=1;assert(!require_load_policy_perm());real_sid=9;assert(require_load_policy_perm());load_perm=0;assert(!require_load_policy_perm());
 ksu_unregister_all_manager();puts("PASS actual dispatcher negative permissions/session/exact-command/real-AVC predicate");
}
static void test_mount(void){
 mount_entries[0]=(struct mount_entry){"/a",2};mount_count=1;
 struct {u32 size,canary;} response={0,0xdeadbeef};
 struct ksu_add_try_umount_cmd c={.arg=(uintptr_t)&response};compat=true;
 assert(!ksu_umount_list_getsize(&c,true));assert(response.size==3&&response.canary==0xdeadbeef);
 assert(!ksu_umount_list_getsize(&c,false));assert(response.size==7&&response.canary==0xdeadbeef);
 compat=false;size_t size=0;c.arg=(uintptr_t)&size;assert(!ksu_umount_list_getsize(&c,false));assert(size==7);
 for(int i=0;i<2;i++){compat=i;c.arg=(uintptr_t)&response;assert(ksu_umount_list_getlist(&c,true)==-EOPNOTSUPP);assert(ksu_umount_list_getlist(&c,false)==-EOPNOTSUPP);assert(response.canary==0xdeadbeef);}
 c.arg=0;assert(ksu_umount_list_getsize(&c,true)==-EFAULT);
 puts("PASS native/compat size canaries; unbounded old/new fetch rejects without copying");
}
int main(void){test_events();test_managers();test_dynamic();test_snapshot();test_dispatch();test_mount();assert(!live_allocations);return 0;}
'''
host('functional', source)

# Configured hook metadata is tested separately to avoid stubbed handlers.
for defines, expected in [([], 'Manual'), (['CONFIG_KSU_TAMPER_SYSCALL_TABLE'], 'Syscall table'),
                          (['CONFIG_KSU_HACK_ARM64_BRANCH_LINK'], 'ARM64 branch'),
                          (['CONFIG_HAVE_SYSCALL_TRACEPOINTS'], 'Manual')]:
    name = 'hook-' + expected.replace(' ', '-') + ('-trace-capable' if defines == ['CONFIG_HAVE_SYSCALL_TRACEPOINTS'] else '')
    text = '#include <string.h>\n#include <assert.h>\n#include <stdbool.h>\n#include <stdio.h>\n#include "kernel/include/uapi/supercall.h"\n#define __user\n'
    text += ''.join('#define ' + d + ' 1\n' for d in defines)
    text += 'static void strscpy(char*d,const char*s,size_t n){snprintf(d,n,"%s",s);}\n'
    text += 'static int ksu_copy_to_user(void*d,const void*s,size_t n,const char*name){memcpy(d,s,n);return 0;}\n'
    text += 'static const char*ksu_get_manager_version_tag(void){return "v3.4.2";}\n'
    for function in ['ksu_hook_type', 'do_get_hook_mode', 'do_get_hook_type', 'do_get_version_tag']:
        text += body(dispatch, function)
    text += f'''int main(void){{
        struct ksu_get_hook_mode_cmd mode;struct ksu_hook_type_cmd type;struct ksu_get_version_tag_cmd tag;
        assert(!do_get_hook_mode(&mode)&&!do_get_hook_type(&type)&&!do_get_version_tag(&tag));
        assert(!strcmp(mode.mode,"{expected}")&&!strcmp(type.hook_type,"{expected}"));
        assert(!strcmp(tag.tag,"v3.4.2"));
    }}\n'''
    host(name, text)
assert 'KSU_GET_INFO_FLAG_HOOK_READY;' not in dispatch
assert 'strscpy(cmd.tag, ksu_get_manager_version_tag()' in dispatch

# Compiler-derived ABI values for actual kernel/public headers; no target link.
abi_results = {}
for label, header in [('kernel', 'kernel/include/uapi/supercall.h'), ('public', 'uapi/supercall.h')]:
    declarations = read(header) + '\n' + read('uapi/app_profile.h')
    expressions = {}
    for struct_name in re.findall(r'^struct (\w+)\s*\{', declarations, re.M):
        expressions['size:' + struct_name] = 'sizeof(struct ' + struct_name + ')'
        expressions['align:' + struct_name] = '__alignof__(struct ' + struct_name + ')'
    for struct_name, fields in re.findall(r'^struct (\w+)\s*\{(.*?)^\}', declarations, re.M | re.S):
        if '{' in fields:
            continue
        for field in re.findall(r'^\s*(?:struct \w+|unsigned int|__\w+|bool|char)\s+(\w+)(?:\[[^\]]*\])?\s*;', fields, re.M):
            expressions[struct_name + '.' + field] = f'__builtin_offsetof(struct {struct_name}, {field})'
    for name in sorted(set(re.findall(r'\bKSU_IOCTL_\w+\b', declarations))):
        expressions[name] = name
    source = '#include <stdbool.h>\n#include "' + header + '"\nunsigned long long abi_values[]={\n' + ',\n'.join(expressions.values()) + '\n};\n'
    path = OUT / (label + '-abi.c'); path.write_text(source)
    abi_results[label] = {}
    for target in ['aarch64-linux-gnu', 'armv7a-linux-gnueabi', 'x86_64-linux-gnu', 'i386-linux-gnu']:
        ir = OUT / (label + '-' + target + '.ll')
        run(['clang', '-target', target, '-ffreestanding', '-std=gnu11', '-S', '-emit-llvm',
             '-I' + str(ROOT), '-isystem', '/usr/include/x86_64-linux-gnu', str(path), '-o', str(ir)], label + '-' + target)
        values = re.search(r'@abi_values = .*?\[(i64 .*?)\],', ir.read_text())[1]
        values = [int(x) for x in re.findall(r'i64 (-?\d+)', values)]
        assert len(values) == len(expressions)
        abi_results[label][target] = dict(zip(expressions, values))
for target in abi_results['kernel']:
    assert abi_results['kernel'][target] == abi_results['public'][target], target
assert abi_results['kernel']['aarch64-linux-gnu'] == abi_results['kernel']['armv7a-linux-gnueabi']
(OUT / 'abi-values.json').write_text(json.dumps(abi_results, indent=2) + '\n')
print('PASS actual public/kernel ABI values, ARM32/64 equality, four compiler targets')

# Actual filesystem tracker functions with explicit failure injection.
tracker_test = ROOT / 'scripts/uapi7-tracker-host.h'
tracker = read('kernel/manager/throne_tracker.c')
prefix, suffix = tracker_test.read_text().split('/* ACTUAL_TRACKER */')
prefix += '\n'.join(line for line in read('kernel/manager/manager_identity.h').splitlines()
                    if line.startswith('#define KSU_SIGNATURE_INDEX_')) + '\n'
prefix += re.search(r'enum ksu_manager_type \{.*?\};', read('kernel/manager/apk_sign.h'), re.S)[0] + '\n'
prefix += body(read('kernel/manager/apk_sign.c'), 'ksu_manager_type_from_signature_index')
host('tracker', prefix + tracker[:tracker.index('static int throne_tracker_thread')] + suffix)
print('Artifacts:', OUT)
