/* Host-only single-thread VFS shims for check-uapi7.py, not kernel code. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/types.h>
typedef uint32_t u32;typedef uint64_t u64;typedef uint8_t u8;
#define KERNEL_VERSION(a,b,c) (((a)<<16)|((b)<<8)|(c))
#define LINUX_VERSION_CODE KERNEL_VERSION(4,19,325)
#define KSU_MAX_PACKAGE_NAME 256
#define KSU_PACKAGE_NAME "me.weishu.kernelsu"
#define PER_USER_RANGE 100000
#define TRACK_THRONE_PRUNE_ONLY 1
#define TRACK_THRONE_FROM_RENAMEAT 2
#define pr_info(...) ((void)0)
#define pr_err(...) ((void)0)
#define noinline
#define _Static_assert _Static_assert
#define __offstack(n) = __builtin_alloca(n)
#define DEFINE_MUTEX(x) int x
#define GFP_KERNEL 0
#define IS_ERR(p) ((uintptr_t)(p)>(uintptr_t)-4096)
#define PTR_ERR(p) ((long)(p))
#define ERR_PTR(e) ((void*)(intptr_t)(e))
#define container_of(p,t,m) ((t*)((char*)(p)-offsetof(t,m)))
struct list_head {struct list_head*next,*prev;};
#define INIT_LIST_HEAD(p) ((p)->next=(p)->prev=(p))
static void list_add_tail(struct list_head*n,struct list_head*h){n->prev=h->prev;n->next=h;h->prev->next=n;h->prev=n;}
static void list_del(struct list_head*n){n->next->prev=n->prev;n->prev->next=n->next;}
#define list_for_each_entry(p,h,m) for(p=container_of((h)->next,__typeof__(*p),m);&(p)->m!=(h);p=container_of((p)->m.next,__typeof__(*p),m))
#define list_for_each_entry_safe(p,n,h,m) for(p=container_of((h)->next,__typeof__(*p),m),n=container_of((p)->m.next,__typeof__(*p),m);&(p)->m!=(h);p=n,n=container_of((n)->m.next,__typeof__(*n),m))
static int live_allocations,fail_allocation;
static void*kzalloc(size_t n,int flags){if(fail_allocation)return NULL;void*p=calloc(1,n);if(p)live_allocations++;return p;}
static void kfree(void*p){if(p){live_allocations--;free(p);}}
static int strscpy(char*d,const char*s,size_t n){size_t l=strlen(s),c=l<n?l:n-1;memcpy(d,s,c);d[c]=0;return l<n?(int)l:-E2BIG;}
static int kstrtou32(const char*s,int base,u32*out){char*e;errno=0;unsigned long n=strtoul(s,&e,base);if(errno||!s[0]||*e||s[0]=='-'||n>UINT32_MAX)return -EINVAL;*out=n;return 0;}
static int pending_count,ksu_manager_count=1,commits,prunes,pending_type,pending_index;
static void ksu_pending_reset(void){pending_count=0;}
static bool ksu_pending_add(u32 uid,int type,u8 index){pending_count++;pending_type=type;pending_index=index;return true;}
static void ksu_commit_pending(void){ksu_manager_count=pending_count;commits++;}
static int get_pkg_from_apk_dir_path(char*p,const char*s){const char*a=strrchr(s,'/');if(!a)return -1;const char*b=strchr(++a,'-');if(!b||b-a>=256)return -1;memcpy(p,a,b-a);p[b-a]=0;return 0;}
struct dir_context {int(*actor)(struct dir_context*,const char*,int,loff_t,u64,unsigned);};
struct super_block {unsigned long s_magic;};
struct fake_inode {struct super_block*i_sb;};
struct file {const char*data;size_t length;int kind;struct fake_inode*f_inode;};
static const char*packages="me.weishu.kernelsu 10001 0 /data/user/0/me.weishu.kernelsu default\n";
static int fail_open,fail_read,fail_iterate,apk_status=1,apk_index=1,custom_package,empty_directory;
static const char*manager_dir="me.weishu.kernelsu-test";
static bool allocation_during_iterate;
static struct super_block sb={0xf2f52010};static struct fake_inode inode={&sb};
static struct file package_file,directory_file;
static struct file*filp_open(const char*p,int flags,int mode){if(fail_open)return ERR_PTR(-EIO);package_file=(struct file){packages,strlen(packages),0,&inode};return &package_file;}
static struct file*ksu_filp_open_nonotify(const char*p,int flags){if(fail_open==2)return ERR_PTR(-EIO);directory_file=(struct file){NULL,0,!strcmp(p,"/data/app")?1:2,&inode};return &directory_file;}
static ssize_t kernel_read(struct file*f,void*b,size_t n,loff_t*p){if(fail_read&&*p>=fail_read)return -EIO;if(*p>=f->length)return 0;if(n>f->length-*p)n=f->length-*p;memcpy(b,f->data+*p,n);*p+=n;return n;}
static int filp_close(struct file*f,void*flags){return 0;}
static int iterate_dir(struct file*f,struct dir_context*c){if(fail_iterate)return -EIO;if(empty_directory)return 0;const char*n=f->kind==1?(custom_package?"example.custom.manager-test":manager_dir):"base.apk";if(allocation_during_iterate)fail_allocation=1;int ret=c->actor(c,n,strlen(n),0,0,f->kind==1?DT_DIR:DT_REG);fail_allocation=0;(void)ret;return 0;}
static int is_manager_apk(char*p,u8*i){*i=apk_index;return apk_status;}
static void ksu_prune_allowlist(bool(*valid)(uid_t,char*,void*),void*p){prunes++;}
/* ACTUAL_TRACKER */
static void reset(void){packages="me.weishu.kernelsu 10001 0 /data/user/0/me.weishu.kernelsu default\n";fail_open=fail_read=fail_iterate=fail_allocation=0;apk_status=apk_index=1;empty_directory=custom_package=0;allocation_during_iterate=false;ksu_manager_count=1;pending_count=commits=prunes=0;assert(!live_allocations);}
static void preserved(void){throne_tracker_fn(0);assert(ksu_manager_count==1&&!commits&&!prunes&&!live_allocations);}
int main(void){
 assert(ksu_manager_type_from_signature_index(KSU_SIGNATURE_INDEX_KAZESU)==KSU_MANAGER_KAZESU);
 for(int i=0;i<256;i++){
  reset();manager_dir="com.kazesu.manager-release";packages="com.kazesu.manager 10003 0\n";apk_index=i;
  throne_tracker_fn(0);assert(commits==1&&ksu_manager_count==(i==KSU_SIGNATURE_INDEX_KAZESU));
  if(i==KSU_SIGNATURE_INDEX_KAZESU)assert(pending_type==KSU_MANAGER_KAZESU&&pending_index==i);
 }
 const char*dirs[]={"me.weishu.kernelsu-release","com.resukisu.resukisu-release","com.rifsxd.ksunext-release"};
 const char*pkgs[]={"me.weishu.kernelsu 10001 0\n","com.resukisu.resukisu 10002 0\n","com.rifsxd.ksunext 10004 0\n"};
 const int indices[]={KSU_SIGNATURE_INDEX_OFFICIAL,KSU_SIGNATURE_INDEX_BAKASU,KSU_SIGNATURE_INDEX_KSUN};
 for(int i=0;i<3;i++){
  reset();manager_dir=dirs[i];packages=pkgs[i];apk_index=indices[i];throne_tracker_fn(0);assert(commits==1&&ksu_manager_count==1);
  reset();manager_dir=dirs[i];packages=pkgs[i];apk_index=KSU_SIGNATURE_INDEX_KAZESU;throne_tracker_fn(0);assert(commits==1&&!ksu_manager_count);
 }
 reset();manager_dir="com.resukisu.resukisu-release";packages="com.resukisu.resukisu 10002 0 /data/user/0/com.resukisu.resukisu default\n";
 throne_tracker_fn(0);assert(ksu_manager_count==1&&commits==1&&prunes==1&&!live_allocations);
 reset();packages="com.resukisu.resukisu 10002 0\n";apk_status=0;throne_tracker_fn(0);assert(!ksu_manager_count&&commits==1);
 manager_dir="me.weishu.kernelsu-test";
 reset();throne_tracker_fn(0);assert(ksu_manager_count==1&&commits==1&&prunes==1&&!live_allocations);
 reset();fail_read=20;preserved();reset();packages="me.weishu.kernelsu 10001\nmalformed\n";preserved();
 reset();packages="me.weishu.kernelsu invalid 0\n";preserved();reset();packages="me.weishu.kernelsu 10001";preserved();
 reset();fail_allocation=1;preserved();reset();fail_open=1;preserved();
 reset();fail_open=2;preserved();reset();fail_iterate=1;preserved();
 reset();apk_status=-EIO;preserved();reset();apk_status=-ENOMEM;preserved();
 reset();allocation_during_iterate=true;preserved();
 reset();packages="other.package 10002 0\n";preserved();
 reset();empty_directory=true;throne_tracker_fn(0);assert(!ksu_manager_count&&commits==1&&prunes==1);
 reset();apk_status=0;throne_tracker_fn(0);assert(!ksu_manager_count&&commits==1); /* rejected APK is not transient */
 reset();custom_package=1;throne_tracker_fn(0);assert(!ksu_manager_count&&commits==1); /* restriction retained */
 reset();packages="";empty_directory=true;throne_tracker_fn(0);assert(!ksu_manager_count&&commits==1);
 assert(!live_allocations);puts("PASS actual tracker read/parse/OOM/directory/APK transient failures preserve; complete removal/rejection revokes; custom packages reject");
 return 0;
}
