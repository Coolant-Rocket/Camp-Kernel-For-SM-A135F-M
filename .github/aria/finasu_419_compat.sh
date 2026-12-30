#!/usr/bin/env bash
# Standalone FinaSU 4.19 Non-GKI compatibility patcher + preinit hook injector
# Adapted for Camp Kernel (Samsung Galaxy A13 SM-A135F, Exynos 850, Linux 4.19.325)
# Place this file at: .github/aria/finasu_419_compat.sh
# Run from the root of the kernel source tree (after FinaSU + SuSFS inline hooks + path_umount).

set -euo pipefail
KSU_DIR="drivers/kernelsu"

# Ensure path_mount stub exists on 4.19
if ! grep -q 'int path_mount(' fs/namespace.c; then
  cat >> fs/namespace.c << 'PMSTUB'

int path_mount(const char *dev_name, struct path *path, unsigned long flags, void *data)
{
	return -ENOSYS;
}
PMSTUB
fi

# Remove static on SELinux symbols needed by FinaSU 4.19 rules.c
for f in security/selinux/ss/status.c security/selinux/selinuxfs.c security/selinux/status.c; do
  [ -f "$f" ] || continue
  sed -i -E 's/^static[[:space:]]+(struct page[[:space:]]*\*[[:space:]]*selinux_status_page)/\1/' "$f"
  sed -i -E 's/^static[[:space:]]+(DEFINE_MUTEX\(selinux_status_lock\))/\1/' "$f"
done
[ -f security/selinux/ss/services.c ] && sed -i 's/^static DEFINE_RWLOCK(policy_rwlock)/DEFINE_RWLOCK(policy_rwlock)/' security/selinux/ss/services.c

# Dual-path 4.19 rules.c
cat > "$KSU_DIR/selinux/rules.c" << 'RULESEOF'
#include "linux/rcupdate.h"
#include "security.h"
#include <linux/uaccess.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/lockdep.h>
#include <linux/slab.h>
#include <linux/string.h>
#include "uapi/selinux.h"
#include "klog.h"
#include "selinux.h"
#include "sepolicy.h"
#include "ss/services.h"
#include "ss/policydb.h"
#include "linux/lsm_audit.h"
#include "xfrm.h"

#define ALL NULL
#define KSU_SEPOLICY_MAX_BATCH_SIZE (8U * 1024U * 1024U)
#define KSU_SEPOLICY_MAX_ARGS 5

struct sepol_data { u32 cmd; u32 subcmd; };
struct sepol_batch_cursor { const u8 *cur; const u8 *end; };

static size_t sepol_remaining(const struct sepol_batch_cursor *c) { return (size_t)(c->end - c->cur); }
static int sepol_read_cmd_header(struct sepol_batch_cursor *c, struct sepol_data *h) {
    if (sepol_remaining(c) < sizeof(*h)) return -EINVAL;
    memcpy(h, c->cur, sizeof(*h)); c->cur += sizeof(*h); return 0;
}
static int sepol_read_string(struct sepol_batch_cursor *c, const char **out) {
    u32 len; const char *s;
    if (sepol_remaining(c) < sizeof(len)) return -EINVAL;
    memcpy(&len, c->cur, sizeof(len)); c->cur += sizeof(len);
    if (len >= sepol_remaining(c)) return -EINVAL;
    s = (const char *)c->cur;
    if (memchr(s, '\0', len) != NULL || s[len] != '\0') return -EINVAL;
    c->cur += len + 1;
    if (len == 0) { *out = ALL; return 0; }
    *out = s; return 0;
}
static int sepol_require_not_all(const char *v, const char *n) {
    if (v != ALL) return 0; pr_err("sepol: %s cannot be ALL.\n", n); return -EINVAL;
}
static int sepol_expected_argc(u32 cmd) {
    switch (cmd) {
    case KSU_SEPOLICY_CMD_NORMAL_PERM: return 4;
    case KSU_SEPOLICY_CMD_XPERM: return 5;
    case KSU_SEPOLICY_CMD_TYPE_STATE: return 1;
    case KSU_SEPOLICY_CMD_TYPE: case KSU_SEPOLICY_CMD_TYPE_ATTR: return 2;
    case KSU_SEPOLICY_CMD_ATTR: return 1;
    case KSU_SEPOLICY_CMD_TYPE_TRANSITION: return 5;
    case KSU_SEPOLICY_CMD_TYPE_CHANGE: return 4;
    case KSU_SEPOLICY_CMD_GENFSCON: return 3;
    default: return -EINVAL;
    }
}
static int apply_one_sepolicy_cmd(struct policydb *db, const struct sepol_data *h, const char **a) {
    bool ok = false; int ret;
    switch (h->cmd) {
    case KSU_SEPOLICY_CMD_NORMAL_PERM:
        if (h->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_ALLOW) ok = ksu_allow(db,a[0],a[1],a[2],a[3]);
        else if (h->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DENY) ok = ksu_deny(db,a[0],a[1],a[2],a[3]);
        else if (h->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_AUDITALLOW) ok = ksu_auditallow(db,a[0],a[1],a[2],a[3]);
        else if (h->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DONTAUDIT) ok = ksu_dontaudit(db,a[0],a[1],a[2],a[3]);
        return ok ? 0 : -EINVAL;
    case KSU_SEPOLICY_CMD_XPERM:
        ret = sepol_require_not_all(a[3],"operation"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[4],"perm_set"); if (ret<0) return ret;
        if (h->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_ALLOW) ok = ksu_allowxperm(db,a[0],a[1],a[2],a[4]);
        else if (h->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_AUDITALLOW) ok = ksu_auditallowxperm(db,a[0],a[1],a[2],a[4]);
        else if (h->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_DONTAUDIT) ok = ksu_dontauditxperm(db,a[0],a[1],a[2],a[4]);
        return ok ? 0 : -EINVAL;
    case KSU_SEPOLICY_CMD_TYPE_STATE:
        ret = sepol_require_not_all(a[0],"type"); if (ret<0) return ret;
        if (h->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_STATE_PERMISSIVE) ok = ksu_permissive(db,a[0]);
        else if (h->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_STATE_ENFORCE) ok = ksu_enforce(db,a[0]);
        return ok ? 0 : -EINVAL;
    case KSU_SEPOLICY_CMD_TYPE: case KSU_SEPOLICY_CMD_TYPE_ATTR:
        ret = sepol_require_not_all(a[0],"type"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[1],"attribute"); if (ret<0) return ret;
        ok = (h->cmd == KSU_SEPOLICY_CMD_TYPE) ? ksu_type(db,a[0],a[1]) : ksu_typeattribute(db,a[0],a[1]);
        return ok ? 0 : -EINVAL;
    case KSU_SEPOLICY_CMD_ATTR:
        ret = sepol_require_not_all(a[0],"attribute"); if (ret<0) return ret;
        return ksu_attribute(db,a[0]) ? 0 : -EINVAL;
    case KSU_SEPOLICY_CMD_TYPE_TRANSITION:
        ret = sepol_require_not_all(a[0],"src"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[1],"tgt"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[2],"cls"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[3],"default_type"); if (ret<0) return ret;
        return ksu_type_transition(db,a[0],a[1],a[2],a[3],a[4]) ? 0 : -EINVAL;
    case KSU_SEPOLICY_CMD_TYPE_CHANGE:
        ret = sepol_require_not_all(a[0],"src"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[1],"tgt"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[2],"cls"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[3],"default_type"); if (ret<0) return ret;
        if (h->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_CHANGE) ok = ksu_type_change(db,a[0],a[1],a[2],a[3]);
        else if (h->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_MEMBER) ok = ksu_type_member(db,a[0],a[1],a[2],a[3]);
        return ok ? 0 : -EINVAL;
    case KSU_SEPOLICY_CMD_GENFSCON:
        ret = sepol_require_not_all(a[0],"name"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[1],"path"); if (ret<0) return ret;
        ret = sepol_require_not_all(a[2],"context"); if (ret<0) return ret;
        return ksu_genfscon(db,a[0],a[1],a[2]) ? 0 : -EINVAL;
    default: return -EINVAL;
    }
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
extern int avc_ss_reset(struct selinux_avc *avc, u32 seqno);
#define KSU_DB419     (&selinux_state.ss->policydb)
#define KSU_LOCK419   write_lock(&selinux_state.ss->policy_rwlock)
#define KSU_UNLOCK419 write_unlock(&selinux_state.ss->policy_rwlock)

static void reset_avc_cache_419(void) {
    if (selinux_state.avc) avc_ss_reset(selinux_state.avc, 0);
    selnl_notify_policyload(0);
    selinux_xfrm_notify_policyload();
}

void apply_kernelsu_rules(void) {
    struct policydb *db;
    KSU_LOCK419; db = KSU_DB419;
    ksu_type(db, KERNEL_SU_DOMAIN, "domain");
    ksu_permissive(db, KERNEL_SU_DOMAIN);
    ksu_typeattribute(db, KERNEL_SU_DOMAIN, "mlstrustedsubject");
    ksu_typeattribute(db, KERNEL_SU_DOMAIN, "netdomain");
    ksu_typeattribute(db, KERNEL_SU_DOMAIN, "bluetoothdomain");
    ksu_type(db, KERNEL_SU_FILE, "file_type");
    ksu_typeattribute(db, KERNEL_SU_FILE, "mlstrustedobject");
    ksu_allow(db, "domain", KERNEL_SU_FILE, ALL, ALL);
    ksu_allow(db, KERNEL_SU_DOMAIN, ALL, ALL, ALL);
    if (db->policyvers >= POLICYDB_VERSION_XPERMS_IOCTL) {
        ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "blk_file", ALL);
        ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "fifo_file", ALL);
        ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "chr_file", ALL);
        ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "file", ALL);
    }
    ksu_allow(db, "init", KERNEL_SU_DOMAIN, ALL, ALL);
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "dir", "search");
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "dir", "read");
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "file", "open");
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "file", "read");
    ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "process", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "process", "sigchld");
    ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "dir", "search");
    ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "read");
    ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "open");
    ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fd", "use");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "write");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "read");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "open");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "read");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "write");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "connectto");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getopt");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "execute");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "map");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "read");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "write");
    ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "dir", "search");
    ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "file", "read");
    ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "file", "open");
    ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "process", "getattr");
    ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "binder", ALL);
    ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "getpgid");
    ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "sigkill");
#ifdef CONFIG_KSU_SUSFS
    ksu_allow(db, "zygote", "labeledfs", "filesystem", "unmount");
#endif
    KSU_UNLOCK419;
    reset_avc_cache_419();
#ifdef CONFIG_KSU_SUSFS
    susfs_set_batch_sid();
#endif
    pr_info("KernelSU rules applied (4.19 path)\n");
}

int handle_sepolicy(void __user *user_data, u64 data_len) {
    struct sepol_batch_cursor cur; u8 *payload; int ret, n_ok; u32 idx;
    if (!user_data || !data_len) return -EINVAL;
    if (data_len > KSU_SEPOLICY_MAX_BATCH_SIZE) return -E2BIG;
    payload = kvmalloc((size_t)data_len, GFP_KERNEL);
    if (!payload) return -ENOMEM;
    if (copy_from_user(payload, user_data, (size_t)data_len)) { ret = -EFAULT; goto out_free; }
    KSU_LOCK419;
    cur.cur = payload; cur.end = payload + (size_t)data_len;
    ret = 0; n_ok = 0; idx = 0;
    while (cur.cur < cur.end) {
        struct sepol_data h; const char *a[KSU_SEPOLICY_MAX_ARGS] = {0};
        int argc; u32 i;
        ret = sepol_read_cmd_header(&cur, &h); if (ret < 0) break;
        argc = sepol_expected_argc(h.cmd);
        if (argc < 0 || argc > KSU_SEPOLICY_MAX_ARGS) { ret = -EINVAL; break; }
        for (i = 0; i < (u32)argc; i++) { ret = sepol_read_string(&cur, &a[i]); if (ret < 0) break; }
        if (ret < 0) break;
        ret = apply_one_sepolicy_cmd(KSU_DB419, &h, a);
        if (ret == 0) n_ok++;
        idx++;
    }
    KSU_UNLOCK419; reset_avc_cache_419();
#ifdef CONFIG_KSU_SUSFS
    susfs_set_batch_sid();
#endif
    ret = n_ok;
out_free: kvfree(payload); return ret;
}
#else
struct selinux_policy *backup_sepolicy;
#define SELINUX_POLICY_INSTEAD_SELINUX_SS
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0))
extern int avc_ss_reset(u32 seqno);
#else
extern int avc_ss_reset(struct selinux_avc *avc, u32 seqno);
#endif
static void reset_avc_cache(u32 seqno) {
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0))
    avc_ss_reset(seqno); selnl_notify_policyload(seqno); selinux_status_update_policyload(seqno);
#else
    avc_ss_reset(selinux_state.avc, seqno); selnl_notify_policyload(seqno);
    selinux_status_update_policyload(&selinux_state, seqno);
#endif
    selinux_xfrm_notify_policyload();
}
void apply_kernelsu_rules(void) {
    struct selinux_policy *pol, *old_pol; struct policydb *db;
    mutex_lock(&selinux_state.policy_mutex);
    old_pol = rcu_dereference_protected(selinux_state.policy, lockdep_is_held(&selinux_state.policy_mutex));
    pol = ksu_dup_sepolicy(old_pol);
    if (IS_ERR(pol)) goto out_unlock;
    db = &pol->policydb;
    pol->latest_granting = old_pol->latest_granting + 1;
    ksu_type(db, KERNEL_SU_DOMAIN, "domain"); ksu_permissive(db, KERNEL_SU_DOMAIN);
    ksu_typeattribute(db, KERNEL_SU_DOMAIN, "mlstrustedsubject");
    ksu_allow(db, KERNEL_SU_DOMAIN, ALL, ALL, ALL);
    rcu_assign_pointer(selinux_state.policy, pol); synchronize_rcu(); ksu_destroy_sepolicy(old_pol);
    reset_avc_cache(pol->latest_granting);
#ifdef CONFIG_KSU_SUSFS
    susfs_set_batch_sid();
#endif
out_unlock: mutex_unlock(&selinux_state.policy_mutex);
}
int handle_sepolicy(void __user *user_data, u64 data_len) { (void)user_data; (void)data_len; return -EOPNOTSUPP; }
#endif
RULESEOF

# 4.19 compatibility fixes + preinit injection (ported from Albanel22/finaSU-kiev)
python3 - "$PWD" << 'FIXEOF'
import os, sys, re
KR = sys.argv[1]
KS = os.path.join(KR, "FinaSU", "kernel")
total = 0

def read(p):
    with open(p, encoding='utf-8', errors='replace') as f: return f.read()
def write(p, c):
    with open(p, 'w', encoding='utf-8') as f: f.write(c)
def inc(c, i):
    if i in c: return c
    L = c.split('\n'); last = -1
    for n, l in enumerate(L):
        if l.lstrip().startswith('#include'): last = n
    if last >= 0:
        L.insert(last+1, '#include ' + i); return '\n'.join(L)
    return '#include ' + i + '\n' + c

# MODULE_IMPORT_NS
for dp, dn, fn in os.walk(KS):
    for f in fn:
        if not f.endswith(('.c', '.h')): continue
        p = os.path.join(dp, f); c = read(p)
        if 'MODULE_IMPORT_NS' not in c: continue
        out = []; ch = False
        for l in c.split('\n'):
            s = l.strip()
            if s.startswith('MODULE_IMPORT_NS(') and s.endswith(');'):
                if not out or out[-1].strip() != '#ifdef MODULE_IMPORT_NS':
                    out += ['#ifdef MODULE_IMPORT_NS', l, '#endif']; ch = True; continue
            out.append(l)
        if ch: write(p, '\n'.join(out)); total += 1

# file_wrapper.c
p = os.path.join(KS, "infra/file_wrapper.c")
if os.path.isfile(p):
    c = read(p); o = c
    for old, new in [
      ('    p->ops.iopoll = fp->f_op->iopoll ? ksu_wrapper_iopoll : NULL;',
       '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)\n    p->ops.iopoll = fp->f_op->iopoll ? ksu_wrapper_iopoll : NULL;\n#endif'),
      ('    p->ops.remap_file_range = fp->f_op->remap_file_range ? ksu_wrapper_remap_file_range : NULL;',
       '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)\n    p->ops.remap_file_range = fp->f_op->remap_file_range ? ksu_wrapper_remap_file_range : NULL;\n#endif')]:
        if old in c and new not in c: c = c.replace(old, new, 1)
    old = '#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)\nstatic int ksu_wrapper_iopoll(struct kiocb *kiocb, struct io_comp_batch *icb, unsigned int v)'
    new = '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)\n' + old
    if old in c and new not in c: c = c.replace(old, new, 1)
    old = '    return orig->f_op->iopoll(kiocb, spin);\n}\n#endif'
    new = '    return orig->f_op->iopoll(kiocb, spin);\n}\n#endif\n#endif /* 5.0.0 */'
    if old in c and '#endif\n#endif /* 5.0.0 */' not in c: c = c.replace(old, new, 1)
    old = 'static loff_t ksu_wrapper_remap_file_range(struct file *file_in, loff_t pos_in, struct file *file_out, loff_t pos_out,\n                                           loff_t len, unsigned int remap_flags)\n{'
    if old in c: c = c.replace(old, '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)\n' + old, 1)
    old = '        return orig->f_op->remap_file_range(orig, pos_in, file_out, pos_out, len, remap_flags);\n    }\n}\n'
    if old in c and '#endif /* 5.0.0 */\n\nstatic int ksu_wrapper_fadvise' not in c:
        c = c.replace(old, old + '#endif /* 5.0.0 */\n', 1)
    if c != o: write(p, c); total += 1

# seccomp_cache.c
p = os.path.join(KS, "infra/seccomp_cache.c")
if os.path.isfile(p):
    c = read(p)
    if 'SECCOMP_ARCH_NATIVE_NR' in c and 'KSU_SECCOMP_COMPAT' not in c:
        blk = '\n#ifndef KSU_SECCOMP_COMPAT\n#define KSU_SECCOMP_COMPAT 1\n#ifndef SECCOMP_ARCH_NATIVE_NR\n#ifdef CONFIG_COMPAT\n#define SECCOMP_ARCH_NATIVE_NR 2\n#else\n#define SECCOMP_ARCH_NATIVE_NR 1\n#endif\n#endif\n#endif\n'
        L = c.split('\n'); last = -1
        for n, l in enumerate(L):
            if l.lstrip().startswith('#include'): last = n
        if last >= 0:
            L.insert(last+1, blk); write(p, '\n'.join(L)); total += 1

# su_mount_ns.c
p = os.path.join(KS, "infra/su_mount_ns.c")
if os.path.isfile(p):
    c = read(p)
    if '#include <uapi/linux/mount.h>' in c and 'KSU_MOUNT_HDR_COMPAT' not in c:
        c = c.replace('#include <uapi/linux/mount.h>',
          '#include <linux/version.h>\n#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 2, 0)\n#include <uapi/linux/mount.h>\n#else\n#include <linux/mount.h>\n#endif\n#define KSU_MOUNT_HDR_COMPAT 1')
        write(p, c); total += 1

# pkg_observer.c (4.19 fsnotify_ops.handle_event)
p = os.path.join(KS, "manager/pkg_observer.c")
if os.path.isfile(p):
    c = read(p)
    if 'KSU_PKG_OBSERVER_419' not in c:
        new_c = r'''// SPDX-License-Identifier: GPL-2.0
// KSU_PKG_OBSERVER_419
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/fsnotify_backend.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/rculist.h>
#include <linux/task_work.h>
#include <linux/version.h>
#ifdef CONFIG_KSU_SUSFS
#include <linux/susfs.h>
#include <linux/susfs_def.h>
#endif
#include "klog.h"
#include "manager/throne_tracker.h"
#define MASK_SYSTEM (FS_CREATE | FS_MOVE | FS_EVENT_ON_CHILD)
#ifndef TWA_RESUME
#define TWA_RESUME 0
#endif
struct watch_dir { const char *path; u32 mask; struct path kpath; struct inode *inode; struct fsnotify_mark *mark; };
static struct fsnotify_group *g;
static void ksu_track_throne_tw_func(struct callback_head *cb) {
    kfree(cb); if (current->flags & PF_EXITING) return; track_throne(false);
#if defined(CONFIG_KSU_SUSFS) && defined(CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER) && defined(CMD_SUSFS_SET_PRIORITY_UID_FILTER)
    susfs_parse_priority_app_strings();
#endif
}
static void ksu_defer_track_throne(void) {
    struct callback_head *cb;
    if (!(current->flags & PF_KTHREAD)) {
        cb = kzalloc(sizeof(*cb), GFP_KERNEL);
        if (cb) { cb->func = ksu_track_throne_tw_func; if (!task_work_add(current, cb, TWA_RESUME)) return; kfree(cb); }
    }
    track_throne(false);
}
static void ksu_maybe_track(void) { pr_info("packages.list detected\n"); ksu_defer_track_throne(); }
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
static int ksu_handle_inode_event(struct fsnotify_mark *mark, u32 mask, struct inode *inode, struct inode *dir, const struct qstr *fn, u32 cookie) {
    if (!fn || (mask & FS_ISDIR)) return 0;
    if (fn->len == 13 && !memcmp(fn->name, "packages.list", 13)) ksu_maybe_track();
    return 0;
}
#else
static int ksu_handle_event_compat(struct fsnotify_group *grp, struct inode *inode, u32 mask, const void *data, int dt, const unsigned char *fn, u32 cookie, struct fsnotify_iter_info *it) {
    (void)grp;(void)inode;(void)data;(void)dt;(void)cookie;(void)it;
    if (!fn || (mask & FS_ISDIR)) return 0;
    if (strlen((const char *)fn) == 13 && !memcmp(fn, "packages.list", 13)) ksu_maybe_track();
    return 0;
}
#endif
static const struct fsnotify_ops ksu_ops = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
    .handle_inode_event = ksu_handle_inode_event,
#else
    .handle_event = ksu_handle_event_compat,
#endif
};
static int add_mark_on_inode(struct inode *inode, u32 mask, struct fsnotify_mark **out) {
    struct fsnotify_mark *m = kzalloc(sizeof(*m), GFP_KERNEL);
    if (!m) return -ENOMEM;
    fsnotify_init_mark(m, g); m->mask = mask;
    if (fsnotify_add_inode_mark(m, inode, 0)) { fsnotify_put_mark(m); return -EINVAL; }
    *out = m; return 0;
}
static int watch_one_dir(struct watch_dir *wd) {
    int ret = kern_path(wd->path, LOOKUP_FOLLOW, &wd->kpath);
    if (ret) return ret;
    wd->inode = d_inode(wd->kpath.dentry); ihold(wd->inode);
    ret = add_mark_on_inode(wd->inode, wd->mask, &wd->mark);
    if (ret) { path_put(&wd->kpath); iput(wd->inode); wd->inode = NULL; return ret; }
    pr_info("watching %s\n", wd->path); return 0;
}
static void unwatch_one_dir(struct watch_dir *wd) {
    if (wd->mark) { fsnotify_destroy_mark(wd->mark, g); fsnotify_put_mark(wd->mark); wd->mark = NULL; }
    if (wd->inode) { iput(wd->inode); wd->inode = NULL; }
    if (wd->kpath.dentry) { path_put(&wd->kpath); memset(&wd->kpath, 0, sizeof(wd->kpath)); }
}
static struct watch_dir g_watch = { .path = "/data/system", .mask = MASK_SYSTEM };
int ksu_observer_init(void) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
    g = fsnotify_alloc_group(&ksu_ops, 0);
#else
    g = fsnotify_alloc_group(&ksu_ops);
#endif
    if (IS_ERR(g)) return PTR_ERR(g);
    watch_one_dir(&g_watch); pr_info("observer init done\n"); return 0;
}
void __exit ksu_observer_exit(void) { unwatch_one_dir(&g_watch); fsnotify_put_group(g); }
'''
        write(p, new_c); total += 1

# TWA_RESUME + sched headers + minmax.h
for dp, dn, fn in os.walk(KS):
    for f in fn:
        if not f.endswith(('.c', '.h')): continue
        p = os.path.join(dp, f); c = read(p); o = c
        if 'TWA_RESUME' in c and '#ifndef TWA_RESUME' not in c:
            c = inc(c, '<linux/version.h>')
            L = c.split('\n'); last = -1
            for n, l in enumerate(L):
                if l.lstrip().startswith('#include'): last = n
            blk = '\n#ifndef TWA_RESUME\n#define TWA_RESUME 0\n#endif\n'
            if last >= 0: L.insert(last+1, blk); c = '\n'.join(L)
            else: c = blk + c
        if 'put_task_struct' in c:
            c = inc(c, '<linux/sched.h>'); c = inc(c, '<linux/sched/task.h>')
        if any(s in c for s in ('tasklist_lock', 'init_task', 'task_pgrp', 'task_session')) and f.endswith('.c'):
            c = inc(c, '<linux/sched/signal.h>'); c = inc(c, '<linux/sched/task.h>')
        if '#include <linux/minmax.h>' in c and 'KSU_MINMAX_COMPAT' not in c:
            c = c.replace('#include <linux/minmax.h>', '/* KSU_MINMAX_COMPAT */\n#include <linux/kernel.h>', 1)
        if c != o: write(p, c); total += 1

# app_profile.c (seccomp_filter_release -> put_seccomp_filter on < 5.9)
p = os.path.join(KS, "policy/app_profile.c")
if os.path.isfile(p):
    c = read(p); o = c
    old = 'void seccomp_filter_release(struct task_struct *tsk);\n'
    if old in c and '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\nvoid seccomp_filter_release' not in c:
        c = c.replace(old, '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n' + old + '#endif\n', 1)
    old = '    atomic_set(&current->seccomp.filter_count, 0);\n'
    if old in c and '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n    atomic_set' not in c:
        c = c.replace(old, '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n' + old + '#endif\n', 1)
    old = '    seccomp_filter_release(fake);\n'
    if old in c and '#else\n    put_seccomp_filter(fake);' not in c:
        c = c.replace(old, '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n' + old + '#else\n    put_seccomp_filter(fake);\n#endif\n', 1)
    if c != o: write(p, c); total += 1

# sepolicy.c dual-path 4.19 (avtab flex_array + filename_trans hashtab + add_type flex_array + minimal selinux_policy)
p = os.path.join(KS, "selinux/sepolicy.c")
if os.path.isfile(p):
    c = read(p); o = c
    c = inc(c, '<linux/flex_array.h>')
    if 'ksu_avtab_htable_get' not in c and '#define KSU_SUPPORT_ADD_TYPE' in c:
        c = c.replace('#define KSU_SUPPORT_ADD_TYPE\n',
          '#define KSU_SUPPORT_ADD_TYPE\n\n'
          '#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)\n'
          '#define ksu_avtab_htable_get(h,i) ((struct avtab_node *)flex_array_get_ptr((h).htable,(i)))\n'
          '#define ksu_avtab_htable_set(h,i,v) flex_array_put_ptr((h).htable,(i),(v),GFP_ATOMIC)\n'
          '#else\n'
          '#define ksu_avtab_htable_get(h,i) ((h).htable[(i)])\n'
          '#define ksu_avtab_htable_set(h,i,v) ((h).htable[(i)] = (v))\n'
          '#endif\n', 1)
    c = c.replace('for (n = db->te_avtab.htable[i]; n; prev = n, n = n->next) {',
                  'for (n = ksu_avtab_htable_get(db->te_avtab, i); n; prev = n, n = n->next) {', 1)
    c = c.replace('db->te_avtab.htable[i] = n->next;',
                  'ksu_avtab_htable_set(db->te_avtab, i, n->next);', 1)
    c = c.replace('removed.htable[0] = n;',
                  'ksu_avtab_htable_set(removed, 0, n);', 1)

    old_open = ('static bool add_filename_trans(struct policydb *db, const char *s, const char *t, const char *c, const char *d,\n'
                '                               const char *o)\n{\n    struct type_datum *src, *tgt, *def;')
    if old_open in c and '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\nstatic bool add_filename_trans' not in c:
        c = c.replace(old_open, '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)\n' + old_open, 1)

    old_close = 'free_trans:\n    kfree(trans);\nout:\n    return false;\n}'
    new_close = r'''free_trans:
    kfree(trans);
out:
    return false;
}
#else
static bool add_filename_trans(struct policydb *db, const char *s, const char *t, const char *c, const char *d,
                               const char *o)
{
    struct type_datum *src, *tgt, *def;
    struct class_datum *cls;
    struct filename_trans key;
    struct filename_trans_datum *datum;
    struct filename_trans *new_key;
    struct filename_trans_datum *new_datum;
    int rc;
    src = symtab_search(&db->p_types, s);
    if (!src) return false;
    tgt = symtab_search(&db->p_types, t);
    if (!tgt) return false;
    cls = symtab_search(&db->p_classes, c);
    if (!cls) return false;
    def = symtab_search(&db->p_types, d);
    if (!def) return false;
    key.stype = src->value; key.ttype = tgt->value; key.tclass = cls->value; key.name = o;
    datum = hashtab_search(db->filename_trans, &key);
    if (datum) { datum->otype = def->value; return true; }
    new_key = kzalloc(sizeof(*new_key), GFP_KERNEL);
    if (!new_key) return false;
    new_key->stype = src->value; new_key->ttype = tgt->value; new_key->tclass = cls->value;
    new_key->name = kstrdup(o, GFP_KERNEL);
    if (!new_key->name) { kfree(new_key); return false; }
    new_datum = kzalloc(sizeof(*new_datum), GFP_KERNEL);
    if (!new_datum) { kfree(new_key->name); kfree(new_key); return false; }
    new_datum->otype = def->value;
    rc = hashtab_insert(db->filename_trans, new_key, new_datum);
    if (rc) { kfree(new_datum); kfree(new_key->name); kfree(new_key); return false; }
    ebitmap_set_bit(&db->filename_trans_ttypes, tgt->value, 1);
    return true;
}
#endif'''
    if old_close in c and 'hashtab_search(db->filename_trans' not in c:
        c = c.replace(old_close, new_close, 1)

    m = re.search(r'^static bool add_type\(struct policydb \*db, const char \*type_name, bool attr\)\n\{', c, re.MULTILINE)
    if m and 'KSU_ADD_TYPE_FLEX_ARRAY' not in c:
        start = m.start(); depth = 0; end = -1; i = m.end() - 1
        while i < len(c):
            if c[i] == '{': depth += 1
            elif c[i] == '}':
                depth -= 1
                if depth == 0: end = i; break
            i += 1
        if end > 0:
            orig_func = c[start:end+1]
            flex_version = r'''static bool add_type_flex_419(struct policydb *db, const char *type_name, bool attr) {
    /* KSU_ADD_TYPE_FLEX_ARRAY */
    struct type_datum *type = symtab_search(&db->p_types, type_name);
    if (type) return true;
    u32 value = ++db->p_types.nprim;
    int k; void *zero = NULL; struct ebitmap empty_bm;
    type = (struct type_datum *)kzalloc(sizeof(struct type_datum), GFP_KERNEL);
    if (!type) return false;
    type->primary = 1; type->value = value; type->attribute = attr;
    char *key = kstrdup(type_name, GFP_KERNEL);
    if (!key) return false;
    if (symtab_insert(&db->p_types, key, type)) return false;

    struct flex_array *new_tama = flex_array_alloc(sizeof(struct ebitmap), value, GFP_KERNEL);
    if (!new_tama) return false;
    memset(&empty_bm, 0, sizeof(empty_bm));
    for (k = 0; k < value; k++) flex_array_put(new_tama, k, &empty_bm, GFP_KERNEL);
    for (k = 0; k < value - 1; k++) {
        struct ebitmap *old_bm = (struct ebitmap *)flex_array_get(db->type_attr_map_array, k);
        struct ebitmap *new_bm = (struct ebitmap *)flex_array_get(new_tama, k);
        if (old_bm && new_bm) ebitmap_cpy(new_bm, old_bm);
    }
    flex_array_free(db->type_attr_map_array);
    db->type_attr_map_array = new_tama;
    {
        struct ebitmap *new_slot = (struct ebitmap *)flex_array_get(new_tama, value - 1);
        if (new_slot) { ebitmap_init(new_slot); ebitmap_set_bit(new_slot, value - 1, 1); }
    }

    struct flex_array *new_tvts = flex_array_alloc(sizeof(void *), value, GFP_KERNEL);
    if (!new_tvts) return false;
    for (k = 0; k < value; k++) flex_array_put_ptr(new_tvts, k, zero, GFP_KERNEL);
    for (k = 0; k < value - 1; k++) {
        void *pv = flex_array_get_ptr(db->type_val_to_struct_array, k);
        if (pv) flex_array_put_ptr(new_tvts, k, pv, GFP_KERNEL);
    }
    flex_array_free(db->type_val_to_struct_array);
    db->type_val_to_struct_array = new_tvts;
    flex_array_put_ptr(new_tvts, value - 1, type, GFP_KERNEL);

    struct flex_array *new_names = flex_array_alloc(sizeof(char *), value, GFP_KERNEL);
    if (!new_names) return false;
    for (k = 0; k < value; k++) flex_array_put_ptr(new_names, k, zero, GFP_KERNEL);
    for (k = 0; k < value - 1; k++) {
        void *pv = flex_array_get_ptr(db->sym_val_to_name[SYM_TYPES], k);
        if (pv) flex_array_put_ptr(new_names, k, pv, GFP_KERNEL);
    }
    flex_array_free(db->sym_val_to_name[SYM_TYPES]);
    db->sym_val_to_name[SYM_TYPES] = new_names;
    flex_array_put_ptr(new_names, value - 1, key, GFP_KERNEL);

    int i;
    for (i = 0; i < db->p_roles.nprim; ++i)
        ebitmap_set_bit(&db->role_val_to_struct[i]->types, value - 1, 1);
    return true;
}
'''
            wrapped = orig_func.replace(
                'static bool add_type(struct policydb *db, const char *type_name, bool attr)\n{',
                'static bool add_type_5_10(struct policydb *db, const char *type_name, bool attr)\n{', 1)
            new_func = ('#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n' + wrapped + '\n#else\n'
                        + flex_version + '\n#endif\n\n'
                        'static bool add_type(struct policydb *db, const char *type_name, bool attr) {\n'
                        '#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n'
                        '    return add_type_5_10(db, type_name, attr);\n'
                        '#else\n'
                        '    return add_type_flex_419(db, type_name, attr);\n'
                        '#endif\n'
                        '}')
            c = c[:start] + new_func + c[end+1:]

    old = '    struct ebitmap *sattr = &db->type_attr_map_array[type->value - 1];'
    new = ('#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n' + old +
           '\n#else\n    struct ebitmap *sattr = (struct ebitmap *)flex_array_get(db->type_attr_map_array, type->value - 1);\n#endif')
    if old in c and new not in c: c = c.replace(old, new, 1)

    if "KSU_SEPOLICY_MINIMAL_419" not in c:
        minimal = r'''
/* KSU_SEPOLICY_MINIMAL_419 */
#include <linux/version.h>
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
#ifndef KSU_SEPOLICY_STRUCT_DEFINED_419
#define KSU_SEPOLICY_STRUCT_DEFINED_419
struct selinux_policy { struct sidtab *sidtab; struct policydb policydb; u32 latest_granting; };
#endif
#define KSU_TYPE_VAL_TO_STRUCT(db, i) ((struct type_datum *)NULL)
#define KSU_HAS_TYPE_VAL_TO_STRUCT(db) (0)
#else
#define KSU_TYPE_VAL_TO_STRUCT(db, i) ((db)->type_val_to_struct[(i)])
#define KSU_HAS_TYPE_VAL_TO_STRUCT(db) (!!(db)->type_val_to_struct)
#endif
'''
        if '#include <linux/version.h>' in c:
            c = c.replace('#include <linux/version.h>', '#include <linux/version.h>\n' + minimal, 1)
        else:
            c = minimal + c
        c = c.replace('if (!db->type_val_to_struct || !orig_db->type_val_to_struct)',
                      'if (!KSU_HAS_TYPE_VAL_TO_STRUCT(db) || !KSU_HAS_TYPE_VAL_TO_STRUCT(orig_db))')
        c = c.replace('const struct type_datum *lt = db->type_val_to_struct[i];',
                      'const struct type_datum *lt = KSU_TYPE_VAL_TO_STRUCT(db, i);')
        c = c.replace('const struct type_datum *ot = orig_db->type_val_to_struct[i];',
                      'const struct type_datum *ot = KSU_TYPE_VAL_TO_STRUCT(orig_db, i);')
        c = c.replace('source = policydb->type_val_to_struct[scontext->type - 1];',
                      'source = KSU_TYPE_VAL_TO_STRUCT(policydb, scontext->type - 1);')
        c = c.replace('target = policydb->type_val_to_struct[tcontext->type - 1];',
                      'target = KSU_TYPE_VAL_TO_STRUCT(policydb, tcontext->type - 1);')
        c = c.replace('char *const *live_names = db->sym_val_to_name[sym_num];',
                      'char *const *live_names = (char *const *)(void *)db->sym_val_to_name[sym_num];')
        c = c.replace('char *const *orig_names = orig_db->sym_val_to_name[sym_num];',
                      'char *const *orig_names = (char *const *)(void *)orig_db->sym_val_to_name[sym_num];')

    IF = "#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n"
    if IF + "void ksu_destroy_sepolicy" not in c:
        stubs = {
            "ksu_destroy_sepolicy": "void ksu_destroy_sepolicy(struct selinux_policy *pol) { (void)pol; }",
            "ksu_dup_sepolicy": "struct selinux_policy *ksu_dup_sepolicy(struct selinux_policy *old_pol)\n{ (void)old_pol; return ERR_PTR(-EOPNOTSUPP); }",
        }
        for name, stub in stubs.items():
            m = re.search(r"^[A-Za-z_][\w \t\*]*\b%s\s*\([^)]*\)\s*\{" % name, c, re.M)
            if m:
                i, depth = m.end(), 1
                while depth:
                    depth += {"{": 1, "}": -1}.get(c[i], 0)
                    i += 1
                c = c[:m.start()] + IF + c[m.start():i] + "\n#else\n" + stub + "\n#endif\n" + c[i:]

    if c != o: write(p, c); total += 1

# fs/exec.c preinit hooks
p = os.path.join(KR, "fs/exec.c")
if os.path.isfile(p):
    c = read(p)
    if 'ksu_setup_preinit_file' not in c:
        sig = None
        for s in ['static int __do_execve_file(int fd, struct filename *filename,',
                  'static int do_execveat_common(int fd, struct filename *filename,']:
            if s in c: sig = s; break
        if sig:
            ext = ('#ifdef CONFIG_KSU_SUSFS\n'
                   'extern int ksu_setup_preinit_file(struct filename **filename_ptr, struct user_arg_ptr *argv_user);\n'
                   'extern int ksu_preinit_handle_post_execveat(int *fd, struct filename **filename_ptr, void *argv_user,\n'
                   '\t\t\t\t\t  void *envp_user, int *flags, int *retval, int *preinit_fd);\n'
                   '#endif\n')
            start = c.index(sig)
            c = c[:start] + ext + c[start:]
            bstart = c.index(sig)
            i = c.index('{', bstart); depth = 0; bend = -1
            while i < len(c):
                if c[i] == '{': depth += 1
                elif c[i] == '}':
                    depth -= 1
                    if depth == 0: bend = i; break
                i += 1
            if bend > 0:
                body = c[bstart:bend+1]
                if 'bool is_su_session = false;' in body:
                    body = body.replace('bool is_su_session = false;', 'bool is_su_session = false;\n\tint preinit_fd = 0;', 1)
                else:
                    body = body.replace('\tint retval;', '\tint retval;\n#ifdef CONFIG_KSU_SUSFS\n\tint preinit_fd = 0;\n#endif', 1)
                if 'orig_flow:\n#endif' in body:
                    body = body.replace('orig_flow:\n#endif',
                        'orig_flow:\n#endif\n#ifdef CONFIG_KSU_SUSFS\n'
                        '\tpreinit_fd = ksu_setup_preinit_file(&filename, &argv);\n#endif', 1)
                put = '\tif (filename)\n\t\tputname(filename);'
                post = ('#ifdef CONFIG_KSU_SUSFS\n'
                        '\tif (unlikely(preinit_fd > 0))\n'
                        '\t\t(void)ksu_preinit_handle_post_execveat(&fd, &filename, (void *)&argv,\n'
                        '\t\t\t\t(void *)&envp, &flags, &retval, &preinit_fd);\n#endif\n')
                body = body.replace(put, post + put)
                c = c[:bstart] + body + c[bend+1:]
                write(p, c); total += 1

# path_hide.c (4.19 openat2 stub + weak susfs_is_fuse_dirent_sus_path stub)
p = os.path.join(KS, "feature/path_hide.c")
if os.path.isfile(p):
    c = read(p)
    if "KSU_PATH_HIDE_OPENAT2_419" not in c:
        stub = r'''
/* KSU_PATH_HIDE_OPENAT2_419 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 6, 0)
#ifndef _KSU_OPEN_HOW_STUB
#define _KSU_OPEN_HOW_STUB
struct open_how { __u64 flags; __u64 mode; __u64 resolve; };
#ifndef OPEN_HOW_SIZE_VER0
#define OPEN_HOW_SIZE_VER0 sizeof(struct open_how)
#endif
#ifndef RESOLVE_NO_XDEV
#define RESOLVE_NO_XDEV 0x01
#endif
#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02
#endif
#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04
#endif
#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH 0x08
#endif
#ifndef RESOLVE_IN_ROOT
#define RESOLVE_IN_ROOT 0x10
#endif
#ifndef RESOLVE_CACHED
#define RESOLVE_CACHED 0x20
#endif
#ifndef LOOKUP_NO_XDEV
#define LOOKUP_NO_XDEV 0
#endif
#ifndef LOOKUP_NO_MAGICLINKS
#define LOOKUP_NO_MAGICLINKS 0
#endif
#ifndef LOOKUP_NO_SYMLINKS
#define LOOKUP_NO_SYMLINKS 0
#endif
#ifndef LOOKUP_BENEATH
#define LOOKUP_BENEATH 0
#endif
#ifndef LOOKUP_IN_ROOT
#define LOOKUP_IN_ROOT 0
#endif
#ifndef LOOKUP_CACHED
#define LOOKUP_CACHED 0
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_openat2_time32
#define __NR_openat2_time32 437
#endif
#endif
#endif
/* KSU_SUSFS_FUSE_DIRENT_STUB_419 */
#if defined(CONFIG_KSU_SUSFS_SUS_PATH)
#include <linux/fs.h>
__attribute__((weak)) bool susfs_is_fuse_dirent_sus_path(struct super_block *sb, u64 ino)
{
    (void)sb; (void)ino; return false;
}
#endif
'''
        if '#include <linux/version.h>' in c:
            c = c.replace('#include <linux/version.h>', '#include <linux/version.h>\n' + stub, 1)
        else:
            c = stub + c
        write(p, c); total += 1

# selinux_hide.c clean < 5.10 stub
p = os.path.join(KS, "feature/selinux_hide.c")
if os.path.isfile(p):
    c = read(p)
    ANCHOR = "#if !defined(CONFIG_KSU_SUSFS) || defined(KSU_SUSFS_HAS_NATIVE_SELINUX_HOOKS)"
    if "KSU_SELINUX_HIDE_419_GATE" not in c and ANCHOR in c:
        idx = c.find(ANCHOR)
        head, rest = c[:idx], c[idx:]
        stub_419 = r'''/* KSU_SELINUX_HIDE_419_GATE */
bool ksu_selinux_hide_enabled __read_mostly = false;
bool ksu_selinux_hide_running __read_mostly = false;
ssize_t my_write_context(struct file *file, char *buf, size_t size) { (void)file; (void)buf; (void)size; return -EOPNOTSUPP; }
ssize_t my_write_access(struct file *file, char *buf, size_t size) { (void)file; (void)buf; (void)size; return -EOPNOTSUPP; }
void __init ksu_selinux_hide_init(void) { pr_info("selinux_hide: unavailable on pre-5.10 kernel\n"); }
void __exit ksu_selinux_hide_exit(void) {}
void ksu_selinux_hide_drop_backup_if_unused(void) {}
void ksu_selinux_hide_handle_second_stage(void) {}
void ksu_selinux_hide_handle_post_fs_data(void) {}
'''
        c = head + "#include <linux/version.h>\n#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)\n" + rest + "\n#else\n" + stub_419 + "#endif\n"
        write(p, c); total += 1

print(f"FinaSU 4.19 compatibility fixes applied to {total} file(s)")
FIXEOF
