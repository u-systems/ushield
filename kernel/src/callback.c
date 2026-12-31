#include "../include/callback.h"
#include "../include/core.h"
#include "../include/event.h"
#include "../include/policy.h"

#include <linux/cred.h>
#include <crypto/hash.h>
#include <linux/crypto.h>
#include <linux/dcache.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/mm.h>
#include <linux/task_work.h>

struct callback_cred_snapshot {
    kuid_t uid;
    kuid_t euid;
    kuid_t suid;
    kuid_t fsuid;
    kgid_t gid;
    kgid_t egid;
    kgid_t sgid;
    kgid_t fsgid;
    kernel_cap_t cap_inheritable;
    kernel_cap_t cap_permitted;
    kernel_cap_t cap_effective;
    kernel_cap_t cap_bset;
    kernel_cap_t cap_ambient;
    unsigned int securebits;
    struct group_info *group_info;
};

struct callback_slot {
    bool used;
    ushield_callback_record_t record;
    struct callback_cred_snapshot cred;
    int32_t worker_pid;
    uint64_t worker_start;
};

struct callback_cred_work {
    struct callback_head work;
    struct cred *cred;
};

static DEFINE_SPINLOCK(callback_lock);
static struct callback_slot callbacks[USHIELD_MAX_CALLBACKS];
static char callback_agent_path[USHIELD_MAX_PATH];
static uint64_t next_callback_id = 1;

static struct callback_slot *find_callback_locked(uint64_t id)
{
    for (uint32_t i = 0; i < USHIELD_MAX_CALLBACKS; i++) {
        if (callbacks[i].used && callbacks[i].record.callback_id == id)
            return &callbacks[i];
    }
    return NULL;
}

static struct callback_slot *free_callback_locked(void)
{
    for (uint32_t i = 0; i < USHIELD_MAX_CALLBACKS; i++) {
        if (!callbacks[i].used)
            return &callbacks[i];
    }
    return NULL;
}

static void release_cred_snapshot(struct callback_cred_snapshot *snap)
{
    if (snap->group_info) {
        put_group_info(snap->group_info);
        snap->group_info = NULL;
    }
}

static void capture_cred_snapshot(struct callback_cred_snapshot *snap)
{
    const struct cred *cred;

    rcu_read_lock();
    cred = current_cred();
    snap->uid = cred->uid;
    snap->euid = cred->euid;
    snap->suid = cred->suid;
    snap->fsuid = cred->fsuid;
    snap->gid = cred->gid;
    snap->egid = cred->egid;
    snap->sgid = cred->sgid;
    snap->fsgid = cred->fsgid;
    snap->cap_inheritable = cred->cap_inheritable;
    snap->cap_permitted = cred->cap_permitted;
    snap->cap_effective = cred->cap_effective;
    snap->cap_bset = cred->cap_bset;
    snap->cap_ambient = cred->cap_ambient;
    snap->securebits = cred->securebits;
    snap->group_info = get_group_info(cred->group_info);
    rcu_read_unlock();
}

static void callback_cred_work_fn(struct callback_head *head)
{
    struct callback_cred_work *work =
        container_of(head, struct callback_cred_work, work);

    commit_creds(work->cred);
    module_put(THIS_MODULE);
    kfree(work);
}

static int task_exe_path(struct task_struct *task, char *out, size_t out_len)
{
    struct mm_struct *mm;
    struct file *exe;
    char *buf;
    char *path;
    int rc = 0;

    if (!task)
        return -EINVAL;
    mm = get_task_mm(task);
    if (!mm)
        return -ENOENT;
    exe = mm->exe_file;
    if (exe)
        get_file(exe);
    mmput(mm);
    if (!exe)
        return -ENOENT;

    buf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!buf) {
        fput(exe);
        return -ENOMEM;
    }
    path = d_path(&exe->f_path, buf, PATH_MAX);
    if (IS_ERR(path))
        rc = PTR_ERR(path);
    else
        strscpy(out, path, out_len);
    kfree(buf);
    fput(exe);
    return rc;
}

static int hash_child_code(struct task_struct *child, uint64_t addr, uint64_t len,
                           uint64_t *hash_out)
{
    struct crypto_shash *tfm;
    struct shash_desc *desc;
    uint8_t digest[32];
    void *buf;
    int n;
    int rc = 0;

    if (!addr || !len || len > (1024 * 1024))
        return -EINVAL;
    buf = kmalloc(len, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;
    n = access_process_vm(child, addr, buf, len, 0);
    if (n != (int)len) {
        kfree(buf);
        return -EFAULT;
    }
    tfm = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(tfm)) {
        kfree(buf);
        return PTR_ERR(tfm);
    }
    desc = kmalloc(sizeof(*desc) + crypto_shash_descsize(tfm), GFP_KERNEL);
    if (!desc) {
        crypto_free_shash(tfm);
        kfree(buf);
        return -ENOMEM;
    }
    desc->tfm = tfm;
    rc = crypto_shash_digest(desc, buf, len, digest);
    kfree(desc);
    crypto_free_shash(tfm);
    kfree(buf);
    if (rc)
        return rc;
    memcpy(hash_out, digest, sizeof(*hash_out));
    return 0;
}

int ushield_callback_init(void)
{
    spin_lock_init(&callback_lock);
    memset(callbacks, 0, sizeof(callbacks));
    memset(callback_agent_path, 0, sizeof(callback_agent_path));
    next_callback_id = 1;
    return 0;
}

void ushield_callback_exit(void)
{
    spin_lock(&callback_lock);
    for (uint32_t i = 0; i < USHIELD_MAX_CALLBACKS; i++)
        release_cred_snapshot(&callbacks[i].cred);
    memset(callbacks, 0, sizeof(callbacks));
    memset(callback_agent_path, 0, sizeof(callback_agent_path));
    spin_unlock(&callback_lock);
}

int ushield_callback_register(ushield_callback_record_t *record)
{
    struct callback_slot *slot;
    unsigned long flags;
    uint32_t uid = current_cred()->uid.val;
    uint32_t gid = current_cred()->gid.val;
    uint64_t id = 0;

    if (!record || record->code_hash == 0)
        return -EINVAL;

    spin_lock_irqsave(&callback_lock, flags);
    if (record->callback_id == 0) {
        slot = free_callback_locked();
        if (!slot) {
            spin_unlock_irqrestore(&callback_lock, flags);
            return -ENOSPC;
        }
        id = next_callback_id++;
        slot->used = true;
        memset(&slot->record, 0, sizeof(slot->record));
        slot->record.callback_id = id;
        slot->record.code_hash = record->code_hash;
        slot->record.owner_uid = uid;
        slot->record.owner_gid = gid;
        slot->record.flags = USHIELD_CALLBACK_ACTIVE;
        slot->record.state = USHIELD_CALLBACK_ACTIVE;
        capture_cred_snapshot(&slot->cred);
    } else {
        slot = find_callback_locked(record->callback_id);
        if (!slot || slot->record.owner_uid != uid) {
            spin_unlock_irqrestore(&callback_lock, flags);
            return -ENOENT;
        }
        release_cred_snapshot(&slot->cred);
        capture_cred_snapshot(&slot->cred);
        slot->record.code_hash = record->code_hash;
        slot->record.flags = USHIELD_CALLBACK_ACTIVE;
        slot->record.state = USHIELD_CALLBACK_ACTIVE;
        slot->worker_pid = 0;
        slot->worker_start = 0;
        id = slot->record.callback_id;
    }
    *record = slot->record;
    spin_unlock_irqrestore(&callback_lock, flags);

    ushield_produce_event_sys(USHIELD_EVENT_CALLBACK_REGISTER,
                              "callback %llu hash 0x%llx owner %u:%u by pid %d\n",
                              (unsigned long long)id,
                              (unsigned long long)record->code_hash, uid, gid, current->pid);
    return 0;
}

int ushield_callback_agent_set(const ushield_callback_agent_t *agent)
{
    unsigned long flags;

    if (!agent || agent->flags || agent->path[0] != '/' || agent->path[0] == '\0')
        return -EINVAL;
    if (current_cred()->uid.val != 0 && !ushield_policy_engine_is_current())
        return -EPERM;

    spin_lock_irqsave(&callback_lock, flags);
    strscpy(callback_agent_path, agent->path, sizeof(callback_agent_path));
    spin_unlock_irqrestore(&callback_lock, flags);

    ushield_produce_event_sys(USHIELD_EVENT_CALLBACK_AGENT,
                              "callback agent path set to '%s' by pid %d\n", agent->path,
                              current->pid);
    return 0;
}

int ushield_callback_launch(const ushield_callback_launch_t *launch)
{
    struct callback_slot *slot;
    struct task_struct *child = NULL;
    struct task_struct *parent = NULL;
    char parent_path[USHIELD_MAX_PATH];
    unsigned long flags;
    uint32_t owner_uid;
    uint32_t owner_gid;
    int rc = 0;

    if (!launch || launch->flags || launch->child_pid <= 0)
        return -EINVAL;
    if (!ushield_policy_engine_is_current())
        return -EPERM;

    spin_lock_irqsave(&callback_lock, flags);
    slot = find_callback_locked(launch->callback_id);
    if (!slot || !(slot->record.flags & USHIELD_CALLBACK_ACTIVE) ||
        (slot->record.flags & USHIELD_CALLBACK_LAUNCHED) ||
        slot->record.code_hash != launch->code_hash || callback_agent_path[0] == '\0') {
        spin_unlock_irqrestore(&callback_lock, flags);
        ushield_produce_event_alarm(0, 0, "callback launch rejected for id %llu\n",
                                    (unsigned long long)launch->callback_id);
        return -EPERM;
    }
    owner_uid = slot->record.owner_uid;
    owner_gid = slot->record.owner_gid;
    spin_unlock_irqrestore(&callback_lock, flags);

    rcu_read_lock();
    child = pid_task(find_vpid(launch->child_pid), PIDTYPE_PID);
    if (child)
        get_task_struct(child);
    if (child) {
        parent = rcu_dereference(child->real_parent);
        if (parent)
            get_task_struct(parent);
    }
    rcu_read_unlock();

    if (!child) {
        rc = -ESRCH;
        goto out;
    }
    if (child->start_time != launch->child_start || child->pid != child->tgid) {
        rc = -EINVAL;
        goto out;
    }
    if (!parent) {
        rc = -ESRCH;
        goto out;
    }
    rc = task_exe_path(parent, parent_path, sizeof(parent_path));
    if (rc)
        goto out;
    if (strncmp(parent_path, callback_agent_path, sizeof(parent_path)) != 0) {
        rc = -EPERM;
        goto out;
    }

    (void)owner_uid;
    (void)owner_gid;

    {
        uint64_t actual_hash = 0;
        rc = hash_child_code(child, launch->code_addr, launch->code_len, &actual_hash);
        if (rc)
            goto out;
        if (actual_hash != launch->code_hash) {
            rc = -EKEYREJECTED;
            goto out;
        }
        rc = ushield_core_page_protect(child->pid, child->start_time, launch->code_addr,
                                       launch->code_len,
                                       USHIELD_PAGE_READ | USHIELD_PAGE_EXEC);
        if (rc)
            goto out;
    }
    {
        struct callback_cred_work *work;
        struct cred *new;

        work = kmalloc(sizeof(*work), GFP_KERNEL);
        if (!work) {
            rc = -ENOMEM;
            goto out;
        }
        new = prepare_creds();
        if (!new) {
            kfree(work);
            rc = -ENOMEM;
            goto out;
        }
        spin_lock_irqsave(&callback_lock, flags);
        slot = find_callback_locked(launch->callback_id);
        if (!slot) {
            spin_unlock_irqrestore(&callback_lock, flags);
            abort_creds(new);
            kfree(work);
            rc = -ENOENT;
            goto out;
        }
        new->uid = slot->cred.uid;
        new->euid = slot->cred.euid;
        new->suid = slot->cred.suid;
        new->fsuid = slot->cred.fsuid;
        new->gid = slot->cred.gid;
        new->egid = slot->cred.egid;
        new->sgid = slot->cred.sgid;
        new->fsgid = slot->cred.fsgid;
        new->cap_inheritable = slot->cred.cap_inheritable;
        new->cap_permitted = slot->cred.cap_permitted;
        new->cap_effective = slot->cred.cap_effective;
        new->cap_bset = slot->cred.cap_bset;
        new->cap_ambient = slot->cred.cap_ambient;
        new->securebits = slot->cred.securebits;
        set_groups(new, get_group_info(slot->cred.group_info));
        spin_unlock_irqrestore(&callback_lock, flags);
        if (!try_module_get(THIS_MODULE)) {
            abort_creds(new);
            kfree(work);
            rc = -ENODEV;
            goto out;
        }
        init_task_work(&work->work, callback_cred_work_fn);
        work->cred = new;
        if (task_work_add(child, &work->work, TWA_RESUME)) {
            module_put(THIS_MODULE);
            abort_creds(new);
            kfree(work);
            rc = -ESRCH;
            goto out;
        }
    }

    spin_lock_irqsave(&callback_lock, flags);
    slot = find_callback_locked(launch->callback_id);
    if (!slot || (slot->record.flags & USHIELD_CALLBACK_LAUNCHED)) {
        spin_unlock_irqrestore(&callback_lock, flags);
        rc = -EALREADY;
        goto out;
    }
    slot->record.flags |= USHIELD_CALLBACK_LAUNCHED | USHIELD_CALLBACK_VALIDATED;
    slot->record.state = slot->record.flags;
    slot->worker_pid = launch->child_pid;
    slot->worker_start = launch->child_start;
    spin_unlock_irqrestore(&callback_lock, flags);

    ushield_produce_event_sys(USHIELD_EVENT_CALLBACK_LAUNCH,
                              "callback %llu validated worker pid %d start %llu\n",
                              (unsigned long long)launch->callback_id, launch->child_pid,
                              (unsigned long long)launch->child_start);
out:
    if (parent)
        put_task_struct(parent);
    if (child)
        put_task_struct(child);
    if (rc)
        ushield_produce_event_alarm(0, 0, "callback %llu launch failed: %d\n",
                                    (unsigned long long)launch->callback_id, rc);
    return rc;
}

int ushield_callback_query(ushield_callback_record_t *record)
{
    struct callback_slot *slot;
    unsigned long flags;

    if (!record)
        return -EINVAL;
    spin_lock_irqsave(&callback_lock, flags);
    slot = find_callback_locked(record->callback_id);
    if (!slot || (slot->record.owner_uid != current_cred()->uid.val &&
                  current_cred()->uid.val != 0 && !ushield_policy_engine_is_current())) {
        spin_unlock_irqrestore(&callback_lock, flags);
        return -ENOENT;
    }
    *record = slot->record;
    spin_unlock_irqrestore(&callback_lock, flags);
    return 0;
}

int ushield_callback_revoke(uint64_t callback_id)
{
    struct callback_slot *slot;
    unsigned long flags;

    spin_lock_irqsave(&callback_lock, flags);
    slot = find_callback_locked(callback_id);
    if (!slot || (slot->record.owner_uid != current_cred()->uid.val &&
                  current_cred()->uid.val != 0 && !ushield_policy_engine_is_current())) {
        spin_unlock_irqrestore(&callback_lock, flags);
        return -ENOENT;
    }
    release_cred_snapshot(&slot->cred);
    slot->record.flags = 0;
    slot->record.state = 0;
    spin_unlock_irqrestore(&callback_lock, flags);

    ushield_produce_event_sys(USHIELD_EVENT_CALLBACK_REVOKE,
                              "callback %llu revoked by pid %d\n",
                              (unsigned long long)callback_id, current->pid);
    return 0;
}

int ushield_callback_stop(uint64_t callback_id)
{
    struct callback_slot *slot;
    struct task_struct *task;
    char caller_path[USHIELD_MAX_PATH];
    int32_t pid = 0;
    uint64_t start = 0;
    unsigned long flags;
    bool allowed = false;
    int rc = 0;

    spin_lock_irqsave(&callback_lock, flags);
    slot = find_callback_locked(callback_id);
    if (!slot || !(slot->record.flags & USHIELD_CALLBACK_LAUNCHED) || slot->worker_pid <= 0) {
        spin_unlock_irqrestore(&callback_lock, flags);
        return -ENOENT;
    }
    pid = slot->worker_pid;
    start = slot->worker_start;
    if (current_cred()->uid.val == 0 || ushield_policy_engine_is_current())
        allowed = true;
    spin_unlock_irqrestore(&callback_lock, flags);

    if (!allowed) {
        rc = task_exe_path(current, caller_path, sizeof(caller_path));
        if (rc)
            return rc;
        spin_lock_irqsave(&callback_lock, flags);
        allowed = callback_agent_path[0] != '\0' &&
                  strncmp(caller_path, callback_agent_path, sizeof(caller_path)) == 0;
        spin_unlock_irqrestore(&callback_lock, flags);
        if (!allowed)
            return -EPERM;
    }

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task)
        get_task_struct(task);
    rcu_read_unlock();
    if (!task)
        return -ESRCH;
    if (task->start_time != start) {
        put_task_struct(task);
        return -ESRCH;
    }
    rc = send_sig(SIGKILL, task, 0);
    put_task_struct(task);
    if (rc == 0)
        ushield_produce_event_sys(USHIELD_EVENT_CALLBACK_REVOKE,
                                  "callback %llu worker %d stopped by pid %d\n",
                                  (unsigned long long)callback_id, pid, current->pid);
    return rc;
}
