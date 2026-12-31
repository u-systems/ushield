#include "../include/policy.h"
#include "../include/event.h"
#include "../include/internals.h"

#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/wait.h>

struct command_slot {
    bool used;
    bool delivered;
    bool completed;
    ushield_command_t cmd;
    ushield_command_result_t result;
};

struct cache_slot {
    bool used;
    ushield_policy_cache_entry_t entry;
};

static DEFINE_SPINLOCK(policy_lock);
static DECLARE_WAIT_QUEUE_HEAD(command_wait);
static struct command_slot command_slots[USHIELD_MAX_PENDING_COMMANDS];
static ushield_delegation_t delegations[USHIELD_MAX_DELEGATIONS];
static struct cache_slot policy_cache[USHIELD_MAX_POLICY_CACHE];
static ushield_pe_info_t policy_engine;
static uint32_t policy_generation;
static uint64_t next_command_id = 1;
static uint64_t next_delegation_id = 1;
static uint64_t next_cache_id = 1;

static bool task_alive(pid_t pid, uint64_t start_time)
{
    struct task_struct *task;
    bool alive = false;

    if (pid <= 0)
        return false;

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task && task->start_time == start_time)
        alive = true;
    rcu_read_unlock();
    return alive;
}

static bool pe_current_locked(void)
{
    return policy_engine.active && policy_engine.pid == current->tgid &&
           policy_engine.start_time == current->group_leader->start_time;
}

static int current_exe_path(char *out, size_t out_len)
{
    struct file *exe;
    char *buf;
    char *path;
    int rc = 0;

    if (!current->mm || !current->mm->exe_file)
        return -ENOENT;

    exe = current->mm->exe_file;
    buf = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;

    path = d_path(&exe->f_path, buf, PATH_MAX);
    if (IS_ERR(path)) {
        rc = PTR_ERR(path);
    } else {
        strscpy(out, path, out_len);
    }
    kfree(buf);
    return rc;
}

static int check_exe_file(struct file *exe)
{
    struct inode *inode;

    if (!exe)
        return -ENOENT;
    inode = file_inode(exe);
    if (!inode || !S_ISREG(inode->i_mode))
        return -EINVAL;
    /* The path is the token only if the executable cannot be replaced by a
     * group or other user. root can still replace it deliberately. */
    if (inode->i_mode & (S_IWGRP | S_IWOTH))
        return -EPERM;
    return 0;
}

static struct command_slot *find_command_locked(uint64_t id)
{
    for (uint32_t i = 0; i < USHIELD_MAX_PENDING_COMMANDS; i++) {
        if (command_slots[i].used && command_slots[i].cmd.request_id == id)
            return &command_slots[i];
    }
    return NULL;
}

static bool command_available(void)
{
    bool available = false;
    unsigned long flags;

    spin_lock_irqsave(&policy_lock, flags);
    for (uint32_t i = 0; i < USHIELD_MAX_PENDING_COMMANDS; i++) {
        if (command_slots[i].used && !command_slots[i].delivered) {
            available = true;
            break;
        }
    }
    spin_unlock_irqrestore(&policy_lock, flags);
    return available;
}

static bool command_completed_for_current(uint64_t id)
{
    struct command_slot *slot;
    bool ready = false;
    unsigned long flags;

    spin_lock_irqsave(&policy_lock, flags);
    slot = find_command_locked(id);
    if (slot && slot->completed && slot->cmd.submitter_pid == current->pid &&
        slot->cmd.submitter_start == current->start_time)
        ready = true;
    spin_unlock_irqrestore(&policy_lock, flags);
    return ready;
}

static struct command_slot *free_command_locked(void)
{
    for (uint32_t i = 0; i < USHIELD_MAX_PENDING_COMMANDS; i++) {
        if (!command_slots[i].used)
            return &command_slots[i];
    }
    /* Reap a completed command whose submitter is gone. This is bounded work
     * done only when the ring is otherwise full. */
    for (uint32_t i = 0; i < USHIELD_MAX_PENDING_COMMANDS; i++) {
        struct command_slot *slot = &command_slots[i];
        if (slot->used && slot->completed &&
            !task_alive(slot->cmd.submitter_pid, slot->cmd.submitter_start)) {
            memset(slot, 0, sizeof(*slot));
            return slot;
        }
    }
    return NULL;
}

static void drop_commands_locked(void)
{
    for (uint32_t i = 0; i < USHIELD_MAX_PENDING_COMMANDS; i++) {
        struct command_slot *slot = &command_slots[i];
        if (!slot->used)
            continue;
        slot->delivered = true;
        slot->completed = true;
        slot->result.request_id = slot->cmd.request_id;
        slot->result.status = -ECANCELED;
        slot->result.data_len = 0;
        slot->result.flags = 0;
    }
}

static ushield_delegation_t *find_delegation_locked(uint64_t id)
{
    for (uint32_t i = 0; i < USHIELD_MAX_DELEGATIONS; i++) {
        if (delegations[i].id == id && (delegations[i].flags & USHIELD_DELEGATE_ACTIVE))
            return &delegations[i];
    }
    return NULL;
}

static ushield_delegation_t *free_delegation_locked(void)
{
    for (uint32_t i = 0; i < USHIELD_MAX_DELEGATIONS; i++) {
        if (delegations[i].id == 0)
            return &delegations[i];
    }
    return NULL;
}

static struct cache_slot *find_cache_locked(uint64_t id)
{
    for (uint32_t i = 0; i < USHIELD_MAX_POLICY_CACHE; i++) {
        if (policy_cache[i].used && policy_cache[i].entry.id == id)
            return &policy_cache[i];
    }
    return NULL;
}

static struct cache_slot *free_cache_locked(void)
{
    for (uint32_t i = 0; i < USHIELD_MAX_POLICY_CACHE; i++) {
        if (!policy_cache[i].used)
            return &policy_cache[i];
    }
    return NULL;
}

static void clear_cache_locked(void)
{
    memset(policy_cache, 0, sizeof(policy_cache));
}

static int validate_delegation(const ushield_delegation_t *cap, uint64_t now)
{
    if (!cap)
        return -EINVAL;
    if (cap->scope_kind != USHIELD_DELEGATE_SCOPE_BOX &&
        cap->scope_kind != USHIELD_DELEGATE_SCOPE_TASK)
        return -EINVAL;
    if (cap->operation_class == 0)
        return -EINVAL;
    if (cap->rights == 0 || (cap->rights & ~USHIELD_PERM_ALL))
        return -EINVAL;
    if (cap->expires_ns && cap->expires_ns <= now)
        return -EINVAL;
    if (cap->flags & ~USHIELD_DELEGATE_ACTIVE)
        return -EINVAL;
    return 0;
}

int ushield_policy_plane_init(void)
{
    memset(command_slots, 0, sizeof(command_slots));
    memset(delegations, 0, sizeof(delegations));
    memset(policy_cache, 0, sizeof(policy_cache));
    memset(&policy_engine, 0, sizeof(policy_engine));
    policy_engine.pid = -1;
    policy_generation = 0;
    next_command_id = 1;
    next_delegation_id = 1;
    next_cache_id = 1;
    return 0;
}

void ushield_policy_plane_exit(void)
{
    unsigned long flags;

    spin_lock_irqsave(&policy_lock, flags);
    drop_commands_locked();
    policy_engine.active = 0;
    policy_engine.pid = -1;
    policy_generation = 0;
    clear_cache_locked();
    memset(delegations, 0, sizeof(delegations));
    spin_unlock_irqrestore(&policy_lock, flags);
    wake_up_interruptible_all(&command_wait);
}

int ushield_policy_engine_register(const ushield_pe_register_t *req)
{
    char actual[USHIELD_MAX_PATH];
    unsigned long flags;
    uint32_t uid = current_cred()->uid.val;
    int rc;

    if (!req || req->flags || req->path[0] == '\0')
        return -EINVAL;

    rc = current_exe_path(actual, sizeof(actual));
    if (rc)
        return rc;
    if (strncmp(actual, req->path, sizeof(actual)) != 0) {
        ushield_produce_event_fmt(USHIELD_EVENT_PE_REJECT, 0, 0, cp,
                                  current_cred()->uid.val,
                                  "policy engine path mismatch: '%s' != '%s'\n", actual,
                                  req->path);
        return -EINVAL;
    }
    rc = check_exe_file(current->mm->exe_file);
    if (rc) {
        ushield_produce_event_fmt(USHIELD_EVENT_PE_REJECT, 0, 0, cp,
                                  current_cred()->uid.val,
                                  "policy engine path '%s' is writable by group/other\n",
                                  actual);
        return rc;
    }

    spin_lock_irqsave(&policy_lock, flags);
    if (policy_engine.active && task_alive(policy_engine.pid, policy_engine.start_time) &&
        !pe_current_locked()) {
        spin_unlock_irqrestore(&policy_lock, flags);
        ushield_produce_event_fmt(USHIELD_EVENT_PE_REJECT, 0, 0, cp,
                                  current_cred()->uid.val,
                                  "policy engine %d still alive, refusing pid %d\n",
                                  policy_engine.pid, current->pid);
        return -EBUSY;
    }
    policy_engine.active = 1;
    policy_engine.pid = current->tgid;
    policy_engine.start_time = current->group_leader->start_time;
    policy_engine.uid = uid;
    strscpy(policy_engine.path, actual, sizeof(policy_engine.path));
    policy_generation = 0;
    clear_cache_locked();
    spin_unlock_irqrestore(&policy_lock, flags);

    ushield_produce_event_sys(USHIELD_EVENT_PE_REGISTER,
                              "policy engine pid %d registered path '%s'\n", current->pid,
                              actual);
    return 0;
}

int ushield_policy_engine_evict(void)
{
    unsigned long flags;
    uint32_t uid = current_cred()->uid.val;

    spin_lock_irqsave(&policy_lock, flags);
    if (!policy_engine.active) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -ENOENT;
    }
    if (uid != 0 && !pe_current_locked()) {
        spin_unlock_irqrestore(&policy_lock, flags);
        ushield_produce_event_fmt(USHIELD_EVENT_PE_REJECT, 0, 0, cp,
                                  current_cred()->uid.val,
                                  "policy engine evict denied by pid %d\n", current->pid);
        return -EPERM;
    }
    drop_commands_locked();
    policy_engine.active = 0;
    policy_engine.pid = -1;
    policy_engine.start_time = 0;
    policy_generation = 0;
    clear_cache_locked();
    spin_unlock_irqrestore(&policy_lock, flags);
    wake_up_interruptible_all(&command_wait);

    ushield_produce_event_sys(USHIELD_EVENT_PE_EVICT, "policy engine evicted by pid %d\n",
                              current->pid);
    return 0;
}

bool ushield_policy_engine_active(void)
{
    bool active;
    unsigned long flags;

    spin_lock_irqsave(&policy_lock, flags);
    active = policy_engine.active && task_alive(policy_engine.pid, policy_engine.start_time);
    spin_unlock_irqrestore(&policy_lock, flags);
    return active;
}

bool ushield_policy_engine_is_current(void)
{
    bool current_pe;
    unsigned long flags;

    spin_lock_irqsave(&policy_lock, flags);
    current_pe = pe_current_locked();
    spin_unlock_irqrestore(&policy_lock, flags);
    return current_pe;
}

int ushield_policy_engine_info(ushield_pe_info_t *out)
{
    unsigned long flags;

    if (!out)
        return -EINVAL;
    memset(out, 0, sizeof(*out));
    out->pid = -1;

    spin_lock_irqsave(&policy_lock, flags);
    if (policy_engine.active && !task_alive(policy_engine.pid, policy_engine.start_time))
        policy_engine.active = 0;
    if (policy_engine.active) {
        out->active = 1;
        out->pid = policy_engine.pid;
        out->start_time = policy_engine.start_time;
        out->uid = policy_engine.uid;
        strscpy(out->path, policy_engine.path, sizeof(out->path));
    }
    spin_unlock_irqrestore(&policy_lock, flags);
    return 0;
}

int ushield_command_submit(ushield_command_t *cmd)
{
    struct command_slot *slot;
    unsigned long flags;
    uint32_t uid = current_cred()->uid.val;

    if (!cmd || cmd->data_len > USHIELD_MAX_COMMAND_DATA)
        return -EINVAL;

    spin_lock_irqsave(&policy_lock, flags);
    if (!policy_engine.active || !task_alive(policy_engine.pid, policy_engine.start_time)) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -ENODEV;
    }
    slot = free_command_locked();
    if (!slot) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -ENOSPC;
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->cmd = *cmd;
    slot->cmd.request_id = next_command_id++;
    slot->cmd.status = 0;
    slot->cmd.submitter_pid = current->pid;
    slot->cmd.submitter_start = current->start_time;
    slot->cmd.submitter_uid = uid;
    cmd->request_id = slot->cmd.request_id;
    cmd->submitter_pid = slot->cmd.submitter_pid;
    cmd->submitter_start = slot->cmd.submitter_start;
    cmd->submitter_uid = slot->cmd.submitter_uid;
    spin_unlock_irqrestore(&policy_lock, flags);

    wake_up_interruptible_all(&command_wait);
    ushield_produce_event_sys(USHIELD_EVENT_COMMAND_SUBMIT,
                              "command %llu (kind %u, %u bytes) from pid %d\n",
                              (unsigned long long)cmd->request_id, cmd->kind, cmd->data_len,
                              current->pid);
    return 0;
}

int ushield_pe_recv(ushield_command_t *cmd)
{
    struct command_slot *slot = NULL;
    unsigned long flags;
    int wait_rc;

    if (!cmd)
        return -EINVAL;

    spin_lock_irqsave(&policy_lock, flags);
    if (!pe_current_locked()) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -EPERM;
    }
    spin_unlock_irqrestore(&policy_lock, flags);

    wait_rc = wait_event_interruptible_timeout(command_wait, command_available(),
                                               msecs_to_jiffies(1000));
    if (wait_rc < 0)
        return wait_rc;
    if (wait_rc == 0)
        return -EAGAIN;

    spin_lock_irqsave(&policy_lock, flags);
    if (!pe_current_locked()) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -EPERM;
    }
    for (uint32_t i = 0; i < USHIELD_MAX_PENDING_COMMANDS; i++) {
        if (command_slots[i].used && !command_slots[i].delivered) {
            slot = &command_slots[i];
            break;
        }
    }
    if (!slot) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -EAGAIN;
    }
    slot->delivered = true;
    *cmd = slot->cmd;
    spin_unlock_irqrestore(&policy_lock, flags);

    ushield_produce_event_sys(USHIELD_EVENT_COMMAND_DELIVER,
                              "command %llu delivered to policy engine\n",
                              (unsigned long long)cmd->request_id);
    return 0;
}

int ushield_pe_reply(const ushield_command_result_t *result)
{
    struct command_slot *slot;
    unsigned long flags;

    if (!result || result->request_id == 0 || result->data_len > USHIELD_MAX_COMMAND_DATA)
        return -EINVAL;

    spin_lock_irqsave(&policy_lock, flags);
    if (!pe_current_locked()) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -EPERM;
    }
    slot = find_command_locked(result->request_id);
    if (!slot || !slot->delivered || slot->completed) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -ENOENT;
    }
    slot->completed = true;
    slot->result = *result;
    slot->result.request_id = result->request_id;
    slot->result.data_len = result->data_len;
    spin_unlock_irqrestore(&policy_lock, flags);

    wake_up_interruptible_all(&command_wait);
    ushield_produce_event_sys(USHIELD_EVENT_COMMAND_REPLY,
                              "command %llu replied status %d\n",
                              (unsigned long long)result->request_id, result->status);
    return 0;
}

int ushield_command_result(ushield_command_result_t *result)
{
    struct command_slot *slot;
    unsigned long flags;
    int wait_rc;

    if (!result || result->request_id == 0)
        return -EINVAL;

    spin_lock_irqsave(&policy_lock, flags);
    slot = find_command_locked(result->request_id);
    if (!slot || slot->cmd.submitter_pid != current->pid ||
        slot->cmd.submitter_start != current->start_time) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -ENOENT;
    }
    spin_unlock_irqrestore(&policy_lock, flags);

    wait_rc = wait_event_interruptible_timeout(
        command_wait, command_completed_for_current(result->request_id), msecs_to_jiffies(5000));
    if (wait_rc < 0)
        return wait_rc;

    spin_lock_irqsave(&policy_lock, flags);
    slot = find_command_locked(result->request_id);
    if (!slot || slot->cmd.submitter_pid != current->pid ||
        slot->cmd.submitter_start != current->start_time) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -ENOENT;
    }
    if (!slot->completed) {
        spin_unlock_irqrestore(&policy_lock, flags);
        return -ETIMEDOUT;
    }
    *result = slot->result;
    slot->used = false;
    spin_unlock_irqrestore(&policy_lock, flags);
    return 0;
}

int ushield_delegation_apply(ushield_delegation_request_t *req)
{
    ushield_delegation_t *slot;
    unsigned long flags;
    uint64_t now = ktime_get_ns();
    int rc = 0;

    if (!req)
        return -EINVAL;
    if (current_cred()->uid.val != 0 && !ushield_is_supervisor_current()) {
        ushield_produce_event_fmt(USHIELD_EVENT_DELEGATION_DENY, 0, 0, cp,
                                  current_cred()->uid.val,
                                  "delegation op %u denied by pid %d\n", req->op,
                                  current->pid);
        return -EPERM;
    }

    spin_lock_irqsave(&policy_lock, flags);
    switch (req->op) {
    case USHIELD_DELEGATE_OP_SET:
        rc = validate_delegation(&req->capability, now);
        if (rc)
            break;
        if (req->capability.id == 0) {
            slot = free_delegation_locked();
            if (!slot) {
                rc = -ENOSPC;
                break;
            }
            *slot = req->capability;
            slot->id = next_delegation_id++;
            slot->flags = USHIELD_DELEGATE_ACTIVE;
            req->capability = *slot;
        } else {
            slot = find_delegation_locked(req->capability.id);
            if (!slot) {
                rc = -ENOENT;
                break;
            }
            *slot = req->capability;
            slot->flags = USHIELD_DELEGATE_ACTIVE;
            req->capability = *slot;
        }
        break;
    case USHIELD_DELEGATE_OP_REVOKE:
        slot = find_delegation_locked(req->capability.id);
        if (!slot) {
            rc = -ENOENT;
            break;
        }
        slot->flags = 0;
        break;
    case USHIELD_DELEGATE_OP_QUERY:
        slot = find_delegation_locked(req->capability.id);
        if (!slot) {
            rc = -ENOENT;
            break;
        }
        req->capability = *slot;
        break;
    default:
        rc = -EINVAL;
        break;
    }
    spin_unlock_irqrestore(&policy_lock, flags);

    if (rc == 0) {
        if (req->op == USHIELD_DELEGATE_OP_REVOKE)
            ushield_produce_event_sys(USHIELD_EVENT_DELEGATION_REVOKE,
                                      "delegation %llu revoked\n",
                                      (unsigned long long)req->capability.id);
        else if (req->op == USHIELD_DELEGATE_OP_SET)
            ushield_produce_event_sys(USHIELD_EVENT_DELEGATION_SET,
                                      "delegation %llu set by pid %d\n",
                                      (unsigned long long)req->capability.id, current->pid);
    } else {
        ushield_produce_event_fmt(USHIELD_EVENT_DELEGATION_DENY, 0, 0, cp,
                                  current_cred()->uid.val, "delegation rejected: %d\n", rc);
    }
    return rc;
}

static bool delegation_authorized_locked(uint32_t scope_kind, uint32_t scope_id, uint32_t task_id,
                                         uint32_t operation_class, uint32_t operation_id,
                                         uint32_t object_type, uint64_t object_id, uint32_t rights,
                                         uint64_t size)
{
    uint64_t now = ktime_get_ns();

    if (rights == 0)
        return false;
    for (uint32_t i = 0; i < USHIELD_MAX_DELEGATIONS; i++) {
        ushield_delegation_t *cap = &delegations[i];
        if (!(cap->flags & USHIELD_DELEGATE_ACTIVE))
            continue;
        if (cap->expires_ns && cap->expires_ns <= now)
            continue;
        if (cap->scope_kind != scope_kind || cap->scope_id != scope_id)
            continue;
        if (cap->scope_kind == USHIELD_DELEGATE_SCOPE_TASK && cap->task_id != task_id)
            continue;
        if (cap->operation_class != operation_class || cap->operation_id != operation_id)
            continue;
        if (cap->object_type != object_type || cap->object_id != object_id)
            continue;
        if ((cap->rights & rights) != rights)
            continue;
        if (cap->max_size && size > cap->max_size)
            continue;
        return true;
    }
    return false;
}

bool ushield_delegation_authorized(uint32_t scope_kind, uint32_t scope_id, uint32_t task_id,
                                   uint32_t operation_class, uint32_t operation_id,
                                   uint32_t object_type, uint64_t object_id, uint32_t rights,
                                   uint64_t size)
{
    bool allowed;
    unsigned long flags;

    spin_lock_irqsave(&policy_lock, flags);
    allowed = delegation_authorized_locked(scope_kind, scope_id, task_id, operation_class,
                                           operation_id, object_type, object_id, rights, size);
    spin_unlock_irqrestore(&policy_lock, flags);
    return allowed;
}

int ushield_policy_generation_set(uint32_t generation)
{
    unsigned long flags;
    int rc = 0;

    if (generation == 0)
        return -EINVAL;

    spin_lock_irqsave(&policy_lock, flags);
    if (!pe_current_locked()) {
        rc = -EPERM;
        goto out;
    }
    if (generation < policy_generation) {
        rc = -EINVAL;
        goto out;
    }
    if (generation > policy_generation) {
        clear_cache_locked();
        policy_generation = generation;
    }
out:
    spin_unlock_irqrestore(&policy_lock, flags);
    if (rc == 0)
        ushield_produce_event_sys(USHIELD_EVENT_POLICY_GENERATION,
                                  "policy generation %u by pid %d\n", generation, current->pid);
    return rc;
}

int ushield_policy_cache_install(ushield_policy_cache_entry_t *entry)
{
    struct cache_slot *slot;
    unsigned long flags;
    uint32_t action;
    uint64_t now = ktime_get_ns();
    int rc = 0;

    if (!entry || entry->scope_kind == 0 || entry->resource == USHIELD_RES_NONE)
        return -EINVAL;
    if (entry->scope_kind != USHIELD_DELEGATE_SCOPE_BOX &&
        entry->scope_kind != USHIELD_DELEGATE_SCOPE_TASK)
        return -EINVAL;
    if (entry->flags & ~USHIELD_CACHE_ACTIVE)
        return -EINVAL;
    if (entry->expires_ns && entry->expires_ns <= now)
        return -EINVAL;
    action = entry->action;
    if (action == USHIELD_ACTION_NONE ||
        (action & ~(USHIELD_ACTION_ALLOW | USHIELD_ACTION_DENY | USHIELD_ACTION_EMULATE |
                    USHIELD_ACTION_HOOK | USHIELD_ACTION_KILL | USHIELD_ACTION_LOG)))
        return -EINVAL;

    spin_lock_irqsave(&policy_lock, flags);
    if (!pe_current_locked()) {
        rc = -EPERM;
        goto out;
    }
    if (policy_generation == 0 || entry->generation != policy_generation) {
        rc = -ESTALE;
        goto out;
    }
    if (action & (USHIELD_ACTION_ALLOW | USHIELD_ACTION_HOOK)) {
        if (entry->rights == 0 ||
            !delegation_authorized_locked(entry->scope_kind, entry->scope_id, entry->task_id,
                                          entry->resource, entry->operation, entry->object_type,
                                          entry->object_id, entry->rights, entry->size)) {
            rc = -EPERM;
            goto out;
        }
    }
    if (entry->id == 0) {
        slot = free_cache_locked();
        if (!slot) {
            rc = -ENOSPC;
            goto out;
        }
        entry->id = next_cache_id++;
        entry->flags |= USHIELD_CACHE_ACTIVE;
        slot->used = true;
        slot->entry = *entry;
    } else {
        slot = find_cache_locked(entry->id);
        if (!slot) {
            rc = -ENOENT;
            goto out;
        }
        entry->flags |= USHIELD_CACHE_ACTIVE;
        slot->entry = *entry;
    }
out:
    spin_unlock_irqrestore(&policy_lock, flags);
    if (rc == 0)
        ushield_produce_event_sys(USHIELD_EVENT_POLICY_CACHE_SET,
                                  "cache entry %llu generation %u action 0x%02x by pid %d\n",
                                  (unsigned long long)entry->id, entry->generation, entry->action,
                                  current->pid);
    else
        ushield_produce_event_alarm(0, 0, "cache install rejected: %d\n", rc);
    return rc;
}

int ushield_policy_cache_revoke(uint64_t id)
{
    struct cache_slot *slot;
    unsigned long flags;
    int rc = 0;

    spin_lock_irqsave(&policy_lock, flags);
    if (!pe_current_locked()) {
        rc = -EPERM;
        goto out;
    }
    slot = find_cache_locked(id);
    if (!slot) {
        rc = -ENOENT;
        goto out;
    }
    slot->entry.flags = 0;
    slot->used = false;
    memset(slot, 0, sizeof(*slot));
out:
    spin_unlock_irqrestore(&policy_lock, flags);
    if (rc == 0)
        ushield_produce_event_sys(USHIELD_EVENT_POLICY_CACHE_REVOKE,
                                  "cache entry %llu revoked\n", (unsigned long long)id);
    return rc;
}

int ushield_policy_cache_flush(void)
{
    unsigned long flags;
    int rc = 0;

    spin_lock_irqsave(&policy_lock, flags);
    if (!pe_current_locked()) {
        rc = -EPERM;
        goto out;
    }
    clear_cache_locked();
    policy_generation = 0;
out:
    spin_unlock_irqrestore(&policy_lock, flags);
    if (rc == 0)
        ushield_produce_event_sys(USHIELD_EVENT_POLICY_CACHE_FLUSH,
                                  "policy cache flushed by pid %d\n", current->pid);
    return rc;
}

int ushield_policy_check(ushield_policy_check_t *req)
{
    unsigned long flags;
    uint32_t action = USHIELD_ACTION_DENY | USHIELD_ACTION_KILL;
    int32_t result = -EPERM;
    uint64_t now = ktime_get_ns();

    if (!req)
        return -EINVAL;

    spin_lock_irqsave(&policy_lock, flags);
    if (policy_engine.active && policy_generation != 0) {
        for (uint32_t pass = 0; pass < 2; pass++) {
            for (uint32_t i = 0; i < USHIELD_MAX_POLICY_CACHE; i++) {
                ushield_policy_cache_entry_t *e = &policy_cache[i].entry;
                if (!policy_cache[i].used || !(e->flags & USHIELD_CACHE_ACTIVE))
                    continue;
                if (e->generation != policy_generation)
                    continue;
                if (e->expires_ns && e->expires_ns <= now)
                    continue;
                if (e->scope_kind != req->scope_kind || e->scope_id != req->scope_id)
                    continue;
                if (e->scope_kind == USHIELD_DELEGATE_SCOPE_TASK) {
                    if (pass != 0 || e->task_id != req->task_id)
                        continue;
                } else if (pass != 1) {
                    continue;
                }
                if (e->resource != req->resource || e->operation != req->operation ||
                    e->object_type != req->object_type || e->object_id != req->object_id)
                    continue;
                if ((e->rights & req->rights) != req->rights)
                    continue;
                if (e->size && req->size > e->size)
                    continue;
                action = e->action;
                if ((action & (USHIELD_ACTION_ALLOW | USHIELD_ACTION_HOOK)) &&
                    !delegation_authorized_locked(req->scope_kind, req->scope_id, req->task_id,
                                                  req->resource, req->operation, req->object_type,
                                                  req->object_id, req->rights, req->size)) {
                    action = USHIELD_ACTION_DENY | USHIELD_ACTION_KILL;
                }
                result = (action & (USHIELD_ACTION_DENY | USHIELD_ACTION_KILL)) ? -EPERM : 0;
                goto found;
            }
        }
    }
found:
    spin_unlock_irqrestore(&policy_lock, flags);
    req->action = action;
    req->result = result;
    return 0;
}

int ushield_task_info(ushield_task_info_t *info)
{
    struct task_struct *task;
    int rc = 0;

    if (!info)
        return -EINVAL;
    rcu_read_lock();
    task = pid_task(find_vpid(info->pid), PIDTYPE_PID);
    if (!task) {
        rc = -ESRCH;
    } else if (current_cred()->uid.val != 0 &&
               __task_cred(task)->uid.val != current_cred()->uid.val &&
               !ushield_policy_engine_is_current()) {
        rc = -EPERM;
    } else {
        info->start_time = task->start_time;
    }
    rcu_read_unlock();
    return rc;
}
