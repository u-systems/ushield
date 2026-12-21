#include "../include/group.h"
#include "../include/process.h"

#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/string.h>

/*
 * Resolve a task's executable path (the binary it was exec'd from).
 * Security: read from the task's own mm, so it cannot be spoofed by the caller.
 */
static bool exe_path_of(struct task_struct *task, char *buf, size_t cap) {
    char *p;

    if (!task->mm || !task->mm->exe_file)
        return false;
    p = d_path(&task->mm->exe_file->f_path, buf, (int)cap);
    if (IS_ERR(p))
        return false;
    memmove(buf, p, strlen(p) + 1);
    return true;
}

/* Caller holds registry.lock. Returns the active entry or NULL. */
static struct ushield_group_entry *find_locked(const char *name) {
    for (uint32_t i = 0; i < registry.groups_count; i++) {
        if (registry.groups[i].active &&
            strncmp(registry.groups[i].group.name, name, USHIELD_GROUP_NAME_MAX) == 0)
            return &registry.groups[i];
    }
    return NULL;
}

/*
 * Does the *current* task match any member of `name`?
 * Security: always evaluates the calling task (never a caller-supplied
 * identity), so it cannot be used to test someone else's membership.
 */
bool ushield_group_matches_current(const char *name) {
    unsigned long flags;
    struct ushield_group_entry *e;
    char exe[USHIELD_MAX_PATH];
    bool have_exe = exe_path_of(current, exe, sizeof(exe));
    bool match = false;

    spin_lock_irqsave(&registry.lock, flags);
    e = find_locked(name);
    if (e) {
        for (uint32_t i = 0; i < e->group.member_count && !match; i++) {
            const ushield_member_t *m = &e->group.members[i];
            uint32_t cid, pid;
            switch (m->kind) {
            case USHIELD_MEMBER_ANY:
                match = true;
                break;
            case USHIELD_MEMBER_UID:
                match = current_cred()->uid.val == m->id;
                break;
            case USHIELD_MEMBER_GID:
                match = current_cred()->gid.val == m->id;
                break;
            case USHIELD_MEMBER_PID:
                match = current->pid == (pid_t)m->id &&
                        (m->aux == 0 || m->aux == current->start_time);
                break;
            case USHIELD_MEMBER_PATH:
                match = have_exe && strncmp(exe, m->path, USHIELD_MAX_PATH) == 0;
                break;
            case USHIELD_MEMBER_CONTAINER:
                match = ushield_process_find_idx_locked(current->pid, &cid, &pid) == 0 &&
                        cid == m->id;
                break;
            case USHIELD_MEMBER_PROCESS:
                match = ushield_process_find_idx_locked(current->pid, &cid, &pid) == 0 &&
                        cid == m->id && (uint32_t)m->aux == pid;
                break;
            default:
                break;
            }
        }
    }
    spin_unlock_irqrestore(&registry.lock, flags);
    return match;
}

/*
 * Does host `pid` match any member of `name`? Matching is limited to identity
 * members (uid/gid/pid/any); PATH/CONTAINER/PROCESS are current-task only.
 * Security: reads the target's creds under RCU, then matches under the lock.
 */
bool ushield_group_matches_pid(const char *name, pid_t pid) {
    unsigned long flags;
    struct ushield_group_entry *e;
    struct task_struct *task;
    uint32_t uid = 0, gid = 0, lpid = 0;
    uint64_t start = 0;
    bool found = false, match = false;

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task) {
        const struct cred *cred = __task_cred(task);
        uid = cred->uid.val;
        gid = cred->gid.val;
        lpid = (uint32_t)task->pid;
        start = task->start_time;
        found = true;
    }
    rcu_read_unlock();
    if (!found)
        return false;

    spin_lock_irqsave(&registry.lock, flags);
    e = find_locked(name);
    if (e) {
        for (uint32_t i = 0; i < e->group.member_count && !match; i++) {
            const ushield_member_t *m = &e->group.members[i];
            switch (m->kind) {
            case USHIELD_MEMBER_ANY:
                match = true;
                break;
            case USHIELD_MEMBER_UID:
                match = uid == m->id;
                break;
            case USHIELD_MEMBER_GID:
                match = gid == m->id;
                break;
            case USHIELD_MEMBER_PID:
                match = lpid == m->id && (m->aux == 0 || m->aux == start);
                break;
            default:
                break;
            }
        }
    }
    spin_unlock_irqrestore(&registry.lock, flags);
    return match;
}

/*
 * Create or replace a named group.
 * Security: any principal may create one (it owns it); only the owner or root
 * may replace an existing one, so nobody can hijack another user's group.
 */
int ushield_group_add(const ushield_group_t *group) {
    unsigned long flags;
    uint32_t uid = current_cred()->uid.val;
    struct ushield_group_entry *e;
    int rc = 0;

    if (!group || group->name[0] == '\0' || group->member_count > USHIELD_MAX_GROUP_MEMBERS)
        return -EINVAL;

    spin_lock_irqsave(&registry.lock, flags);
    e = find_locked(group->name);
    if (e) {
        if (uid != 0 && e->owner_uid != uid) {
            rc = -EPERM;
            goto out;
        }
        memcpy(&e->group, group, sizeof(*group));
    } else {
        if (registry.groups_count >= USHIELD_MAX_GROUPS) {
            rc = -ENOMEM;
            goto out;
        }
        e = &registry.groups[registry.groups_count++];
        e->active = true;
        e->owner_uid = uid;
        memcpy(&e->group, group, sizeof(*group));
    }
out:
    spin_unlock_irqrestore(&registry.lock, flags);

    if (rc == 0)
        ushield_produce_event_sys(USHIELD_EVENT_GROUP_SET, "group '%s' set (%u members)\n",
                                  group->name, group->member_count);
    return rc;
}

/*
 * Delete a named group (its slot is cleared but kept, so readers never see a
 * freed object).
 * Security: only the owner or root.
 */
int ushield_group_del(const char *name) {
    unsigned long flags;
    uint32_t uid = current_cred()->uid.val;
    struct ushield_group_entry *e;
    int rc = -ENOENT;

    spin_lock_irqsave(&registry.lock, flags);
    e = find_locked(name);
    if (e) {
        if (uid != 0 && e->owner_uid != uid) {
            rc = -EPERM;
        } else {
            e->active = false;
            rc = 0;
        }
    }
    spin_unlock_irqrestore(&registry.lock, flags);

    if (rc == 0)
        ushield_produce_event_sys(USHIELD_EVENT_GROUP_DEL, "group '%s' deleted\n", name);
    return rc;
}
