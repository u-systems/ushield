#include "../include/box.h"
#include "../include/process.h"

#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>

/* Return the box for bid, or NULL. Caller holds registry.lock. */
static inline ushield_box_t *box_locked(uint32_t bid) {
    if (bid >= registry.boxes_count)
        return NULL;
    return registry.boxes[bid];
}

/* Emit the denial. Never called with registry.lock held. */
static inline void deny_box(uint32_t bid, const char *verb) {
    ushield_produce_event_alarm(bid, 0, "%s denied on box %u\n", verb, bid);
}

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

/*
 * Build a box.
 * Security: gated by the supervisor's CREATE_BOX policy; the creator becomes
 * the owner (its uid), so any process of that uid shares ownership. A box is
 * one runtime and does not contain other boxes; USHIELD_MEMBER_BOX is
 * transitional until policy groups replace it.
 */
int ushield_box_build(const ushield_box_spec_t *spec) {
    unsigned long flags;
    ushield_box_t *box;
    int rc;

    if (!spec)
        return -EINVAL;

    rc = ushield_authorize_create(USHIELD_CREATE_BOX);
    if (rc < 0) {
        ushield_produce_event_alarm_permd(0, 0, "box build by pid %d\n", cp);
        return rc;
    }

    box = kzalloc(sizeof(*box), GFP_KERNEL);
    if (!box)
        return -ENOMEM;

    box->authz.owner = ushield_principal_current_user();
    box->authz.base_mask = spec->permissions & USHIELD_PERM_ALL;
    box->default_action = spec->default_action ? spec->default_action : USHIELD_ACTION_DEFAULT;
    box->info.active = true;
    box->info.created_ns = ktime_get_ns();

    spin_lock_irqsave(&registry.lock, flags);
    if (registry.boxes_count >= USHIELD_MAX_BOXES) {
        spin_unlock_irqrestore(&registry.lock, flags);
        kfree(box);
        return -ENOMEM;
    }
    box->id = registry.boxes_count;
    registry.boxes[registry.boxes_count++] = box;
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_box(USEB_(BUILD), box->id,
                              "box %u built (base_mask 0x%04x, default_action 0x%02x)\n",
                              box->id, box->authz.base_mask, box->default_action);
    return (int)box->id;
}

/*
 * Destroy a box and free it. Processes inside are stopped first.
 * Security: requires DELETE on the box.
 */
int ushield_box_destroy(uint32_t bid) {
    unsigned long flags;
    ushield_box_t *box;
    uint32_t proc_count;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    box = box_locked(bid);
    if (!box) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&box->authz, USHIELD_PERM_DELETE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_box(bid, "destroy");
        return rc;
    }
    box->info.active = false;
    proc_count = box->processes_count;
    spin_unlock_irqrestore(&registry.lock, flags);

    for (uint32_t i = 0; i < proc_count; i++)
        ushield_process_stop(bid, i);

    spin_lock_irqsave(&registry.lock, flags);
    box = box_locked(bid);
    if (!box) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    for (uint32_t i = 0; i < box->rules_count; i++)
        kfree(box->rules[i]);
    for (uint32_t i = 0; i < box->delta_layer_count; i++)
        kfree(box->delta_layers[i]);
    for (uint32_t i = 0; i < box->processes_count; i++)
        kfree(box->processes[i]);
    kfree(box);

    uint32_t last = registry.boxes_count - 1;
    if (bid != last) {
        registry.boxes[bid] = registry.boxes[last];
        registry.boxes[bid]->id = bid;
    }
    registry.boxes[last] = NULL;
    registry.boxes_count--;
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_box(USEB_(DESTROY), bid, "box %u destroyed\n", bid);
    return 0;
}

/*
 * Freeze a box: hold every process inside it so nothing it owns is touched.
 * Security: requires PAUSE on the box.
 */
int ushield_box_freeze(uint32_t bid) {
    unsigned long flags;
    ushield_box_t *box;
    int32_t *pids;
    uint32_t n = 0;
    int rc;

    pids = kmalloc_array(USHIELD_MAX_CHILDREN, sizeof(*pids), GFP_KERNEL);
    if (!pids)
        return -ENOMEM;

    spin_lock_irqsave(&registry.lock, flags);
    box = box_locked(bid);
    if (!box) {
        spin_unlock_irqrestore(&registry.lock, flags);
        kfree(pids);
        return -ESRCH;
    }
    rc = ushield_authorize(&box->authz, USHIELD_PERM_PAUSE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_box(bid, "freeze");
        kfree(pids);
        return rc;
    }
    for (uint32_t i = 0; i < box->processes_count && n < USHIELD_MAX_CHILDREN; i++) {
        if (box->processes[i])
            pids[n++] = box->processes[i]->pid;
    }
    box->info.active = false;
    spin_unlock_irqrestore(&registry.lock, flags);

    for (uint32_t i = 0; i < n; i++)
        ushield_pause_process(pids[i]);
    kfree(pids);

    ushield_produce_event_box(USEB_(FREEZE), bid, "box %u frozen (%u processes)\n", bid, n);
    return 0;
}

/*
 * Thaw a box and resume its processes.
 * Security: requires START on the box.
 */
int ushield_box_thaw(uint32_t bid) {
    unsigned long flags;
    ushield_box_t *box;
    int32_t *pids;
    uint32_t n = 0;
    int rc;

    pids = kmalloc_array(USHIELD_MAX_CHILDREN, sizeof(*pids), GFP_KERNEL);
    if (!pids)
        return -ENOMEM;

    spin_lock_irqsave(&registry.lock, flags);
    box = box_locked(bid);
    if (!box) {
        spin_unlock_irqrestore(&registry.lock, flags);
        kfree(pids);
        return -ESRCH;
    }
    rc = ushield_authorize(&box->authz, USHIELD_PERM_START);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_box(bid, "thaw");
        kfree(pids);
        return rc;
    }
    for (uint32_t i = 0; i < box->processes_count && n < USHIELD_MAX_CHILDREN; i++) {
        if (box->processes[i])
            pids[n++] = box->processes[i]->pid;
    }
    box->info.active = true;
    spin_unlock_irqrestore(&registry.lock, flags);

    for (uint32_t i = 0; i < n; i++)
        ushield_resume_process(pids[i]);
    kfree(pids);

    ushield_produce_event_box(USEB_(THAW), bid, "box %u thawed (%u processes)\n", bid, n);
    return 0;
}

/*
 * Dump a box: serialize a summary (now) into a caller buffer, or stream it to
 * telemetry. The full state graph is a later phase; the counts here are real.
 * Security: requires DUMP on the box.
 */
int ushield_box_dump(const ushield_dump_request_t *req) {
    unsigned long flags;
    ushield_box_t *box;
    char msg[USHIELD_EVENT_MESSAGE_SIZE];
    int len = 0;
    int rc;

    if (!req)
        return -EINVAL;

    spin_lock_irqsave(&registry.lock, flags);
    box = box_locked(req->box);
    if (!box) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&box->authz, USHIELD_PERM_DUMP);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_box(req->box, "dump");
        return rc;
    }
    len = scnprintf(msg, sizeof(msg),
                    "box %u default_action 0x%02x frozen %u procs %u members %u rules %u "
                    "deltas %u acls %u\n",
                    box->id, box->default_action, box->info.active ? 0u : 1u,
                    box->processes_count, box->member_count, box->rules_count,
                    box->delta_layer_count, box->authz.acl_count);
    spin_unlock_irqrestore(&registry.lock, flags);

    if (req->buf && req->buf_len) {
        uint32_t n = (uint32_t)len < req->buf_len ? (uint32_t)len : req->buf_len;
        if (copy_to_user((void __user *)(unsigned long)req->buf, msg, n))
            return -EFAULT;
    }

    ushield_produce_event_box(USEB_(DUMP), req->box, "dump: %s", msg);
    return len;
}

/* Does a rule cover this (resource, match_id, path)? */
static bool rule_matches(const ushield_rule_t *r, uint32_t resource, uint64_t match_id,
                         const char *path) {
    for (uint32_t i = 0; i < r->target_count && i < USHIELD_MAX_RULE_TARGETS; i++) {
        const ushield_rule_target_t *t = &r->targets[i];
        if (t->resource != resource)
            continue;
        if (t->match_id != 0 && t->match_id != match_id)
            continue;
        if (t->match_path[0] != '\0' &&
            (!path || strncmp(t->match_path, path, USHIELD_MAX_PATH) != 0))
            continue;
        return true;
    }
    return false;
}

/* Caller holds registry.lock. First matching rule wins. */
static bool rules_find(ushield_rule_t *rules[], uint32_t count, uint32_t resource, uint64_t match_id,
                       const char *path, uint32_t *action) {
    for (uint32_t i = 0; i < count; i++) {
        if (rules[i] && rule_matches(rules[i], resource, match_id, path)) {
            *action = rules[i]->action;
            return true;
        }
    }
    return false;
}

/*
 * One rule writer for every scope: supervisor, box, process. Rules are applied
 * in place; the kernel keeps no "pending" state. Security: supervisor rules
 * need the supervisor; box and process rules need CONFIGURE on that object.
 */
int ushield_rule_apply(const ushield_rule_request_t *req) {
    unsigned long flags;
    uint32_t *count = NULL;
    ushield_rule_t **rules = NULL;
    ushield_rule_t *copy = NULL;
    int rc = 0;

    if (!req)
        return -EINVAL;
    if (req->op != USHIELD_RULE_OP_SET && req->op != USHIELD_RULE_OP_DEL)
        return -EINVAL;

    if (req->op == USHIELD_RULE_OP_SET) {
        if (req->rule.target_count == 0 || req->rule.target_count > USHIELD_MAX_RULE_TARGETS)
            return -EINVAL;
        copy = kmemdup(&req->rule, sizeof(req->rule), GFP_KERNEL);
        if (!copy)
            return -ENOMEM;
    }

    spin_lock_irqsave(&registry.lock, flags);
    switch (req->target) {
    case USHIELD_RULE_TARGET_SUPERVISOR:
        if (!ushield_is_supervisor_current()) {
            rc = -EPERM;
        } else {
            count = &registry.supervisor_rule_count;
            rules = registry.supervisor_rules;
        }
        break;
    case USHIELD_RULE_TARGET_BOX: {
        ushield_box_t *box = box_locked(req->box);
        if (!box) {
            rc = -ESRCH;
        } else {
            rc = ushield_authorize(&box->authz, USHIELD_PERM_CONFIGURE);
            if (rc == 0) {
                count = &box->rules_count;
                rules = box->rules;
            }
        }
        break;
    }
    case USHIELD_RULE_TARGET_PROCESS: {
        ushield_box_t *box = box_locked(req->box);
        ushield_process_t *proc =
            (box && req->pid < box->processes_count) ? box->processes[req->pid] : NULL;
        if (!proc) {
            rc = -ESRCH;
        } else {
            rc = ushield_authorize(&proc->authz, USHIELD_PERM_CONFIGURE);
            if (rc == 0) {
                count = &proc->rules_count;
                rules = proc->rules;
            }
        }
        break;
    }
    default:
        rc = -EINVAL;
        break;
    }
    spin_unlock_irqrestore(&registry.lock, flags);

    if (rc < 0) {
        deny_box(req->box, "rule");
        goto out;
    }

    if (req->op == USHIELD_RULE_OP_SET)
        rc = ushield_rule_add(req->rule_id, count, rules, copy);
    else
        rc = ushield_rule_del(req->rule_id, count, rules);
    if (rc == 0)
        copy = NULL; /* the rule table owns it now */
out:
    kfree(copy);
    return rc;
}

/*
 * Resolve the effective action for a (box, process, resource). Order is
 * most-authoritative-first: supervisor > process > box > supervisor baseline.
 * Security: requires VIEW on the box.
 */
int ushield_resolve_action(const ushield_resolve_request_t *req) {
    unsigned long flags;
    uint32_t action = 0;
    bool found = false;
    int rc;

    if (!req)
        return -EINVAL;

    spin_lock_irqsave(&registry.lock, flags);
    ushield_box_t *box = box_locked(req->box);
    if (!box) {
        rc = -ESRCH;
        goto out;
    }
    rc = ushield_authorize(&box->authz, USHIELD_PERM_VIEW);
    if (rc < 0)
        goto out;

    if (rules_find(registry.supervisor_rules, registry.supervisor_rule_count, req->resource,
                   req->match_id, req->match_path, &action))
        found = true;
    if (!found && req->pid != USHIELD_NO_PROCESS && req->pid < box->processes_count &&
        box->processes[req->pid] &&
        rules_find(box->processes[req->pid]->rules, box->processes[req->pid]->rules_count,
                   req->resource, req->match_id, req->match_path, &action))
        found = true;
    if (!found &&
        rules_find(box->rules, box->rules_count, req->resource, req->match_id, req->match_path,
                   &action))
        found = true;
    if (!found)
        action = registry.policy.baseline_action ? registry.policy.baseline_action
                                                 : USHIELD_ACTION_DEFAULT;
    rc = (int)action;
out:
    spin_unlock_irqrestore(&registry.lock, flags);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* ACLs: one writer for every target                                         */
/* ------------------------------------------------------------------------- */

static void acl_event(uint32_t target, uint32_t op, uint32_t box, const ushield_acl_t *entry) {
    ushield_produce_event_fmt(op == USHIELD_ACL_OP_SET ? USHIELD_EVENT_ACL_SET
                                                      : USHIELD_EVENT_ACL_DEL,
                              box, 0, cp, current_cred()->uid.val, "acl %s target %u (kind %u id %u)\n",
                              op == USHIELD_ACL_OP_SET ? "set" : "del", target, entry->principal.kind,
                              entry->principal.id);
}

int ushield_acl_apply(const ushield_acl_request_t *req) {
    unsigned long flags;
    int rc;

    if (!req)
        return -EINVAL;
    if (req->op != USHIELD_ACL_OP_SET && req->op != USHIELD_ACL_OP_DEL)
        return -EINVAL;

    spin_lock_irqsave(&registry.lock, flags);
    switch (req->target) {
    case USHIELD_ACL_TARGET_BOX: {
        ushield_box_t *box = box_locked(req->box);
        if (!box) {
            rc = -ESRCH;
            break;
        }
        rc = ushield_authorize(&box->authz, USHIELD_PERM_SHARE);
        if (rc < 0) {
            deny_box(req->box, "acl");
            break;
        }
        rc = req->op == USHIELD_ACL_OP_SET ? ushield_acl_set(&box->authz, &req->entry)
                                           : ushield_acl_del(&box->authz, &req->entry.principal);
        break;
    }
    case USHIELD_ACL_TARGET_PROCESS: {
        ushield_box_t *box = box_locked(req->box);
        ushield_process_t *proc =
            (box && req->pid < box->processes_count) ? box->processes[req->pid] : NULL;
        if (!proc) {
            rc = -ESRCH;
            break;
        }
        rc = ushield_authorize(&proc->authz, USHIELD_PERM_SHARE);
        if (rc < 0) {
            deny_box(req->box, "acl");
            break;
        }
        rc = req->op == USHIELD_ACL_OP_SET ? ushield_acl_set(&proc->authz, &req->entry)
                                           : ushield_acl_del(&proc->authz, &req->entry.principal);
        break;
    }
    case USHIELD_ACL_TARGET_SUPERVISOR:
        /* Security: root or the current supervisor manages the role ACL. */
        if (current_cred()->uid.val != 0 && !ushield_is_supervisor_current()) {
            rc = -EPERM;
            break;
        }
        rc = req->op == USHIELD_ACL_OP_SET ? ushield_acl_set(&registry.supervisor_acl, &req->entry)
                                           : ushield_acl_del(&registry.supervisor_acl,
                                                             &req->entry.principal);
        break;
    default:
        rc = -EINVAL;
        break;
    }
    spin_unlock_irqrestore(&registry.lock, flags);

    if (rc == 0)
        acl_event(req->target, req->op, req->box, &req->entry);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Membership                                                                */
/* ------------------------------------------------------------------------- */

/* Caller holds registry.lock. True if the member already exists. */
static bool member_present(const ushield_member_t *m, const ushield_member_t *e) {
    return m->kind == e->kind && m->id == e->id && m->aux == e->aux;
}

/*
 * Add a member to a box (idempotent).
 * Security: requires CONFIGURE on the box, so only an owner, the supervisor or
 * a grantee can change who a box covers.
 */
int ushield_box_member_add(const ushield_member_request_t *req) {
    unsigned long flags;
    ushield_box_t *box;
    int rc;

    if (!req || req->member.kind > USHIELD_MEMBER_PROCESS)
        return -EINVAL;

    spin_lock_irqsave(&registry.lock, flags);
    box = box_locked(req->box);
    if (!box) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&box->authz, USHIELD_PERM_CONFIGURE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_box(req->box, "member_add");
        return rc;
    }
    for (uint32_t i = 0; i < box->member_count; i++) {
        if (member_present(&box->members[i], &req->member)) {
            spin_unlock_irqrestore(&registry.lock, flags);
            return 0; /* already a member */
        }
    }
    if (box->member_count >= USHIELD_MAX_MEMBERS) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ENOMEM;
    }
    box->members[box->member_count++] = req->member;
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_box(USHIELD_EVENT_BOX_MEMBER_SET, req->box,
                              "box %u member added (kind %u id %u)\n", req->box, req->member.kind,
                              req->member.id);
    return 0;
}

/*
 * Remove a member from a box (matching kind/id/aux).
 * Security: requires CONFIGURE.
 */
int ushield_box_member_del(const ushield_member_request_t *req) {
    unsigned long flags;
    ushield_box_t *box;
    int rc;

    if (!req)
        return -EINVAL;

    spin_lock_irqsave(&registry.lock, flags);
    box = box_locked(req->box);
    if (!box) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&box->authz, USHIELD_PERM_CONFIGURE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_box(req->box, "member_del");
        return rc;
    }
    rc = -ENOENT;
    for (uint32_t i = 0; i < box->member_count; i++) {
        if (member_present(&box->members[i], &req->member)) {
            box->members[i] = box->members[box->member_count - 1];
            memset(&box->members[box->member_count - 1], 0, sizeof(box->members[0]));
            box->member_count--;
            rc = 0;
            break;
        }
    }
    spin_unlock_irqrestore(&registry.lock, flags);

    if (rc == 0)
        ushield_produce_event_box(USHIELD_EVENT_BOX_MEMBER_DEL, req->box,
                                  "box %u member removed (kind %u id %u)\n", req->box,
                                  req->member.kind, req->member.id);
    return rc;
}

/*
 * Does the *current* task match any member of box `bid`?
 * Security: always evaluates the calling task (never a caller-supplied
 * identity), so it cannot be used to test someone else's membership.
 */
bool ushield_box_matches_current(uint32_t bid) {
    unsigned long flags;
    ushield_box_t *box;
    char exe[USHIELD_MAX_PATH];
    bool have_exe = exe_path_of(current, exe, sizeof(exe));
    bool match = false;

    spin_lock_irqsave(&registry.lock, flags);
    box = box_locked(bid);
    if (box) {
        for (uint32_t i = 0; i < box->member_count && !match; i++) {
            const ushield_member_t *m = &box->members[i];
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
                match =
                    current->pid == (pid_t)m->id && (m->aux == 0 || m->aux == current->start_time);
                break;
            case USHIELD_MEMBER_PATH:
                match = have_exe && strncmp(exe, m->path, USHIELD_MAX_PATH) == 0;
                break;
            case USHIELD_MEMBER_BOX:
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
 * Does host `pid` match any member of box `bid`? Matching is limited to identity
 * members (uid/gid/pid/any); PATH/BOX/PROCESS are current-task only.
 * Security: reads the target's creds under RCU, then matches under the lock.
 */
bool ushield_box_matches_pid(uint32_t bid, pid_t pid) {
    unsigned long flags;
    ushield_box_t *box;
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
    box = box_locked(bid);
    if (box) {
        for (uint32_t i = 0; i < box->member_count && !match; i++) {
            const ushield_member_t *m = &box->members[i];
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
