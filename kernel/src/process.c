#include "../include/process.h"

#include <linux/kernel.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/timekeeping.h>

bool ushield_process_is_alive(pid_t pid) {
    bool alive = false;

    if (pid <= 0)
        return false;

    rcu_read_lock();
    if (pid_task(find_vpid(pid), PIDTYPE_PID))
        alive = true;
    rcu_read_unlock();

    return alive;
}

int ushield_process_find_idx_locked(pid_t vpid, uint32_t *bid, uint32_t *pid) {
    for (uint32_t b = 0; b < registry.boxes_count; b++) {
        ushield_box_t *box = registry.boxes[b];
        if (!box)
            continue;
        for (uint32_t p = 0; p < box->processes_count; p++) {
            ushield_process_t *process = box->processes[p];
            if (process && process->pid == vpid) {
                *bid = b;
                *pid = p;
                return 0;
            }
        }
    }
    return -ESRCH;
}

int ushield_process_find_idx(pid_t vpid, uint32_t *bid, uint32_t *pid) {
    unsigned long flags;
    int status;

    spin_lock_irqsave(&registry.lock, flags);
    status = ushield_process_find_idx_locked(vpid, bid, pid);
    spin_unlock_irqrestore(&registry.lock, flags);
    return status;
}

/* Return the process for (bid, pid), or NULL. Caller holds registry.lock. */
static inline ushield_process_t *process_locked(uint32_t bid, uint32_t pid) {
    if (bid >= registry.boxes_count || !registry.boxes[bid])
        return NULL;
    ushield_box_t *box = registry.boxes[bid];
    if (pid >= box->processes_count)
        return NULL;
    return box->processes[pid];
}

static inline void deny_process(uint32_t bid, uint32_t pid, const char *verb) {
    ushield_produce_event_alarm(bid, pid, "%s denied on process %u/%u\n", verb, bid, pid);
}

/* Deliver a signal to a host pid, holding no locks. */
static inline int ushield_signal_pid(pid_t pid, int sig) {
    struct task_struct *task;
    int status = -ESRCH;

    if (pid <= 0)
        return -EINVAL;

    rcu_read_lock();
    task = pid_task(find_vpid(pid), PIDTYPE_PID);
    if (task) {
        get_task_struct(task);
        rcu_read_unlock();
        status = send_sig_info(sig, SEND_SIG_PRIV, task);
        put_task_struct(task);
        return status < 0 ? status : 0;
    }
    rcu_read_unlock();

    return status;
}

int ushield_pause_process(pid_t pid) {
    return ushield_signal_pid(pid, SIGSTOP);
}

int ushield_resume_process(pid_t pid) {
    return ushield_signal_pid(pid, SIGCONT);
}

/*
 * Collect the process graph rooted at `root_pid` (the process plus every
 * descendant), bounded by `max`. Runs under the caller's RCU read lock; it
 * walks `real_parent` upward from each task, which is RCU-safe, instead of
 * touching the tasklist lock. Returns the number of pids written.
 */
static uint32_t seal_collect(int32_t root_pid, uint64_t root_start, int32_t *pids, uint32_t max) {
    struct task_struct *t;
    uint32_t n = 0;

    for_each_process(t) {
        struct task_struct *p = t;
        unsigned int guard = 0;
        while (p && p->pid != 0 && guard++ < 65536) {
            if (p->pid == root_pid && p->start_time == root_start) {
                if (n < max)
                    pids[n++] = t->pid;
                break;
            }
            p = rcu_dereference(p->real_parent);
        }
    }
    return n;
}

/*
 * Seal a host process and its entire process graph into a box.
 * Security: requires EXEC on the box (owner, grant, or supervisor). Sealing a
 * pid other than the caller additionally requires authority over it: the caller
 * must be root, the supervisor, or share the target's uid, so nobody can
 * conscript a process they do not own. Every descendant is sealed with it, so
 * a workload cannot leave part of itself outside the box. The process inherits
 * nothing implicitly: its ACL set starts empty and its owner is the caller.
 */
int ushield_process_seal(const ushield_seal_request_t *req) {
    int32_t root_pid;
    int32_t *pids;
    uint32_t npids = 0;
    ushield_process_t **newp = NULL;
    unsigned long flags;
    ushield_box_t *box;
    uint32_t first_id = 0;
    int rc = 0;

    if (!req)
        return -EINVAL;
    pids = kmalloc_array(USHIELD_MAX_CHILDREN, sizeof(*pids), GFP_KERNEL);
    if (!pids)
        return -ENOMEM;
    root_pid = req->pid ? req->pid : current->pid;

    rcu_read_lock();
    {
        struct task_struct *root = pid_task(find_vpid(root_pid), PIDTYPE_PID);
        if (!root) {
            rcu_read_unlock();
            kfree(pids);
            return -ESRCH;
        }
        if (root_pid != current->pid && !ushield_is_supervisor_current() &&
            current_cred()->uid.val != 0 &&
            __task_cred(root)->uid.val != current_cred()->uid.val) {
            rcu_read_unlock();
            ushield_produce_event_alarm_permd(req->box, 0, "seal pid %d by pid %d\n", root_pid, cp);
            kfree(pids);
            return -EPERM;
        }
        npids = seal_collect(root_pid, root->start_time, pids, USHIELD_MAX_CHILDREN);
    }
    rcu_read_unlock();

    if (npids == 0) {
        kfree(pids);
        return -ESRCH;
    }

    /* Allocate on the heap (a 2 KB stack array trips -Wframe-larger-than) and
     * before taking the spinlock, since GFP_KERNEL may sleep. */
    newp = kcalloc(npids, sizeof(*newp), GFP_KERNEL);
    if (!newp) {
        kfree(pids);
        return -ENOMEM;
    }
    for (uint32_t i = 0; i < npids; i++) {
        newp[i] = kzalloc(sizeof(*newp[i]), GFP_KERNEL);
        if (!newp[i]) {
            rc = -ENOMEM;
            goto free_all;
        }
    }

    spin_lock_irqsave(&registry.lock, flags);
    box = (req->box < registry.boxes_count) ? registry.boxes[req->box] : NULL;
    if (!box) {
        spin_unlock_irqrestore(&registry.lock, flags);
        rc = -ESRCH;
        goto free_all;
    }
    rc = ushield_authorize(&box->authz, USHIELD_PERM_EXEC);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_process(req->box, 0, "seal");
        goto free_all;
    }

    for (uint32_t i = 0; i < npids; i++) {
        ushield_process_t *process = newp[i];
        bool dup = false;

        if (box->processes_count >= USHIELD_MAX_CHILDREN) {
            kfree(process);
            newp[i] = NULL;
            continue;
        }
        for (uint32_t j = 0; j < box->processes_count; j++) {
            if (box->processes[j] && box->processes[j]->pid == pids[i]) {
                dup = true;
                break;
            }
        }
        if (dup) {
            kfree(process);
            newp[i] = NULL;
            continue;
        }
        newp[i] = NULL; /* now owned by the box */
        process->id = box->processes_count;
        process->pid = pids[i];
        process->authz.owner = ushield_principal_current_user();
        process->authz.base_mask = 0;
        process->info.active = true;
        process->info.created_ns = ktime_get_ns();
        process->info.start_ns = process->info.created_ns;
        if (i == 0 && req->binary_path[0] != '\0')
            strscpy(process->binary_path, req->binary_path, sizeof(process->binary_path));
        if (i == 0) {
            uint32_t k = 0;
            for (uint32_t m = 1; m < npids && k < USHIELD_MAX_CHILDREN; m++)
                process->children_pids[k++] = pids[m];
            process->children_count = k;
        }
        box->processes[box->processes_count++] = process;
        if (first_id == 0)
            first_id = process->id + 1; /* 1-based so 0 can mean "none" */
    }
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_process(USEP_(SEAL), req->box, first_id ? first_id - 1 : 0,
                                  "sealed pid %d and its graph (%u processes)\n", root_pid, npids);
    kfree(newp);
    kfree(pids);
    return first_id ? (int)(first_id - 1) : -ESRCH;

free_all:
    for (uint32_t i = 0; i < npids; i++)
        kfree(newp[i]);
    kfree(newp);
    kfree(pids);
    return rc;
}

/*
 * Start a process.
 * Security: requires START on the process.
 */
int ushield_process_start(uint32_t bid, uint32_t pid) {
    unsigned long flags;
    ushield_process_t *process;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(bid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_START);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_process(bid, pid, "start");
        return rc;
    }
    if (!process->info.active) {
        if (process->info.start_ns == 0)
            process->info.start_ns = ktime_get_ns();
        process->info.stop_ns = 0;
        process->info.active = true;
    }
    spin_unlock_irqrestore(&registry.lock, flags);
    return 0;
}

/*
 * Pause a process with SIGSTOP.
 * Security: requires PAUSE on the process.
 */
int ushield_process_pause(uint32_t bid, uint32_t pid) {
    unsigned long flags;
    ushield_process_t *process;
    pid_t host_pid;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(bid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_PAUSE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_process(bid, pid, "pause");
        return rc;
    }
    host_pid = process->pid;
    spin_unlock_irqrestore(&registry.lock, flags);

    rc = ushield_pause_process(host_pid);
    if (rc < 0)
        return rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(bid, pid);
    if (process) {
        process->info.active = false;
        process->info.stop_ns = ktime_get_ns();
    }
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_process(USEP_(PAUSE), bid, pid, "pid %d paused\n", (int)host_pid);
    return 0;
}

/*
 * Stop a process (marks it inactive).
 * Security: requires STOP on the process.
 */
int ushield_process_stop(uint32_t bid, uint32_t pid) {
    unsigned long flags;
    ushield_process_t *process;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(bid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_STOP);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_process(bid, pid, "stop");
        return rc;
    }
    process->info.active = false;
    process->info.stop_ns = ktime_get_ns();
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_process(USEP_(STOP), bid, pid, "process stopped\n");
    return 0;
}

/*
 * Dump process state. TODO: copy memory maps / fd table out.
 * Security: requires DUMP on the process.
 */
int ushield_process_dump(uint32_t bid, uint32_t pid) {
    unsigned long flags;
    ushield_process_t *process;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(bid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_DUMP);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc < 0)
        deny_process(bid, pid, "dump");
    return rc;
}
