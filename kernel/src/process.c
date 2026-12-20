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

int ushield_process_find_idx(pid_t vpid, uint32_t *cid, uint32_t *pid) {
    unsigned long flags;
    int status = -ESRCH;

    spin_lock_irqsave(&registry.lock, flags);

    for (uint32_t c = 0; c < registry.containers_count; c++) {
        ushield_container_t *container = registry.containers[c];
        if (!container)
            continue;
        for (uint32_t p = 0; p < container->processes_count; p++) {
            ushield_process_t *process = container->processes[p];
            if (process && process->pid == vpid) {
                *cid = c;
                *pid = p;
                status = 0;
                goto out;
            }
        }
    }

out:
    spin_unlock_irqrestore(&registry.lock, flags);
    return status;
}

/* Return the process for (cid, pid), or NULL. Caller holds registry.lock. */
static inline ushield_process_t *process_locked(uint32_t cid, uint32_t pid) {
    if (cid >= registry.containers_count || !registry.containers[cid])
        return NULL;
    ushield_container_t *container = registry.containers[cid];
    if (pid >= container->processes_count)
        return NULL;
    return container->processes[pid];
}

static inline void deny_process(uint32_t cid, uint32_t pid, const char *verb) {
    ushield_produce_event_alarm(cid, pid, "%s denied on process %u/%u\n", verb, cid, pid);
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

int ushield_process_apply_rules(uint32_t cid, uint32_t pid) {
    (void)cid;
    (void)pid;
    return 0;
}

/*
 * Add a process rule.
 * Security: requires CONFIGURE on the process.
 */
int ushield_process_configure_rule_add(uint32_t cid, uint32_t pid, uint32_t rule_id,
                                       ushield_rule_t *rule) {
    unsigned long flags;
    ushield_process_t *process;
    ushield_rule_t *copy;
    int rc;

    if (!rule)
        return -EINVAL;

    copy = kmemdup(rule, sizeof(*rule), GFP_KERNEL);
    if (!copy)
        return -ENOMEM;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(cid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        kfree(copy);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_CONFIGURE);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc < 0) {
        kfree(copy);
        deny_process(cid, pid, "configure");
        return rc;
    }

    rc = ushield_rule_add(rule_id, &process->rules_count, process->rules, copy);
    if (rc < 0)
        kfree(copy);
    return rc;
}

/*
 * Delete a process rule.
 * Security: requires CONFIGURE on the process.
 */
int ushield_process_configure_rule_del(uint32_t cid, uint32_t pid, uint32_t rule_id) {
    unsigned long flags;
    ushield_process_t *process;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(cid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_CONFIGURE);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc < 0) {
        deny_process(cid, pid, "configure");
        return rc;
    }
    return ushield_rule_del(rule_id, &process->rules_count, process->rules);
}

int ushield_process_create(uint32_t cid, uint32_t pid) {
    /* TODO: allocate a ushield_process_t, set authz.owner, record pid/path. */
    (void)cid;
    (void)pid;
    return 0;
}

/*
 * Start a process.
 * Security: requires START on the process.
 */
int ushield_process_start(uint32_t cid, uint32_t pid) {
    unsigned long flags;
    ushield_process_t *process;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(cid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_START);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_process(cid, pid, "start");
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
int ushield_process_pause(uint32_t cid, uint32_t pid) {
    unsigned long flags;
    ushield_process_t *process;
    pid_t host_pid;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(cid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_PAUSE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_process(cid, pid, "pause");
        return rc;
    }
    host_pid = process->pid;
    spin_unlock_irqrestore(&registry.lock, flags);

    rc = ushield_pause_process(host_pid);
    if (rc < 0)
        return rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(cid, pid);
    if (process) {
        process->info.active = false;
        process->info.stop_ns = ktime_get_ns();
    }
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_process(USEP_(PAUSE), cid, pid, "pid %d paused\n", (int)host_pid);
    return 0;
}

/*
 * Stop a process (marks it inactive).
 * Security: requires STOP on the process.
 */
int ushield_process_stop(uint32_t cid, uint32_t pid) {
    unsigned long flags;
    ushield_process_t *process;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(cid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_STOP);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_process(cid, pid, "stop");
        return rc;
    }
    process->info.active = false;
    process->info.stop_ns = ktime_get_ns();
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_process(USEP_(STOP), cid, pid, "process stopped\n");
    return 0;
}

/*
 * Dump process state. TODO: copy memory maps / fd table out.
 * Security: requires DUMP on the process.
 */
int ushield_process_dump(uint32_t cid, uint32_t pid) {
    unsigned long flags;
    ushield_process_t *process;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    process = process_locked(cid, pid);
    if (!process) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&process->authz, USHIELD_PERM_DUMP);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc < 0)
        deny_process(cid, pid, "dump");
    return rc;
}
