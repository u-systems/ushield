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

int ushield_process_check(uint32_t cid, uint32_t pid, ushield_event_type_t event_type) {
    unsigned long flags;
    int status = 0;
    uint32_t need = 0;

    spin_lock_irqsave(&registry.lock, flags);

    if (cid >= registry.containers_count || !registry.containers[cid] ||
        pid >= registry.containers[cid]->processes_count ||
        !registry.containers[cid]->processes[pid]) {
        status = -ESRCH;
        goto out;
    }

    ushield_container_t *container = registry.containers[cid];
    ushield_process_t *process = container->processes[pid];

    if (cp == master || cp == container->owner || cp == process->owner)
        goto out;

    switch (event_type) {
    case USEP_(START):
    case USEP_(STOP):
    case USEP_(PAUSE):
    case USEP_(CONFIGURE):
        need = USHIELD_PERM_MGMT;
        break;
    case USEP_(DUMP):
        need = USHIELD_PERM_READ;
        break;
    default:
        status = -EINVAL;
        goto out;
    }

    if ((container->permissions & need) || (process->permissions & need))
        goto out;

    status = -EPERM;

out:
    spin_unlock_irqrestore(&registry.lock, flags);
    return status;
}

int ushield_process_apply_rules(uint32_t cid, uint32_t pid) {
    (void)cid;
    (void)pid;
    return 0;
}

/* Deliver a signal to a host pid, holding no locks. */
static int ushield_signal_pid(pid_t pid, int sig) {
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

int ushield_process_configure_rule_add(uint32_t cid, uint32_t pid, uint32_t rule_id,
                                       ushield_rule_t *rule) {
    ushield_rule_t *copy;
    int err;

    if (!rule)
        return -EINVAL;

    err = ushield_process_security_check(cid, pid, CONFIGURE);
    if (err < 0)
        return err;

    copy = kmemdup(rule, sizeof(*rule), GFP_KERNEL);
    if (!copy)
        return -ENOMEM;

    err = ushield_rule_add(rule_id, &registry.containers[cid]->processes[pid]->rules_count,
                           registry.containers[cid]->processes[pid]->rules, copy);
    if (err < 0)
        kfree(copy);

    return err;
}

int ushield_process_configure_rule_del(uint32_t cid, uint32_t pid, uint32_t rule_id) {
    int err = ushield_process_security_check(cid, pid, CONFIGURE);

    if (err < 0)
        return err;

    return ushield_rule_del(rule_id, &registry.containers[cid]->processes[pid]->rules_count,
                            registry.containers[cid]->processes[pid]->rules);
}

int ushield_process_create(uint32_t cid, uint32_t pid) {
    /* TODO: allocate a ushield_process_t, record pid/path, attach rules. */
    (void)cid;
    (void)pid;
    return 0;
}

int ushield_process_start(uint32_t cid, uint32_t pid) {
    unsigned long flags;
    int err = ushield_process_security_check(cid, pid, START);

    if (err < 0)
        return err;

    spin_lock_irqsave(&registry.lock, flags);
    ushield_process_t *process = registry.containers[cid]->processes[pid];
    if (!process->info.active) {
        if (process->info.start_ns == 0)
            process->info.start_ns = ktime_get_ns();
        process->info.stop_ns = 0;
        process->info.active = true;
    }
    spin_unlock_irqrestore(&registry.lock, flags);

    return 0;
}

int ushield_process_pause(uint32_t cid, uint32_t pid) {
    unsigned long flags;
    int err = ushield_process_security_check(cid, pid, PAUSE);
    int status;

    if (err < 0)
        return err;

    spin_lock_irqsave(&registry.lock, flags);
    ushield_process_t *process = registry.containers[cid]->processes[pid];
    pid_t host_pid = process->pid;
    spin_unlock_irqrestore(&registry.lock, flags);

    status = ushield_pause_process(host_pid);
    if (status < 0)
        return status;

    spin_lock_irqsave(&registry.lock, flags);
    process = registry.containers[cid]->processes[pid];
    process->info.active = false;
    process->info.stop_ns = ktime_get_ns();
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_process(USEP_(PAUSE), cid, pid, "pid %d paused\n", (int)host_pid);
    return 0;
}

int ushield_process_stop(uint32_t cid, uint32_t pid) {
    unsigned long flags;
    int err = ushield_process_security_check(cid, pid, STOP);

    if (err < 0)
        return err;

    spin_lock_irqsave(&registry.lock, flags);
    ushield_process_t *process = registry.containers[cid]->processes[pid];
    process->info.active = false;
    process->info.stop_ns = ktime_get_ns();
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_process(USEP_(STOP), cid, pid, "process stopped\n");
    return 0;
}

int ushield_process_dump(uint32_t cid, uint32_t pid) {
    /* TODO: copy memory maps / fd table out. */
    return ushield_process_security_check(cid, pid, DUMP);
}
