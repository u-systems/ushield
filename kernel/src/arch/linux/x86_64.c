#include "../../../include/arch/linux/x86_64.h"
#include "../../../include/core.h"

#include <linux/kprobes.h>
#include <linux/percpu.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/kdebug.h>
#include <linux/mm.h>
#include <linux/sched/mm.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>

static void *lookup_symbol(const char *name)
{
    struct kprobe kp = {.symbol_name = name};
    void *addr;

    if (register_kprobe(&kp))
        return NULL;
    addr = kp.addr;
    unregister_kprobe(&kp);
    return addr;
}

static pte_t *(*arch_pte_map_lock)(struct mm_struct *mm, pmd_t *pmd, unsigned long addr,
                                   spinlock_t **ptlp);
static void (*arch_flush_tlb_mm_range)(struct mm_struct *mm, unsigned long start,
                                       unsigned long end, unsigned long stride_shift,
                                       bool freed_tables);

static DEFINE_PER_CPU(int, trap_depth);

static void fill_regs(struct ushield_trap_event *event, uint32_t kind, struct pt_regs *regs,
                      unsigned long error, unsigned long address)
{
    struct pt_regs *user = (struct pt_regs *)regs->di;

    event->kind = kind;
    event->cpu = raw_smp_processor_id();
    event->pid = current->pid;
    event->tgid = current->tgid;
    event->ip = user ? user->ip : regs->ip;
    event->sp = user ? user->sp : regs->sp;
    event->address = address;
    event->error = error;
    event->timestamp_ns = ktime_get_ns();
    if (user) {
        event->args[0] = user->di;
        event->args[1] = user->si;
        event->args[2] = user->dx;
        event->args[3] = user->r10;
        event->args[4] = user->r8;
        event->args[5] = user->r9;
    }
}

static void apply_result(const struct ushield_trap_result *result)
{
    if (!(result->action & (USHIELD_ACTION_DENY | USHIELD_ACTION_KILL | USHIELD_ACTION_EMULATE)))
        return;
    if (result->action & USHIELD_ACTION_KILL)
        send_sig(SIGKILL, current, 0);
}

static int syscall_pre(struct kprobe *probe, struct pt_regs *regs)
{
    struct ushield_trap_event event = {0};
    struct ushield_trap_result result;
    struct pt_regs *user = (struct pt_regs *)regs->di;

    (void)probe;
    if (this_cpu_read(trap_depth))
        return 0;
    this_cpu_write(trap_depth, 1);

    event.kind = USHIELD_TRAP_SYSCALL;
    event.cpu = raw_smp_processor_id();
    event.pid = current->pid;
    event.tgid = current->tgid;
    event.ip = user ? user->ip : regs->ip;
    event.sp = user ? user->sp : regs->sp;
    event.syscall_nr = user ? user->orig_ax : regs->si;
    event.timestamp_ns = ktime_get_ns();
    if (user) {
        event.args[0] = user->di;
        event.args[1] = user->si;
        event.args[2] = user->dx;
        event.args[3] = user->r10;
        event.args[4] = user->r8;
        event.args[5] = user->r9;
    }

    if (ushield_core_handle_trap(&event, &result) == 0 &&
        (result.action & (USHIELD_ACTION_DENY | USHIELD_ACTION_KILL | USHIELD_ACTION_EMULATE))) {
        /* Fail closed without running the host syscall. -1 is not a valid
         * x86-64 syscall number, so do_syscall_64 returns -ENOSYS. */
        regs->si = -1;
        if (user) {
            user->orig_ax = -1;
            user->ax = -EPERM;
        }
        apply_result(&result);
    }

    this_cpu_write(trap_depth, 0);
    return 0;
}

static int exception_pre(uint32_t kind, struct pt_regs *regs, unsigned long error,
                         unsigned long address)
{
    struct ushield_trap_event event = {0};
    struct ushield_trap_result result;

    if (this_cpu_read(trap_depth))
        return 0;
    this_cpu_write(trap_depth, 1);
    fill_regs(&event, kind, regs, error, address);
    if (ushield_core_handle_trap(&event, &result) == 0)
        apply_result(&result);
    this_cpu_write(trap_depth, 0);
    return 0;
}

static int handle_mm_fault_pre(struct kprobe *probe, struct pt_regs *regs)
{
    struct ushield_trap_event event = {0};
    struct ushield_trap_result result;
    struct pt_regs *user = (struct pt_regs *)regs->cx;

    (void)probe;
    if (this_cpu_read(trap_depth))
        return 0;
    this_cpu_write(trap_depth, 1);
    event.kind = USHIELD_TRAP_PAGE_FAULT;
    event.cpu = raw_smp_processor_id();
    event.pid = current->pid;
    event.tgid = current->tgid;
    event.ip = user ? user->ip : regs->ip;
    event.sp = user ? user->sp : regs->sp;
    event.address = regs->si;
    event.error = regs->dx;
    event.timestamp_ns = ktime_get_ns();
    if (user) {
        event.args[0] = user->di;
        event.args[1] = user->si;
        event.args[2] = user->dx;
        event.args[3] = user->r10;
        event.args[4] = user->r8;
        event.args[5] = user->r9;
    }
    if (ushield_core_handle_trap(&event, &result) == 0)
        apply_result(&result);
    this_cpu_write(trap_depth, 0);
    return 0;
}

static uint32_t error_trap_kind(unsigned long trapnr)
{
    switch (trapnr) {
    case 0:
        return USHIELD_TRAP_DIVIDE;
    case 3:
        return USHIELD_TRAP_BREAKPOINT;
    case 6:
        return USHIELD_TRAP_INVALID_OP;
    case 13:
        return USHIELD_TRAP_GENERAL_PROTECTION;
    default:
        return USHIELD_TRAP_GENERAL_PROTECTION;
    }
}

static int do_error_pre(struct kprobe *probe, struct pt_regs *regs)
{
    (void)probe;
    return exception_pre(error_trap_kind(regs->cx), regs, regs->si, 0);
}

static int die_notifier_cb(struct notifier_block *nb, unsigned long val, void *data)
{
    struct die_args *args = data;
    struct ushield_trap_event event = {0};
    struct ushield_trap_result result;
    struct pt_regs *regs;
    uint32_t kind = 0;

    (void)nb;
    if (!args || !args->regs || !user_mode(args->regs) || this_cpu_read(trap_depth))
        return NOTIFY_DONE;
    switch (val) {
    case DIE_INT3:
        kind = USHIELD_TRAP_BREAKPOINT;
        break;
    case DIE_DEBUG:
        kind = USHIELD_TRAP_DEBUG;
        break;
    case DIE_GPF:
        kind = USHIELD_TRAP_GENERAL_PROTECTION;
        break;
    case DIE_PAGE_FAULT:
        kind = USHIELD_TRAP_PAGE_FAULT;
        break;
    case DIE_TRAP:
        kind = error_trap_kind((unsigned long)args->trapnr);
        break;
    case DIE_NMI:
        kind = USHIELD_TRAP_NMI;
        break;
    default:
        return NOTIFY_DONE;
    }
    regs = args->regs;
    this_cpu_write(trap_depth, 1);
    event.kind = kind;
    event.cpu = raw_smp_processor_id();
    event.pid = current->pid;
    event.tgid = current->tgid;
    event.ip = regs->ip;
    event.sp = regs->sp;
    event.error = (uint32_t)args->err;
    event.timestamp_ns = ktime_get_ns();
    event.args[0] = regs->di;
    event.args[1] = regs->si;
    event.args[2] = regs->dx;
    event.args[3] = regs->r10;
    event.args[4] = regs->r8;
    event.args[5] = regs->r9;
    if (ushield_core_handle_trap(&event, &result) == 0)
        apply_result(&result);
    this_cpu_write(trap_depth, 0);
    return NOTIFY_DONE;
}

static struct notifier_block die_nb = {
    .notifier_call = die_notifier_cb,
};

static struct kprobe probes[] = {
    { .symbol_name = "syscall_trace_enter", .pre_handler = syscall_pre },
    { .symbol_name = "handle_mm_fault", .pre_handler = handle_mm_fault_pre },
    { .symbol_name = "do_error_trap", .pre_handler = do_error_pre },
};

static bool probe_registered[ARRAY_SIZE(probes)];

int ushield_arch_init(bool traps)
{
    arch_pte_map_lock = lookup_symbol("__pte_offset_map_lock");
    arch_flush_tlb_mm_range = lookup_symbol("flush_tlb_mm_range");
    if (!arch_pte_map_lock || !arch_flush_tlb_mm_range)
        pr_warn("page-protect symbols unavailable\n");
    if (!traps)
        return 0;
    register_die_notifier(&die_nb);
    for (uint32_t i = 0; i < ARRAY_SIZE(probes); i++) {
        int rc = register_kprobe(&probes[i]);
        if (rc == 0) {
            probe_registered[i] = true;
        } else {
            pr_warn("trap probe '%s' unavailable: %d\n", probes[i].symbol_name, rc);
        }
    }
    pr_info("Linux x86-64 trap adapter loaded\n");
    return 0;
}

void ushield_arch_exit(void)
{
    unregister_die_notifier(&die_nb);
    for (uint32_t i = 0; i < ARRAY_SIZE(probes); i++) {
        if (probe_registered[i]) {
            unregister_kprobe(&probes[i]);
            probe_registered[i] = false;
        }
    }
    pr_info("Linux x86-64 trap adapter unloaded\n");
}

const char *ushield_arch_name(void)
{
    return "linux/x86_64";
}

int ushield_arch_page_protect(int32_t pid, uint64_t start, uint64_t addr, uint64_t len,
                              uint32_t flags)
{
    struct task_struct *task;
    struct mm_struct *mm;
    unsigned long first;
    unsigned long last;
    int rc = 0;

    if (pid <= 0 || len == 0 || !arch_pte_map_lock || !arch_flush_tlb_mm_range)
        return -ENOSYS;
    first = addr & PAGE_MASK;
    last = PAGE_ALIGN(addr + len);
    if (last <= first)
        return -EINVAL;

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
    mm = get_task_mm(task);
    put_task_struct(task);
    if (!mm)
        return -ESRCH;

    mmap_read_lock(mm);
    for (unsigned long p = first; p < last; p += PAGE_SIZE) {
        pgd_t *pgd;
        p4d_t *p4d;
        pud_t *pud;
        pmd_t *pmd;
        pte_t *pte;
        spinlock_t *ptl;
        pte_t old, new;

        pgd = pgd_offset(mm, p);
        if (pgd_none(*pgd) || pgd_bad(*pgd)) {
            rc = -ENOENT;
            break;
        }
        p4d = p4d_offset(pgd, p);
        if (p4d_none(*p4d) || p4d_bad(*p4d)) {
            rc = -ENOENT;
            break;
        }
        pud = pud_offset(p4d, p);
        if (pud_none(*pud) || pud_bad(*pud)) {
            rc = -ENOENT;
            break;
        }
        pmd = pmd_offset(pud, p);
        if (pmd_none(*pmd) || pmd_bad(*pmd)) {
            rc = -ENOENT;
            break;
        }
        if (pmd_leaf(*pmd)) {
            rc = -EOPNOTSUPP;
            break;
        }
        pte = arch_pte_map_lock(mm, pmd, p, &ptl);
        if (!pte) {
            rc = -ENOENT;
            break;
        }
        if (!pte_present(*pte)) {
            pte_unmap_unlock(pte, ptl);
            rc = -ENOENT;
            break;
        }
        old = *pte;
        new = old;
        if (flags & USHIELD_PAGE_WRITE)
            new = pte_mkwrite_novma(new);
        else
            new = pte_wrprotect(new);
        if (flags & USHIELD_PAGE_EXEC)
            new = pte_mkexec(new);
        else
            new = pte_set_flags(new, _PAGE_NX);
        if (!pte_same(new, old)) {
            set_pte_at(mm, p, pte, new);
            pte_mkclean(new);
        }
        pte_unmap_unlock(pte, ptl);
    }
    if (rc == 0)
        arch_flush_tlb_mm_range(mm, first, last, PAGE_SHIFT, false);
    mmap_read_unlock(mm);
    mmput(mm);
    return rc;
}
