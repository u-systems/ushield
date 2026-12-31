#include "../include/core.h"
#include "../include/arch.h"
#include "../include/event.h"
#include "../include/policy.h"
#include "../include/process.h"
#include "../include/signal.h"

#include <linux/moduleparam.h>
#include <linux/sched.h>

static bool ushield_traps_enabled;
module_param_named(traps, ushield_traps_enabled, bool, 0400);
MODULE_PARM_DESC(traps, "enable Linux x86-64 trap probes at load time");

int ushield_core_init(void)
{
    if (!ushield_traps_enabled)
        pr_info("trap probes disabled (load with traps=1 to enable)\n");
    return ushield_arch_init(ushield_traps_enabled);
}

void ushield_core_exit(void)
{
    ushield_arch_exit();
}

static uint32_t signal_kind(uint32_t trap_kind)
{
    switch (trap_kind) {
    case USHIELD_TRAP_SYSCALL:
        return USHIELD_SIGNAL_SYSCALL;
    case USHIELD_TRAP_PAGE_FAULT:
        return USHIELD_SIGNAL_PAGE_FAULT;
    case USHIELD_TRAP_DEBUG:
        return USHIELD_SIGNAL_DEBUG;
    case USHIELD_TRAP_GENERAL_PROTECTION:
        return USHIELD_SIGNAL_GENERAL_PROTECTION;
    case USHIELD_TRAP_INVALID_OP:
        return USHIELD_SIGNAL_INVALID_OP;
    case USHIELD_TRAP_BREAKPOINT:
        return USHIELD_SIGNAL_BREAKPOINT;
    case USHIELD_TRAP_DIVIDE:
        return USHIELD_SIGNAL_DIVIDE;
    case USHIELD_TRAP_NMI:
        return USHIELD_SIGNAL_NMI;
    default:
        return 0;
    }
}

int ushield_core_page_protect(int32_t pid, uint64_t start, uint64_t addr, uint64_t len,
                              uint32_t flags)
{
    return ushield_arch_page_protect(pid, start, addr, len, flags);
}

int ushield_core_handle_trap(const struct ushield_trap_event *event,
                             struct ushield_trap_result *result)
{
    ushield_policy_check_t req = {0};
    ushield_signal_t signal = {0};
    uint32_t bid = 0;
    uint32_t task = 0;

    if (!result)
        return -EINVAL;
    result->action = USHIELD_ACTION_ALLOW;
    result->result = 0;

    if (!ushield_traps_enabled || !event)
        return 0;

    signal.kind = signal_kind(event->kind);
    signal.pid = event->pid;
    signal.tgid = event->tgid;
    signal.cpu = event->cpu;
    signal.ip = event->ip;
    signal.sp = event->sp;
    signal.address = event->address;
    signal.error = (uint32_t)event->error;
    signal.syscall_nr = event->syscall_nr;
    signal.timestamp_ns = event->timestamp_ns;
    for (uint32_t i = 0; i < ARRAY_SIZE(signal.args); i++)
        signal.args[i] = event->args[i];
    ushield_signal_emit(&signal);

    /* The current kernel only has host-pid membership records. A task outside
     * every box is not managed yet, so traps pass through untouched. */
    if (ushield_process_find_idx((pid_t)event->pid, &bid, &task) < 0)
        return 0;

    req.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
    req.scope_id = bid;
    req.task_id = task;
    req.resource = (event->kind == USHIELD_TRAP_SYSCALL) ? USHIELD_RES_SYSCALL
                                                         : USHIELD_RES_MEM;
    req.operation = (event->kind == USHIELD_TRAP_SYSCALL) ? (uint32_t)event->syscall_nr : 0;
    req.object_type = 0;
    req.object_id = (event->kind == USHIELD_TRAP_SYSCALL) ? event->syscall_nr : event->address;
    req.rights = (event->kind == USHIELD_TRAP_SYSCALL) ? USHIELD_PERM_EXEC
                                                       : ((event->error & 2) ? USHIELD_PERM_WRITE
                                                                             : USHIELD_PERM_READ);
    req.size = 0;

    if (ushield_policy_check(&req) < 0)
        return 0;

    result->action = req.action;
    result->result = req.result;
    if (req.action & (USHIELD_ACTION_DENY | USHIELD_ACTION_KILL)) {
        ushield_produce_event_fmt(USHIELD_EVENT_TRAP, bid, task, current->pid,
                                  current_cred()->uid.val,
                                  "trap kind %u syscall %llu addr 0x%llx action 0x%02x\n",
                                  event->kind, (unsigned long long)event->syscall_nr,
                                  (unsigned long long)event->address, req.action);
    }
    return 0;
}
