#ifndef USHIELD_CORE_H
#define USHIELD_CORE_H

#include "../../include/ushield_uapi.h"
#include <linux/types.h>

/* Architecture-neutral trap event. The arch adapter fills this from its own
 * exception or syscall frame; the core never includes arch headers. */
enum ushield_trap_kind {
    USHIELD_TRAP_SYSCALL = 1,
    USHIELD_TRAP_PAGE_FAULT = 2,
    USHIELD_TRAP_DEBUG = 3,
    USHIELD_TRAP_GENERAL_PROTECTION = 4,
    USHIELD_TRAP_INVALID_OP = 5,
    USHIELD_TRAP_BREAKPOINT = 6,
    USHIELD_TRAP_DIVIDE = 7,
    USHIELD_TRAP_NMI = 8,
};

struct ushield_trap_event {
    uint32_t kind;   /* ushield_trap_kind */
    uint32_t cpu;
    int32_t pid;
    int32_t tgid;
    uint64_t ip;
    uint64_t sp;
    uint64_t address;
    uint64_t error;
    uint64_t syscall_nr;
    uint64_t args[6];
    uint64_t timestamp_ns;
};

struct ushield_trap_result {
    uint32_t action; /* USHIELD_ACTION_* */
    int32_t result;  /* 0 or -EPERM */
};

int ushield_core_init(void);
void ushield_core_exit(void);
int ushield_core_handle_trap(const struct ushield_trap_event *event,
                             struct ushield_trap_result *result);
int ushield_core_page_protect(int32_t pid, uint64_t start, uint64_t addr, uint64_t len,
                              uint32_t flags);

#endif /* USHIELD_CORE_H */
