#ifndef USHIELD_POLICY_UAPI_H
#define USHIELD_POLICY_UAPI_H

#include "ushield_uapi.h"

/* Userspace policy-engine command protocol carried over USHIELD_IOC_*CALLBACK
 * command queue. The kernel treats it as opaque bytes. */
#define USHIELD_POLICY_CMD_PING 1
#define USHIELD_POLICY_CMD_STATS 2
#define USHIELD_POLICY_CMD_RULE_SET 3
#define USHIELD_POLICY_CMD_RULE_DEL 4
#define USHIELD_POLICY_CMD_RULE_LIST 5
#define USHIELD_POLICY_CMD_CLEAR 6
#define USHIELD_POLICY_CMD_CALLBACK_LAUNCH 7
#define USHIELD_POLICY_CMD_CALLBACK_STOP 8
#define USHIELD_POLICY_CMD_TIMER_SET 9

#define USHIELD_POLICY_MAX_RULES 256
#define USHIELD_POLICY_SIGNAL_SOCKET "/tmp/ushield-policy-signals.sock"

typedef struct ushield_pe_rule {
    uint32_t id; /* 0 on set creates */
    uint32_t scope_kind; /* USHIELD_DELEGATE_SCOPE_* */
    uint32_t scope_id;
    uint32_t task_id;
    uint32_t resource; /* ushield_resource_t */
    uint32_t operation;
    uint32_t object_type;
    uint32_t rights; /* USHIELD_PERM_* */
    uint32_t action; /* USHIELD_ACTION_* */
    uint32_t flags;
    uint64_t object_id;
    uint64_t size;
    uint64_t expires_ns;
} ushield_pe_rule_t;

typedef struct ushield_policy_request {
    uint32_t op; /* USHIELD_POLICY_CMD_* */
    uint32_t reserved;
    union {
        ushield_pe_rule_t rule;
        uint32_t rule_id;
        ushield_callback_launch_t callback;
        uint64_t callback_id;
        uint32_t interval_ms;
    } u;
} ushield_policy_request_t;

typedef struct ushield_policy_stats {
    uint64_t signals;
    uint64_t commands;
    uint64_t cache_installs;
    uint64_t cache_failures;
    uint64_t rule_count;
    uint32_t generation;
    uint32_t last_signal;
} ushield_policy_stats_t;

typedef struct ushield_policy_rule_list {
    uint32_t count;
    uint32_t reserved;
    ushield_pe_rule_t rules[12];
} ushield_policy_rule_list_t;

#endif /* USHIELD_POLICY_UAPI_H */
