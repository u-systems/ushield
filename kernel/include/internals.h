#ifndef USHIELD_INTERNALS_H
#define USHIELD_INTERNALS_H

#include "../../include/ushield_uapi.h"
#include "privilege.h"

#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>

/* ------------------------------------------------------------------------- */
/* Internal kernel-side object model.                                        */
/*                                                                           */
/* These structs hold kernel pointers and are therefore NOT part of the UAPI. */
/* Every privileged object carries an `authz` ACL set; the privilege          */
/* framework (privilege.c) is the only code that reads it to decide access.   */
/*                                                                           */
/* A `box` is one runtime and isolation scope, equivalent to a container or   */
/* VM. The target model allows boxes to nest as inner scopes inside an outer  */
/* box on the same execution plane, without a second µShield install or a    */
/* hypervisor; nesting is not implemented in this transitional model yet.     */
/* Every box starts from an empty universe and is shaped only by its delta    */
/* layers; it owns rules and processes, and holds a legacy mixed set of       */
/* members (uids, gids, pids, paths, or specific processes).                  */
/* USHIELD_MEMBER_BOX is transitional until policy groups replace it.         */
/* ------------------------------------------------------------------------- */

typedef struct ushield_exec_info {
    uint32_t active; /* currently running? */
    uint32_t reserved;
    uint64_t created_ns;
    uint64_t start_ns;
    uint64_t stop_ns;
} ushield_exec_info_t;

typedef struct ushield_process {
    ushield_acl_set_t authz;
    uint32_t id; /* index inside the box (not a host pid) */
    int32_t pid; /* host pid */
    uint32_t rules_count;
    uint32_t children_count;
    char binary_path[USHIELD_MAX_PATH];
    ushield_exec_info_t info;
    int32_t children_pids[USHIELD_MAX_CHILDREN];
    ushield_rule_t *rules[USHIELD_MAX_RULES];
} ushield_process_t;

typedef struct ushield_box {
    ushield_acl_set_t authz;
    uint32_t id;
    uint32_t default_action; /* USHIELD_ACTION_* for an unlisted access (0 = deny+kill) */
    uint32_t processes_count;
    uint32_t rules_count;
    uint32_t delta_layer_count;
    uint32_t member_count;
    char name[USHIELD_BOX_NAME_MAX];
    ushield_exec_info_t info;
    ushield_delta_layer_t *delta_layers[USHIELD_MAX_DELTA_LAYERS];
    ushield_rule_t *rules[USHIELD_MAX_RULES];
    ushield_process_t *processes[USHIELD_MAX_CHILDREN];
    ushield_member_t members[USHIELD_MAX_MEMBERS];
} ushield_box_t;

/* A per-binary execution rule, registered by the supervisor. When a binary
 * matching `binary_path` starts, it is sealed under these policy layers. */
struct ushield_target_rule {
    uint32_t active;
    uint32_t default_perm_mask; /* USHIELD_PERM_* */
    int32_t creator_pid;
    char binary_path[USHIELD_MAX_PATH];
    uint32_t layer_count;
    ushield_delta_layer_t *layers[USHIELD_MAX_DELTA_LAYERS];
    uint32_t patch_count;
    ushield_resource_patch_t *patches[USHIELD_MAX_RESOURCE_PATCHES];
};

struct ushield_registry {
    spinlock_t lock;
    ushield_principal_t supervisor; /* PID principal (pid + start), or ANY if none */
    ushield_policy_t policy;
    ushield_acl_set_t supervisor_acl; /* owner is root; gates password changes */
    uint8_t supervisor_salt[16];
    uint8_t supervisor_hash[32];
    uint32_t supervisor_iterations;
    bool supervisor_password_set;
    uint32_t boxes_count;
    ushield_box_t *boxes[USHIELD_MAX_BOXES];
    uint32_t rule_count;
    struct ushield_target_rule *target_rules[USHIELD_MAX_TARGET_RULES];
    /* Global resource rules set by the supervisor. They resolve above every
     * per-process and per-box rule. */
    uint32_t supervisor_rule_count;
    ushield_rule_t *supervisor_rules[USHIELD_MAX_RULES];
};

extern struct ushield_ring_buffer *ring_buf;
extern struct ushield_registry registry;

#define cp current->pid

/*
 * Supervisor and creation checks live here (inline) because they need the
 * registry. Security: both resolve the current task only, so they cannot be
 * used to authorize a caller-supplied principal.
 */
static inline bool ushield_is_supervisor_current(void) {
    if (registry.supervisor.kind != USHIELD_PRINCIPAL_PID)
        return false;
    ushield_principal_t me = ushield_principal_current_task();
    return ushield_principal_eq(&registry.supervisor, &me);
}

static inline int ushield_authorize_create(uint32_t create_class) {
    if (ushield_is_supervisor_current())
        return 0;
    return ushield_policy_allows(create_class) ? 0 : -EPERM;
}

/* ------------------------------------------------------------------------- */
/* Small string helpers for telemetry messages                               */
/* ------------------------------------------------------------------------- */
static inline const char *ushield_event_name(ushield_event_type_t event) {
    switch (event) {
    case USEB_(BUILD):
        return "box.build";
    case USEB_(DESTROY):
        return "box.destroy";
    case USEB_(FREEZE):
        return "box.freeze";
    case USEB_(THAW):
        return "box.thaw";
    case USEB_(DUMP):
        return "box.dump";
    case USEB_(CONFIGURE):
        return "box.configure";
    case USEB_(READ):
        return "box.read";
    case USEB_(WRITE):
        return "box.write";
    case USEB_(EXECUTE):
        return "box.execute";
    case USEP_(CREATE):
        return "process.create";
    case USEP_(START):
        return "process.start";
    case USEP_(PAUSE):
        return "process.pause";
    case USEP_(STOP):
        return "process.stop";
    case USEP_(DUMP):
        return "process.dump";
    case USEP_(CONFIGURE):
        return "process.configure";
    case USEP_(SEAL):
        return "process.seal";
    case USHIELD_EVENT_PE_REGISTER:
        return "policy.register";
    case USHIELD_EVENT_PE_EVICT:
        return "policy.evict";
    case USHIELD_EVENT_PE_REJECT:
        return "policy.reject";
    case USHIELD_EVENT_COMMAND_SUBMIT:
        return "command.submit";
    case USHIELD_EVENT_COMMAND_DELIVER:
        return "command.deliver";
    case USHIELD_EVENT_COMMAND_REPLY:
        return "command.reply";
    case USHIELD_EVENT_COMMAND_DROP:
        return "command.drop";
    case USHIELD_EVENT_DELEGATION_SET:
        return "delegation.set";
    case USHIELD_EVENT_DELEGATION_REVOKE:
        return "delegation.revoke";
    case USHIELD_EVENT_DELEGATION_DENY:
        return "delegation.deny";
    case USHIELD_EVENT_POLICY_GENERATION:
        return "policy.generation";
    case USHIELD_EVENT_POLICY_CACHE_SET:
        return "policy.cache.set";
    case USHIELD_EVENT_POLICY_CACHE_REVOKE:
        return "policy.cache.revoke";
    case USHIELD_EVENT_POLICY_CACHE_FLUSH:
        return "policy.cache.flush";
    case USHIELD_EVENT_POLICY_CHECK:
        return "policy.check";
    case USHIELD_EVENT_TIMER_PULSE:
        return "timer.pulse";
    case USHIELD_EVENT_TRAP:
        return "trap";
    default:
        return "event";
    }
}

static inline const char *ushield_resource_name(ushield_resource_t resource) {
    switch (resource) {
    case USHIELD_RES_SYSCALL:
        return "syscall";
    case USHIELD_RES_MEM:
        return "memory";
    case USHIELD_RES_FD:
        return "fd";
    case USHIELD_RES_FILE:
        return "file";
    case USHIELD_RES_NET:
        return "network";
    case USHIELD_RES_ENV:
        return "environment";
    case USHIELD_RES_PROC:
        return "process";
    case USHIELD_RES_MGMT:
        return "management";
    case USHIELD_RES_MOUNT:
        return "mount";
    default:
        return "resource";
    }
}

/* ------------------------------------------------------------------------- */
/* Rule storage helpers                                                      */
/*                                                                           */
/* Delete nulls a slot (so a later insert reuses it without shifting); the     */
/* caller holds nothing, these take registry.lock.                            */
/* ------------------------------------------------------------------------- */
static inline int ushield_rule_add(uint32_t rule_id, uint32_t *rules_count, ushield_rule_t *rules[],
                                   ushield_rule_t *rule) {
    unsigned long flags;
    int status = 0;

    spin_lock_irqsave(&registry.lock, flags);

    if (rule_id > *rules_count) {
        status = -ESRCH;
        goto out;
    }
    if (*rules_count >= USHIELD_MAX_RULES) {
        status = -ENOMEM;
        goto out;
    }

    if (!rules[rule_id]) {
        rules[rule_id] = rule;
        if (*rules_count <= rule_id)
            *rules_count = rule_id + 1;
        goto out;
    }

    for (uint32_t i = *rules_count; i > rule_id; i--)
        rules[i] = rules[i - 1];

    rules[rule_id] = rule;
    (*rules_count)++;

out:
    spin_unlock_irqrestore(&registry.lock, flags);
    return status;
}

static inline int ushield_rule_del(uint32_t rule_id, uint32_t *rules_count, ushield_rule_t *rules[]) {
    unsigned long flags;
    int status = 0;

    spin_lock_irqsave(&registry.lock, flags);

    if (!rules_count || !*rules_count || rule_id >= *rules_count) {
        status = -ESRCH;
        goto out;
    }

    kfree(rules[rule_id]);
    rules[rule_id] = NULL;

out:
    spin_unlock_irqrestore(&registry.lock, flags);
    return status;
}

#endif /* USHIELD_INTERNALS_H */
