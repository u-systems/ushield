#define pr_fmt(fmt) "[µShield] " fmt

#include <linux/cdev.h>
#include <linux/cred.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "../include/box.h"
#include "../include/event.h"
#include "../include/internals.h"
#include "../include/privilege.h"
#include "../include/policy.h"
#include "../include/process.h"
#include "../include/timer.h"
#include "../include/core.h"
#include "../include/signal.h"
#include "../include/callback.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("tralsesec");
MODULE_DESCRIPTION("µShield Ring 0 mechanism, policy-engine transport and delegation checks");
MODULE_VERSION("0.5.0");

/* Shared symbols, defined once here and referenced by the other TUs. */
struct ushield_registry registry;
struct ushield_ring_buffer *ring_buf;

static dev_t ushield_dev;
static struct cdev ushield_cdev;
static struct class *ushield_class;
static struct device *ushield_device;
static unsigned int ring_order;

/* ------------------------------------------------------------------------- */
/* Target rule table                                                         */
/* ------------------------------------------------------------------------- */

/* Caller must hold registry.lock. Returns index or -ENOENT. */
static int target_rule_find_locked(const char *binary_path) {
    for (uint32_t i = 0; i < registry.rule_count; i++) {
        if (registry.target_rules[i] &&
            strncmp(registry.target_rules[i]->binary_path, binary_path, USHIELD_MAX_PATH) == 0)
            return (int)i;
    }
    return -ENOENT;
}

/*
 * Register (or update) a per-binary target rule.
 * Security: gated by the supervisor's CREATE_TARGET policy.
 */
static int target_rule_register(const ushield_target_config_t *cfg) {
    unsigned long flags;
    struct ushield_target_rule *rule;
    int idx;
    int status = 0;

    status = ushield_authorize_create(USHIELD_CREATE_TARGET);
    if (status < 0) {
        ushield_produce_event_alarm_permd(0, 0, "target register by pid %d\n", cp);
        return status;
    }

    spin_lock_irqsave(&registry.lock, flags);

    idx = target_rule_find_locked(cfg->binary_path);
    if (idx >= 0) {
        rule = registry.target_rules[idx];
        rule->default_perm_mask = cfg->default_perm_mask & USHIELD_PERM_ALL;
    } else if (registry.rule_count < USHIELD_MAX_TARGET_RULES) {
        rule = kzalloc(sizeof(*rule), GFP_KERNEL);
        if (!rule) {
            status = -ENOMEM;
            goto out;
        }
        strscpy(rule->binary_path, cfg->binary_path, sizeof(rule->binary_path));
        rule->default_perm_mask = cfg->default_perm_mask & USHIELD_PERM_ALL;
        rule->creator_pid = cp;
        rule->active = 1;
        registry.target_rules[registry.rule_count++] = rule;
    } else {
        status = -ENOMEM;
    }

out:
    spin_unlock_irqrestore(&registry.lock, flags);

    if (status == 0)
        ushield_produce_event_sys(USEP_(SEAL), "target '%s' registered (base_mask 0x%04x)\n",
                                  cfg->binary_path, cfg->default_perm_mask);
    return status;
}

/*
 * Remove a per-binary target rule.
 * Security: supervisor only (global configuration).
 */
static int target_rule_unregister(const ushield_target_config_t *cfg) {
    unsigned long flags;
    int idx;
    int status = -ENOENT;

    if (!ushield_is_supervisor_current())
        return -EPERM;

    spin_lock_irqsave(&registry.lock, flags);

    idx = target_rule_find_locked(cfg->binary_path);
    if (idx >= 0) {
        struct ushield_target_rule *rule = registry.target_rules[idx];
        for (uint32_t i = 0; i < rule->layer_count; i++)
            kfree(rule->layers[i]);
        for (uint32_t i = 0; i < rule->patch_count; i++)
            kfree(rule->patches[i]);
        kfree(rule);

        uint32_t last = registry.rule_count - 1;
        if ((uint32_t)idx != last)
            registry.target_rules[idx] = registry.target_rules[last];
        registry.target_rules[last] = NULL;
        registry.rule_count--;
        status = 0;
    }

    spin_unlock_irqrestore(&registry.lock, flags);

    if (status == 0)
        ushield_produce_event_sys(USEP_(STOP), "target '%s' unregistered\n", cfg->binary_path);
    return status;
}

/*
 * Attach a delta layer to the most recently registered target.
 * Security: supervisor only. TODO: give DELTA a target selector.
 */
static int target_rule_push_delta(const ushield_delta_layer_t *layer) {
    unsigned long flags;
    int status = -ENOENT;

    if (!ushield_is_supervisor_current())
        return -EPERM;

    spin_lock_irqsave(&registry.lock, flags);

    if (registry.rule_count > 0) {
        struct ushield_target_rule *rule = registry.target_rules[registry.rule_count - 1];
        if (rule->layer_count < USHIELD_MAX_DELTA_LAYERS) {
            ushield_delta_layer_t *copy = kmemdup(layer, sizeof(*layer), GFP_KERNEL);
            if (!copy) {
                status = -ENOMEM;
            } else {
                uint32_t slot = rule->layer_count;
                copy->layer_id = slot;
                rule->layers[slot] = copy;
                rule->layer_count++;
                status = 0;
            }
        } else {
            status = -ENOMEM;
        }
    }

    spin_unlock_irqrestore(&registry.lock, flags);

    if (status == 0)
        ushield_produce_event_sys(USEP_(CONFIGURE), "delta attached (%u ops)\n", layer->op_count);
    return status;
}

/*
 * Add or update a resource hot-patch on a target.
 * Security: supervisor only.
 */
static int target_rule_patch(const ushield_resource_patch_t *patch) {
    unsigned long flags;
    int idx;
    int status = -ENOENT;

    if (!ushield_is_supervisor_current())
        return -EPERM;

    spin_lock_irqsave(&registry.lock, flags);

    idx = target_rule_find_locked(patch->binary_path);
    if (idx >= 0) {
        struct ushield_target_rule *rule = registry.target_rules[idx];
        bool updated = false;

        for (uint32_t i = 0; i < rule->patch_count; i++) {
            if (rule->patches[i]->resource_type == patch->resource_type &&
                rule->patches[i]->resource_id == patch->resource_id) {
                memcpy(rule->patches[i], patch, sizeof(*patch));
                updated = true;
                status = 0;
                break;
            }
        }
        if (!updated) {
            if (rule->patch_count < USHIELD_MAX_RESOURCE_PATCHES) {
                ushield_resource_patch_t *copy = kmemdup(patch, sizeof(*patch), GFP_KERNEL);
                if (!copy) {
                    status = -ENOMEM;
                } else {
                    rule->patches[rule->patch_count++] = copy;
                    status = 0;
                }
            } else {
                status = -ENOMEM;
            }
        }
    }

    spin_unlock_irqrestore(&registry.lock, flags);

    if (status == 0)
        ushield_produce_event_sys(USEP_(CONFIGURE), "patched %s:%llu on '%s' (action 0x%02x)\n",
                                  ushield_resource_name(patch->resource_type),
                                  (unsigned long long)patch->resource_id, patch->binary_path,
                                  patch->action);
    return status;
}

/* ------------------------------------------------------------------------- */
/* Char device                                                               */
/* ------------------------------------------------------------------------- */

static int ushield_open(struct inode *inode, struct file *file) {
    ushield_produce_event_req(USHIELD_EVENT_REQ_OPEN_DEVICE, "device opened by pid %d (uid %u)\n",
                              cp, current_cred()->uid.val);
    return 0;
}

static int ushield_release(struct inode *inode, struct file *file) {
    uint32_t count;

    spin_lock(&registry.lock);
    count = registry.boxes_count;
    spin_unlock(&registry.lock);

    for (uint32_t i = 0; i < count; i++)
        ushield_box_freeze(i);

    ushield_produce_event_req(USHIELD_EVENT_REQ_CLOSE_DEVICE, "device closed by pid %d\n", cp);
    return 0;
}

static long ushield_ioctl(struct file *file, unsigned int cmd, unsigned long arg) {
    switch (cmd) {
    case USHIELD_IOC_PING:
        ushield_produce_event_req(USHIELD_EVENT_REQ_PING, "PING from pid %d\n", cp);
        return 0;

    case USHIELD_IOC_GET_VERSION: {
        uint32_t version = USHIELD_ABI_VERSION;
        return copy_to_user((uint32_t __user *)arg, &version, sizeof(version)) ? -EFAULT : 0;
    }

    case USHIELD_IOC_REGISTER_SUPERVISOR: {
        ushield_password_t pw;
        unsigned long flags;
        int rc;

        if (copy_from_user(&pw, (void __user *)arg, sizeof(pw)))
            return -EFAULT;
        pw.value[USHIELD_MAX_PASSWORD - 1] = '\0';

        rc = ushield_verify_supervisor(pw.value);
        if (rc < 0) {
            ushield_produce_event_alarm_permd(0, 0, "pid %d failed supervisor auth\n", cp);
            return rc;
        }

        spin_lock_irqsave(&registry.lock, flags);
        if (registry.supervisor.kind == USHIELD_PRINCIPAL_PID && ushield_supervisor_alive() &&
            !ushield_is_supervisor_current()) {
            spin_unlock_irqrestore(&registry.lock, flags);
            ushield_produce_event_alarm(0, 0, "supervisor %u still alive, refusing pid %d\n",
                                        registry.supervisor.id, cp);
            return -EBUSY;
        }
        registry.supervisor = ushield_principal_current_task();
        spin_unlock_irqrestore(&registry.lock, flags);

        ushield_produce_event_sys(USUP_(REGISTER), "pid %d is supervisor\n", cp);
        return 0;
    }

    case USHIELD_IOC_SET_PASSWORD: {
        ushield_password_t pw;
        int rc;

        /* Security: only a supervisor may change the password, and among
         * supervisors only root or a principal granted PASSWD. */
        if (current_cred()->uid.val != 0 && !ushield_is_supervisor_current())
            return -EPERM;
        if (ushield_authorize_acl_only(&registry.supervisor_acl, USHIELD_PERM_PASSWD) < 0)
            return -EPERM;
        if (copy_from_user(&pw, (void __user *)arg, sizeof(pw)))
            return -EFAULT;
        pw.value[USHIELD_MAX_PASSWORD - 1] = '\0';

        rc = ushield_password_set(pw.value, &pw);
        if (rc)
            return rc;
        if (copy_to_user((void __user *)arg, &pw, sizeof(pw)))
            return -EFAULT;

        ushield_produce_event_sys(USUP_(SET_PASSWORD), "password %s by pid %d\n",
                                  ushield_password_enabled() ? "set" : "cleared", cp);
        return 0;
    }

    case USHIELD_IOC_SET_PASSWORD_HASH: {
        ushield_password_t pw;
        int rc;

        if (current_cred()->uid.val != 0 && !ushield_is_supervisor_current())
            return -EPERM;
        if (ushield_authorize_acl_only(&registry.supervisor_acl, USHIELD_PERM_PASSWD) < 0)
            return -EPERM;
        if (copy_from_user(&pw, (void __user *)arg, sizeof(pw)))
            return -EFAULT;
        rc = ushield_password_set_hash(&pw);
        return rc;
    }

    case USHIELD_IOC_UNREGISTER_SUPERVISOR: {
        unsigned long flags;

        if (!ushield_is_supervisor_current())
            return -EPERM;

        spin_lock_irqsave(&registry.lock, flags);
        registry.supervisor = ushield_principal_uid(0);
        spin_unlock_irqrestore(&registry.lock, flags);

        ushield_produce_event_sys(USUP_(UNREGISTER), "pid %d stepped down\n", cp);
        return 0;
    }

    case USHIELD_IOC_SEAL: {
        ushield_seal_request_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        req.binary_path[USHIELD_MAX_PATH - 1] = '\0';
        return ushield_process_seal(&req);
    }

    case USHIELD_IOC_REGISTER_TARGET: {
        ushield_target_config_t cfg;
        if (copy_from_user(&cfg, (void __user *)arg, sizeof(cfg)))
            return -EFAULT;
        cfg.binary_path[USHIELD_MAX_PATH - 1] = '\0';
        if (cfg.binary_path[0] == '\0')
            return -EINVAL;
        return target_rule_register(&cfg);
    }

    case USHIELD_IOC_UNREGISTER_TARGET: {
        ushield_target_config_t cfg;
        if (copy_from_user(&cfg, (void __user *)arg, sizeof(cfg)))
            return -EFAULT;
        cfg.binary_path[USHIELD_MAX_PATH - 1] = '\0';
        return target_rule_unregister(&cfg);
    }

    case USHIELD_IOC_PAUSE_TARGET: {
        uint32_t pid;
        if (copy_from_user(&pid, (uint32_t __user *)arg, sizeof(pid)))
            return -EFAULT;
        return ushield_pause_process((pid_t)pid);
    }

    case USHIELD_IOC_RESUME_TARGET: {
        uint32_t pid;
        if (copy_from_user(&pid, (uint32_t __user *)arg, sizeof(pid)))
            return -EFAULT;
        return ushield_resume_process((pid_t)pid);
    }

    case USHIELD_IOC_PUSH_DELTA: {
        ushield_delta_layer_t *layer = kmalloc(sizeof(*layer), GFP_KERNEL);
        int rc;
        if (!layer)
            return -ENOMEM;
        if (copy_from_user(layer, (void __user *)arg, sizeof(*layer))) {
            kfree(layer);
            return -EFAULT;
        }
        rc = target_rule_push_delta(layer);
        kfree(layer);
        return rc;
    }

    case USHIELD_IOC_PATCH_RESOURCE: {
        ushield_resource_patch_t patch;
        if (copy_from_user(&patch, (void __user *)arg, sizeof(patch)))
            return -EFAULT;
        patch.binary_path[USHIELD_MAX_PATH - 1] = '\0';
        patch.resource_name[USHIELD_MAX_PATH - 1] = '\0';
        return target_rule_patch(&patch);
    }

    case USHIELD_IOC_BOX_BUILD: {
        ushield_box_spec_t spec;
        if (copy_from_user(&spec, (void __user *)arg, sizeof(spec)))
            return -EFAULT;
        return ushield_box_build(&spec);
    }

    case USHIELD_IOC_BOX_DESTROY:
    case USHIELD_IOC_BOX_FREEZE:
    case USHIELD_IOC_BOX_THAW: {
        uint32_t bid;
        if (copy_from_user(&bid, (uint32_t __user *)arg, sizeof(bid)))
            return -EFAULT;
        switch (cmd) {
        case USHIELD_IOC_BOX_DESTROY:
            return ushield_box_destroy(bid);
        case USHIELD_IOC_BOX_FREEZE:
            return ushield_box_freeze(bid);
        default:
            return ushield_box_thaw(bid);
        }
    }

    case USHIELD_IOC_BOX_DUMP: {
        ushield_dump_request_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        return ushield_box_dump(&req);
    }

    case USHIELD_IOC_PROCESS_START:
    case USHIELD_IOC_PROCESS_PAUSE:
    case USHIELD_IOC_PROCESS_STOP: {
        ushield_target_t target;
        if (copy_from_user(&target, (void __user *)arg, sizeof(target)))
            return -EFAULT;
        switch (cmd) {
        case USHIELD_IOC_PROCESS_START:
            return ushield_process_start(target.box, target.pid);
        case USHIELD_IOC_PROCESS_PAUSE:
            return ushield_process_pause(target.box, target.pid);
        default:
            return ushield_process_stop(target.box, target.pid);
        }
    }

    case USHIELD_IOC_ACL: {
        ushield_acl_request_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        return ushield_acl_apply(&req);
    }

    case USHIELD_IOC_RULE: {
        ushield_rule_request_t *req = kmalloc(sizeof(*req), GFP_KERNEL);
        int rc;
        if (!req)
            return -ENOMEM;
        if (copy_from_user(req, (void __user *)arg, sizeof(*req))) {
            kfree(req);
            return -EFAULT;
        }
        rc = ushield_rule_apply(req);
        kfree(req);
        return rc;
    }

    case USHIELD_IOC_RESOLVE: {
        ushield_resolve_request_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        req.match_path[USHIELD_MAX_PATH - 1] = '\0';
        return ushield_resolve_action(&req);
    }

    case USHIELD_IOC_POLICY_SET: {
        ushield_policy_t policy;
        unsigned long flags;

        if (!ushield_is_supervisor_current())
            return -EPERM;
        if (copy_from_user(&policy, (void __user *)arg, sizeof(policy)))
            return -EFAULT;

        spin_lock_irqsave(&registry.lock, flags);
        int rc = ushield_policy_set(&policy);
        spin_unlock_irqrestore(&registry.lock, flags);

        if (rc == 0)
            ushield_produce_event_sys(USHIELD_EVENT_POLICY_SET,
                                      "policy updated (default_allow 0x%02x, %u rules)\n",
                                      policy.default_allow, policy.rule_count);
        return rc;
    }

    case USHIELD_IOC_POLICY_GET: {
        ushield_policy_t policy;
        unsigned long flags;

        spin_lock_irqsave(&registry.lock, flags);
        ushield_policy_get(&policy);
        spin_unlock_irqrestore(&registry.lock, flags);

        return copy_to_user((void __user *)arg, &policy, sizeof(policy)) ? -EFAULT : 0;
    }

    case USHIELD_IOC_BOX_MEMBER_ADD: {
        ushield_member_request_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        req.member.path[USHIELD_MAX_PATH - 1] = '\0';
        return ushield_box_member_add(&req);
    }

    case USHIELD_IOC_BOX_MEMBER_DEL: {
        ushield_member_request_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        return ushield_box_member_del(&req);
    }

    case USHIELD_IOC_PROCESS_CREATE:
    case USHIELD_IOC_PROCESS_CONFIGURE:
        return -ENOSYS;

    case USHIELD_IOC_PE_REGISTER: {
        ushield_pe_register_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        req.path[USHIELD_MAX_PATH - 1] = '\0';
        return ushield_policy_engine_register(&req);
    }

    case USHIELD_IOC_PE_EVICT:
        return ushield_policy_engine_evict();

    case USHIELD_IOC_PE_INFO: {
        ushield_pe_info_t info;
        int rc = ushield_policy_engine_info(&info);
        if (rc)
            return rc;
        return copy_to_user((void __user *)arg, &info, sizeof(info)) ? -EFAULT : 0;
    }

    case USHIELD_IOC_CMD_SUBMIT: {
        ushield_command_t *cmd = kmalloc(sizeof(*cmd), GFP_KERNEL);
        int rc;
        if (!cmd)
            return -ENOMEM;
        if (copy_from_user(cmd, (void __user *)arg, sizeof(*cmd))) {
            kfree(cmd);
            return -EFAULT;
        }
        rc = ushield_command_submit(cmd);
        if (rc == 0 && copy_to_user((void __user *)arg, cmd, sizeof(*cmd)))
            rc = -EFAULT;
        kfree(cmd);
        return rc;
    }

    case USHIELD_IOC_CMD_RESULT: {
        ushield_command_result_t *result = kmalloc(sizeof(*result), GFP_KERNEL);
        int rc;
        if (!result)
            return -ENOMEM;
        if (copy_from_user(result, (void __user *)arg, sizeof(*result))) {
            kfree(result);
            return -EFAULT;
        }
        rc = ushield_command_result(result);
        if (rc == 0 && copy_to_user((void __user *)arg, result, sizeof(*result)))
            rc = -EFAULT;
        kfree(result);
        return rc;
    }

    case USHIELD_IOC_PE_RECV: {
        ushield_command_t *cmd = kmalloc(sizeof(*cmd), GFP_KERNEL);
        int rc;
        if (!cmd)
            return -ENOMEM;
        rc = ushield_pe_recv(cmd);
        if (rc == 0 && copy_to_user((void __user *)arg, cmd, sizeof(*cmd)))
            rc = -EFAULT;
        kfree(cmd);
        return rc;
    }

    case USHIELD_IOC_PE_REPLY: {
        ushield_command_result_t *result = kmalloc(sizeof(*result), GFP_KERNEL);
        int rc;
        if (!result)
            return -ENOMEM;
        if (copy_from_user(result, (void __user *)arg, sizeof(*result))) {
            kfree(result);
            return -EFAULT;
        }
        rc = ushield_pe_reply(result);
        kfree(result);
        return rc;
    }

    case USHIELD_IOC_DELEGATE: {
        ushield_delegation_request_t req;
        int rc;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        rc = ushield_delegation_apply(&req);
        if (rc == 0 && copy_to_user((void __user *)arg, &req, sizeof(req)))
            rc = -EFAULT;
        return rc;
    }

    case USHIELD_IOC_DELEGATE_CHECK: {
        ushield_delegation_check_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        if (!ushield_delegation_authorized(req.scope_kind, req.scope_id, req.task_id,
                                           req.operation_class, req.operation_id,
                                           req.object_type, req.object_id, req.rights,
                                           req.size)) {
            ushield_produce_event_alarm(0, 0, "delegation check denied by pid %d\n", cp);
            return -EPERM;
        }
        return 0;
    }

    case USHIELD_IOC_POLICY_GENERATION: {
        uint32_t generation;
        if (copy_from_user(&generation, (void __user *)arg, sizeof(generation)))
            return -EFAULT;
        return ushield_policy_generation_set(generation);
    }

    case USHIELD_IOC_CACHE_INSTALL: {
        ushield_policy_cache_entry_t entry;
        int rc;
        if (copy_from_user(&entry, (void __user *)arg, sizeof(entry)))
            return -EFAULT;
        rc = ushield_policy_cache_install(&entry);
        if (rc == 0 && copy_to_user((void __user *)arg, &entry, sizeof(entry)))
            rc = -EFAULT;
        return rc;
    }

    case USHIELD_IOC_CACHE_REVOKE: {
        uint64_t id;
        if (copy_from_user(&id, (void __user *)arg, sizeof(id)))
            return -EFAULT;
        return ushield_policy_cache_revoke(id);
    }

    case USHIELD_IOC_CACHE_FLUSH:
        return ushield_policy_cache_flush();

    case USHIELD_IOC_POLICY_CHECK: {
        ushield_policy_check_t req;
        int rc;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        rc = ushield_policy_check(&req);
        if (rc == 0 && copy_to_user((void __user *)arg, &req, sizeof(req)))
            rc = -EFAULT;
        return rc;
    }

    case USHIELD_IOC_TIMER_SET: {
        ushield_timer_config_t cfg;
        if (copy_from_user(&cfg, (void __user *)arg, sizeof(cfg)))
            return -EFAULT;
        if (cfg.flags)
            return -EINVAL;
        if (current_cred()->uid.val != 0 && !ushield_is_supervisor_current() &&
            !ushield_policy_engine_is_current())
            return -EPERM;
        return ushield_timer_set(cfg.interval_ms);
    }

    case USHIELD_IOC_SIGNAL_RECV: {
        ushield_signal_t signal;
        int rc;
        rc = ushield_signal_recv(&signal);
        if (rc)
            return rc;
        return copy_to_user((void __user *)arg, &signal, sizeof(signal)) ? -EFAULT : 0;
    }

    case USHIELD_IOC_SIGNAL_INFO: {
        ushield_signal_info_t info;
        int rc = ushield_signal_info(&info);
        if (rc)
            return rc;
        return copy_to_user((void __user *)arg, &info, sizeof(info)) ? -EFAULT : 0;
    }

    case USHIELD_IOC_SIGNAL_FLUSH:
        return ushield_signal_flush();

    case USHIELD_IOC_CALLBACK_REGISTER: {
        ushield_callback_record_t record;
        int rc;
        if (copy_from_user(&record, (void __user *)arg, sizeof(record)))
            return -EFAULT;
        rc = ushield_callback_register(&record);
        if (rc == 0 && copy_to_user((void __user *)arg, &record, sizeof(record)))
            rc = -EFAULT;
        return rc;
    }

    case USHIELD_IOC_CALLBACK_AGENT: {
        ushield_callback_agent_t agent;
        if (copy_from_user(&agent, (void __user *)arg, sizeof(agent)))
            return -EFAULT;
        agent.path[USHIELD_MAX_PATH - 1] = '\0';
        return ushield_callback_agent_set(&agent);
    }

    case USHIELD_IOC_CALLBACK_LAUNCH: {
        ushield_callback_launch_t launch;
        if (copy_from_user(&launch, (void __user *)arg, sizeof(launch)))
            return -EFAULT;
        return ushield_callback_launch(&launch);
    }

    case USHIELD_IOC_CALLBACK_QUERY: {
        ushield_callback_record_t record;
        int rc;
        if (copy_from_user(&record, (void __user *)arg, sizeof(record)))
            return -EFAULT;
        rc = ushield_callback_query(&record);
        if (rc == 0 && copy_to_user((void __user *)arg, &record, sizeof(record)))
            rc = -EFAULT;
        return rc;
    }

    case USHIELD_IOC_CALLBACK_REVOKE: {
        uint64_t id;
        if (copy_from_user(&id, (void __user *)arg, sizeof(id)))
            return -EFAULT;
        return ushield_callback_revoke(id);
    }

    case USHIELD_IOC_PAGE_PROTECT: {
        ushield_page_protect_t req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;
        if (current_cred()->uid.val != 0 && !ushield_policy_engine_is_current())
            return -EPERM;
        return ushield_core_page_protect(req.pid, req.start, req.addr, req.len, req.flags);
    }

    case USHIELD_IOC_TASK_INFO: {
        ushield_task_info_t info;
        int rc;
        if (copy_from_user(&info, (void __user *)arg, sizeof(info)))
            return -EFAULT;
        rc = ushield_task_info(&info);
        if (rc == 0 && copy_to_user((void __user *)arg, &info, sizeof(info)))
            rc = -EFAULT;
        return rc;
    }

    case USHIELD_IOC_CALLBACK_STOP: {
        uint64_t id;
        if (copy_from_user(&id, (void __user *)arg, sizeof(id)))
            return -EFAULT;
        return ushield_callback_stop(id);
    }

    default:
        pr_warn("unknown ioctl 0x%x from pid %d\n", cmd, cp);
        return -ENOTTY;
    }
}

static int ushield_mmap(struct file *file, struct vm_area_struct *vma) {
    unsigned long size = vma->vm_end - vma->vm_start;
    unsigned long pfn;

    if (vma->vm_pgoff != 0)
        return -EINVAL;
    if (size == 0 || size > PAGE_ALIGN(sizeof(struct ushield_ring_buffer)))
        return -EINVAL;

    pfn = virt_to_phys((void *)ring_buf) >> PAGE_SHIFT;
    vm_flags_set(vma, VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
    return remap_pfn_range(vma, vma->vm_start, pfn, size, vma->vm_page_prot);
}

static const struct file_operations ushield_fops = {
    .owner = THIS_MODULE,
    .open = ushield_open,
    .release = ushield_release,
    .unlocked_ioctl = ushield_ioctl,
    .mmap = ushield_mmap,
};

static char *ushield_devnode(const struct device *dev, umode_t *mode) {
    if (mode)
        *mode = 0666;
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Module lifecycle                                                          */
/* ------------------------------------------------------------------------- */

static int __init ushield_init(void) {
    int ret;

    pr_info("initializing Ring 0 driver...\n");

    ring_order = get_order(sizeof(struct ushield_ring_buffer));
    ring_buf = (struct ushield_ring_buffer *)__get_free_pages(GFP_KERNEL | __GFP_ZERO, ring_order);
    if (!ring_buf) {
        pr_err("failed to allocate telemetry ring\n");
        return -ENOMEM;
    }
    ring_buf->capacity = USHIELD_RING_CAPACITY;

    spin_lock_init(&registry.lock);
    registry.supervisor = ushield_principal_uid(0);
    registry.boxes_count = 0;
    registry.rule_count = 0;
    ushield_policy_reset();
    ushield_policy_plane_init();
    ushield_timer_init();
    ushield_signal_init();
    ushield_callback_init();
    ushield_core_init();
    registry.supervisor_acl.owner = ushield_principal_uid(0); /* root owns the role */
    registry.supervisor_acl.base_mask = 0;
    registry.supervisor_acl.acl_count = 0;

    ret = alloc_chrdev_region(&ushield_dev, 0, 1, USHIELD_DEVICE_NAME);
    if (ret < 0) {
        pr_err("alloc_chrdev_region failed: %d\n", ret);
        goto fail_ring;
    }

    cdev_init(&ushield_cdev, &ushield_fops);
    ushield_cdev.owner = THIS_MODULE;
    ret = cdev_add(&ushield_cdev, ushield_dev, 1);
    if (ret < 0) {
        pr_err("cdev_add failed: %d\n", ret);
        goto fail_region;
    }

    ushield_class = class_create(USHIELD_CLASS_NAME);
    if (IS_ERR(ushield_class)) {
        ret = PTR_ERR(ushield_class);
        pr_err("class_create failed: %d\n", ret);
        goto fail_cdev;
    }
    ushield_class->devnode = ushield_devnode;

    ushield_device = device_create(ushield_class, NULL, ushield_dev, NULL, USHIELD_DEVICE_NAME);
    if (IS_ERR(ushield_device)) {
        ret = PTR_ERR(ushield_device);
        pr_err("device_create failed: %d\n", ret);
        goto fail_class;
    }

    ushield_produce_event_req(USHIELD_EVENT_REQ_INITIALIZE, "module initialized (ABI 0x%08x)\n",
                              USHIELD_ABI_VERSION);
    pr_info("/dev/%s ready (major %d, minor %d)\n", USHIELD_DEVICE_NAME, MAJOR(ushield_dev),
            MINOR(ushield_dev));
    return 0;

fail_class:
    class_destroy(ushield_class);
fail_cdev:
    cdev_del(&ushield_cdev);
fail_region:
    unregister_chrdev_region(ushield_dev, 1);
fail_ring:
    free_pages((unsigned long)ring_buf, ring_order);
    ring_buf = NULL;
    return ret;
}

static void __exit ushield_exit(void) {
    ushield_core_exit();
    ushield_timer_exit();
    ushield_callback_exit();
    ushield_signal_exit();
    ushield_policy_plane_exit();

    for (uint32_t i = 0; i < registry.rule_count; i++) {
        struct ushield_target_rule *rule = registry.target_rules[i];
        if (!rule)
            continue;
        for (uint32_t j = 0; j < rule->layer_count; j++)
            kfree(rule->layers[j]);
        for (uint32_t j = 0; j < rule->patch_count; j++)
            kfree(rule->patches[j]);
        kfree(rule);
    }
    registry.rule_count = 0;

    for (uint32_t i = 0; i < registry.supervisor_rule_count; i++)
        kfree(registry.supervisor_rules[i]);
    registry.supervisor_rule_count = 0;

    while (registry.boxes_count > 0)
        ushield_box_destroy(registry.boxes_count - 1);

    device_destroy(ushield_class, ushield_dev);
    class_destroy(ushield_class);
    cdev_del(&ushield_cdev);
    unregister_chrdev_region(ushield_dev, 1);

    if (ring_buf) {
        free_pages((unsigned long)ring_buf, ring_order);
        ring_buf = NULL;
    }

    pr_info("unloaded cleanly\n");
}

module_init(ushield_init);
module_exit(ushield_exit);
