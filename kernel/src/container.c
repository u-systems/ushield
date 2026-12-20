#include "../include/container.h"
#include "../include/process.h"

#include <linux/kernel.h>
#include <linux/timekeeping.h>

/* Return the container for cid, or NULL. Caller holds registry.lock. */
static inline ushield_container_t *container_locked(uint32_t cid) {
    if (cid >= registry.containers_count)
        return NULL;
    return registry.containers[cid];
}

/* Emit the denial. Never called with registry.lock held. */
static inline void deny_container(uint32_t cid, const char *verb) {
    ushield_produce_event_alarm(cid, 0, "%s denied on container %u\n", verb, cid);
}

/*
 * Create a container.
 * Security: gated by the supervisor's CREATE_CONTAINER policy; the creator
 * becomes the owner (its uid), so any process of that uid shares ownership.
 */
int ushield_container_create(const ushield_container_spec_t *spec) {
    unsigned long flags;
    ushield_container_t *container;
    int rc;

    if (!spec || spec->base_template > USHIELD_BASE_HOST_REFLECT)
        return -EINVAL;

    rc = ushield_authorize_create(USHIELD_CREATE_CONTAINER);
    if (rc < 0) {
        ushield_produce_event_alarm_permd(0, 0, "container create by pid %d\n", cp);
        return rc;
    }

    container = kzalloc(sizeof(*container), GFP_KERNEL);
    if (!container)
        return -ENOMEM;

    container->authz.owner = ushield_principal_current_user();
    container->authz.base_mask = spec->permissions & USHIELD_PERM_ALL;
    container->base = spec->base_template;
    container->info.created_ns = ktime_get_ns();

    spin_lock_irqsave(&registry.lock, flags);
    if (registry.containers_count >= USHIELD_MAX_CONTAINERS) {
        spin_unlock_irqrestore(&registry.lock, flags);
        kfree(container);
        return -ENOMEM;
    }
    container->id = registry.containers_count;
    registry.containers[registry.containers_count++] = container;
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_container(USEC_(CREATE), container->id,
                                    "container %u created (base %u, base_mask 0x%04x)\n",
                                    container->id, container->base, container->authz.base_mask);
    return (int)container->id;
}

/* Materialize the environment (namespaces, mounts, env). TODO: not yet. */
int ushield_container_apply_rules(uint32_t cid) {
    (void)cid;
    return 0;
}

static int ushield_ns_init_container(uint32_t cid) {
    (void)cid;
    return 0;
}

/*
 * Start a container.
 * Security: requires START on the container (owner, ACL, or supervisor).
 */
int ushield_container_start(uint32_t cid) {
    unsigned long flags;
    ushield_container_t *container;
    bool cold_start;
    uint32_t proc_count;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_START);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_container(cid, "start");
        return rc;
    }
    cold_start = (container->info.start_ns == 0);
    container->info.active = true;
    container->info.stop_ns = 0;
    if (cold_start)
        container->info.start_ns = ktime_get_ns();
    proc_count = container->processes_count;
    spin_unlock_irqrestore(&registry.lock, flags);

    if (cold_start) {
        rc = ushield_ns_init_container(cid);
        if (rc < 0) {
            ushield_produce_event_alarm(cid, 0, "environment init failed (%d)\n", rc);
            return rc;
        }
    }

    rc = ushield_container_apply_rules(cid);
    if (rc < 0)
        return rc;

    for (uint32_t i = 0; i < proc_count; i++)
        ushield_process_start(cid, i);

    ushield_produce_event_container(USEC_(START), cid, "container %u started\n", cid);
    return 0;
}

/*
 * Pause a container. TODO: freeze its processes.
 * Security: requires PAUSE.
 */
int ushield_container_pause(uint32_t cid) {
    unsigned long flags;
    ushield_container_t *container;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_PAUSE);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc < 0)
        deny_container(cid, "pause");
    return rc;
}

/*
 * Stop a container and all of its processes.
 * Security: requires STOP.
 */
int ushield_container_stop(uint32_t cid) {
    unsigned long flags;
    ushield_container_t *container;
    uint32_t proc_count;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_STOP);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_container(cid, "stop");
        return rc;
    }
    container->info.active = false;
    container->info.stop_ns = ktime_get_ns();
    proc_count = container->processes_count;
    spin_unlock_irqrestore(&registry.lock, flags);

    for (uint32_t i = 0; i < proc_count; i++)
        ushield_process_stop(cid, i);

    ushield_produce_event_container(USEC_(STOP), cid, "container %u stopped\n", cid);
    return 0;
}

/*
 * Delete a container and free it.
 * Security: requires DELETE. It implies STOP, so processes are torn down first.
 */
int ushield_container_delete(uint32_t cid) {
    unsigned long flags;
    ushield_container_t *container;
    uint32_t proc_count;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_DELETE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_container(cid, "delete");
        return rc;
    }
    container->info.active = false;
    proc_count = container->processes_count;
    spin_unlock_irqrestore(&registry.lock, flags);

    for (uint32_t i = 0; i < proc_count; i++)
        ushield_process_stop(cid, i);

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    for (uint32_t i = 0; i < container->rules_count; i++)
        kfree(container->rules[i]);
    for (uint32_t i = 0; i < container->delta_layer_count; i++)
        kfree(container->delta_layers[i]);
    for (uint32_t i = 0; i < container->processes_count; i++)
        kfree(container->processes[i]);
    kfree(container);

    uint32_t last = registry.containers_count - 1;
    if (cid != last) {
        registry.containers[cid] = registry.containers[last];
        registry.containers[cid]->id = cid;
    }
    registry.containers[last] = NULL;
    registry.containers_count--;
    spin_unlock_irqrestore(&registry.lock, flags);

    ushield_produce_event_container(USEC_(DELETE), cid, "container %u deleted\n", cid);
    return 0;
}

/*
 * Dump container state. TODO: copy VMA/FD/rule state to userspace.
 * Security: requires DUMP.
 */
int ushield_container_dump(uint32_t cid) {
    unsigned long flags;
    ushield_container_t *container;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_DUMP);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc < 0)
        deny_container(cid, "dump");
    return rc;
}

/*
 * Seal the calling task into a container. TODO: bind the task as a process and
 * apply the memory firewall.
 * Security: the caller must be allowed to create processes (policy) and to
 * EXECUTE inside this container.
 */
int ushield_container_self_seal(uint32_t cid) {
    unsigned long flags;
    ushield_container_t *container;
    int rc;

    rc = ushield_authorize_create(USHIELD_CREATE_PROCESS);
    if (rc < 0) {
        ushield_produce_event_alarm_permd(cid, 0, "seal by pid %d\n", cp);
        return rc;
    }

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_EXEC);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc < 0)
        deny_container(cid, "seal");
    return rc;
}

/*
 * Add or replace one ACL entry on a container.
 * Security: requires SHARE (owner and supervisor hold it implicitly). A
 * principal can never grant more than it may exercise itself.
 */
int ushield_container_acl_add(uint32_t cid, const ushield_acl_t *entry) {
    unsigned long flags;
    ushield_container_t *container;
    int rc;

    if (!entry)
        return -EINVAL;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_SHARE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_container(cid, "acl_add");
        return rc;
    }
    rc = ushield_acl_set(&container->authz, entry);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc == 0)
        ushield_produce_event_container(USHIELD_EVENT_ACL_SET, cid,
                                        "acl set on container %u (kind %u id %u perms 0x%04x)\n",
                                        cid, entry->principal.kind, entry->principal.id,
                                        entry->perms);
    return rc;
}

/*
 * Remove an ACL entry from a container.
 * Security: requires SHARE.
 */
int ushield_container_acl_del(uint32_t cid, const ushield_principal_t *principal) {
    unsigned long flags;
    ushield_container_t *container;
    int rc;

    if (!principal)
        return -EINVAL;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_SHARE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        deny_container(cid, "acl_del");
        return rc;
    }
    rc = ushield_acl_del(&container->authz, principal);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc == 0)
        ushield_produce_event_container(USHIELD_EVENT_ACL_DEL, cid,
                                        "acl removed from container %u (kind %u id %u)\n", cid,
                                        principal->kind, principal->id);
    return rc;
}

/*
 * Add a container rule.
 * Security: requires CONFIGURE.
 */
int ushield_container_configure_rule_add(uint32_t cid, uint32_t rule_id, ushield_rule_t *rule) {
    unsigned long flags;
    ushield_container_t *container;
    ushield_rule_t *copy;
    int rc;

    if (!rule)
        return -EINVAL;

    copy = kmemdup(rule, sizeof(*rule), GFP_KERNEL);
    if (!copy)
        return -ENOMEM;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        kfree(copy);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_CONFIGURE);
    if (rc < 0) {
        spin_unlock_irqrestore(&registry.lock, flags);
        kfree(copy);
        deny_container(cid, "configure");
        return rc;
    }
    /* ushield_rule_add takes registry.lock itself, so drop ours first. */
    spin_unlock_irqrestore(&registry.lock, flags);
    rc = ushield_rule_add(rule_id, &container->rules_count, container->rules, copy);
    if (rc < 0)
        kfree(copy);
    return rc;
}

/*
 * Delete a container rule.
 * Security: requires CONFIGURE.
 */
int ushield_container_configure_rule_del(uint32_t cid, uint32_t rule_id) {
    unsigned long flags;
    ushield_container_t *container;
    int rc;

    spin_lock_irqsave(&registry.lock, flags);
    container = container_locked(cid);
    if (!container) {
        spin_unlock_irqrestore(&registry.lock, flags);
        return -ESRCH;
    }
    rc = ushield_authorize(&container->authz, USHIELD_PERM_CONFIGURE);
    spin_unlock_irqrestore(&registry.lock, flags);
    if (rc < 0) {
        deny_container(cid, "configure");
        return rc;
    }
    return ushield_rule_del(rule_id, &container->rules_count, container->rules);
}
