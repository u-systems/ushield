#include "../include/container.h"
#include "../include/process.h"

#include <linux/kernel.h>
#include <linux/timekeeping.h>

/*
 * Permission gate for a container-scoped control operation.
 *
 * The master supervisor and the container owner bypass the matrix; everyone
 * else must hold the permission bit implied by the event. Failed checks are
 * streamed as ATTENTION telemetry.
 */
int ushield_container_check(uint32_t cid, ushield_event_type_t event, ushield_resource_t resource) {
    unsigned long flags;
    int status = 0;
    uint32_t need = 0;
    ushield_container_t *container;

    spin_lock_irqsave(&registry.lock, flags);

    if (cid >= registry.containers_count || !registry.containers[cid]) {
        spin_unlock_irqrestore(&registry.lock, flags);
        ushield_produce_event_alarm(cid, 0, "no such container %u\n", cid);
        return -ESRCH;
    }

    container = registry.containers[cid];

    if (cp == master || cp == container->owner)
        goto out;

    switch (event) {
    case USEC_(START):
    case USEC_(STOP):
    case USEC_(PAUSE):
    case USEC_(DELETE):
    case USEC_(CONFIGURE):
        need = USHIELD_PERM_MGMT;
        break;
    case USEC_(READ):
    case USEC_(DUMP):
        need = USHIELD_PERM_READ;
        break;
    case USEC_(WRITE):
        need = USHIELD_PERM_WRITE;
        break;
    case USEC_(EXECUTE):
        need = USHIELD_PERM_EXEC;
        break;
    default:
        status = -EINVAL;
        goto out;
    }

    if (container->permissions & need)
        goto out;

    status = -EPERM;

out:
    spin_unlock_irqrestore(&registry.lock, flags);

    if (status == -EPERM)
        ushield_produce_event_alarm(cid, 0, "%s denied on %s of container %u\n",
                                    ushield_event_name(event), ushield_resource_name(resource), cid);

    return status;
}

int ushield_container_create(const ushield_container_spec_t *spec) {
    unsigned long flags;
    ushield_container_t *container;

    if (!spec || spec->base_template > USHIELD_BASE_HOST_REFLECT)
        return -EINVAL;

    container = kzalloc(sizeof(*container), GFP_KERNEL);
    if (!container)
        return -ENOMEM;

    container->permissions = spec->permissions & USHIELD_PERM_ALL;
    container->base = spec->base_template;
    container->owner = cp;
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
                                    "container %u created (base %u, perms 0x%02x)\n", container->id,
                                    container->base, container->permissions);

    return (int)container->id;
}

/* Materialize the container's environment (namespaces, mounts, env).
 * TODO: implement the real Layer-1/2 setup; today the delta layers are stored
 * but not yet applied because the memory-firewall plane does not exist. */
int ushield_container_apply_rules(uint32_t cid) {
    (void)cid;
    return 0;
}

static int ushield_ns_init_container(uint32_t cid) {
    (void)cid;
    return 0;
}

int ushield_container_start(uint32_t cid) {
    unsigned long flags;
    ushield_container_t *container;
    bool cold_start;
    uint32_t proc_count;
    int err;

    err = ushield_container_security_check(cid, START, MGMT);
    if (err < 0)
        return err;

    spin_lock_irqsave(&registry.lock, flags);
    container = registry.containers[cid];
    cold_start = (container->info.start_ns == 0);
    proc_count = container->processes_count;
    container->info.active = true;
    container->info.stop_ns = 0;
    if (cold_start)
        container->info.start_ns = ktime_get_ns();
    spin_unlock_irqrestore(&registry.lock, flags);

    if (cold_start) {
        err = ushield_ns_init_container(cid);
        if (err < 0) {
            ushield_produce_event_alarm(cid, 0, "environment init failed for container %u (%d)\n",
                                        cid, err);
            return err;
        }
    }

    err = ushield_container_apply_rules(cid);
    if (err < 0)
        return err;

    for (uint32_t i = 0; i < proc_count; i++) {
        if (ushield_process_start(cid, i) < 0)
            ushield_produce_event_process(USEP_(START), cid, i, "process %u failed to start\n", i);
    }

    ushield_produce_event_container(USEC_(START), cid, "container %u %s (%u processes)\n", cid,
                                    cold_start ? "started" : "resumed", proc_count);
    return 0;
}

int ushield_container_pause(uint32_t cid) {
    /* TODO: freeze every process of the container. */
    return ushield_container_security_check(cid, PAUSE, MGMT);
}

int ushield_container_stop(uint32_t cid) {
    unsigned long flags;
    uint32_t proc_count;
    int err = ushield_container_security_check(cid, STOP, MGMT);

    if (err < 0)
        return err;

    spin_lock_irqsave(&registry.lock, flags);
    registry.containers[cid]->info.active = false;
    registry.containers[cid]->info.stop_ns = ktime_get_ns();
    proc_count = registry.containers[cid]->processes_count;
    spin_unlock_irqrestore(&registry.lock, flags);

    for (uint32_t i = 0; i < proc_count; i++)
        ushield_process_stop(cid, i);

    ushield_produce_event_container(USEC_(STOP), cid, "container %u stopped\n", cid);
    return 0;
}

int ushield_container_delete(uint32_t cid) {
    unsigned long flags;
    ushield_container_t *container;
    int err = ushield_container_security_check(cid, DELETE, MGMT);

    if (err < 0)
        return err;

    ushield_container_stop(cid);

    spin_lock_irqsave(&registry.lock, flags);
    container = registry.containers[cid];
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

int ushield_container_dump(uint32_t cid) {
    /* TODO: copy VMA/FD/rule state back to userspace. */
    return ushield_container_security_check(cid, DUMP, MGMT);
}

int ushield_container_self_seal(uint32_t cid) {
    /* TODO: bind the calling task into container `cid` as a sealed process
     * and apply the memory firewall. For now this is a validated no-op. */
    return ushield_container_security_check(cid, EXECUTE, PROC);
}

int ushield_container_configure_rule_add(uint32_t cid, uint32_t rule_id, ushield_rule_t *rule) {
    ushield_rule_t *copy;
    int err;

    if (!rule)
        return -EINVAL;

    err = ushield_container_security_check(cid, CONFIGURE, MGMT);
    if (err < 0)
        return err;

    copy = kmemdup(rule, sizeof(*rule), GFP_KERNEL);
    if (!copy)
        return -ENOMEM;

    err = ushield_rule_add(rule_id, &registry.containers[cid]->rules_count,
                           registry.containers[cid]->rules, copy);
    if (err < 0)
        kfree(copy);

    return err;
}

int ushield_container_configure_rule_del(uint32_t cid, uint32_t rule_id) {
    int err = ushield_container_security_check(cid, CONFIGURE, MGMT);

    if (err < 0)
        return err;

    return ushield_rule_del(rule_id, &registry.containers[cid]->rules_count,
                            registry.containers[cid]->rules);
}
