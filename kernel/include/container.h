#ifndef USHIELD_CONTAINER_H
#define USHIELD_CONTAINER_H

#include "event.h"
#include "internals.h"

/*
 * Permission check for a container-scoped operation.
 *
 * Callers use the `ushield_container_security_check(cid, EVENT, RESOURCE)`
 * macro; the real function takes the resolved event/resource enums so it can
 * log a precise telemetry message.
 */
int ushield_container_check(uint32_t cid, ushield_event_type_t event, ushield_resource_t resource);

#define ushield_container_security_check(cid, event_name, resource)                                \
    ushield_container_check((cid), USEC_(event_name), USHIELD_RES_##resource)

int ushield_container_create(const ushield_container_spec_t *spec);
int ushield_container_start(uint32_t cid);
int ushield_container_pause(uint32_t cid);
int ushield_container_stop(uint32_t cid);
int ushield_container_delete(uint32_t cid);
int ushield_container_dump(uint32_t cid);
int ushield_container_self_seal(uint32_t cid);
int ushield_container_apply_rules(uint32_t cid);
int ushield_container_configure_rule_add(uint32_t cid, uint32_t rule_id, ushield_rule_t *rule);
int ushield_container_configure_rule_del(uint32_t cid, uint32_t rule_id);

#endif /* USHIELD_CONTAINER_H */
