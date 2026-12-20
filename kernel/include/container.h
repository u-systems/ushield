#ifndef USHIELD_CONTAINER_H
#define USHIELD_CONTAINER_H

#include "event.h"
#include "internals.h"
#include "privilege.h"

/*
 * Container lifecycle. Every entry point authorizes the *current* task through
 * the privilege framework (owner, ACL or supervisor) before touching state;
 * the verb each one requires is noted at its definition in container.c.
 */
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

/* ACL mutation; requires SHARE on the container (owner or supervisor hold it
 * implicitly). */
int ushield_container_acl_add(uint32_t cid, const ushield_acl_t *entry);
int ushield_container_acl_del(uint32_t cid, const ushield_principal_t *principal);

#endif /* USHIELD_CONTAINER_H */
