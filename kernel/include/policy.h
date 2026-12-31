#ifndef USHIELD_POLICY_H
#define USHIELD_POLICY_H

#include "../../include/ushield_uapi.h"
#include <linux/types.h>

/*
 * Policy-engine control plane.
 *
 * The module accepts exactly one policy-engine connection and routes opaque
 * user commands to it. The kernel records the submitter identity and returns
 * the policy engine's reply only to that task. Delegation capabilities are
 * stored here and checked by this file; the policy engine cannot add or widen
 * one on its own.
 */
int ushield_policy_plane_init(void);
void ushield_policy_plane_exit(void);

int ushield_policy_engine_register(const ushield_pe_register_t *req);
int ushield_policy_engine_evict(void);
int ushield_policy_engine_info(ushield_pe_info_t *out);
bool ushield_policy_engine_active(void);
bool ushield_policy_engine_is_current(void);

int ushield_command_submit(ushield_command_t *cmd);
int ushield_command_result(ushield_command_result_t *result);
int ushield_pe_recv(ushield_command_t *cmd);
int ushield_pe_reply(const ushield_command_result_t *result);

int ushield_delegation_apply(ushield_delegation_request_t *req);
int ushield_policy_generation_set(uint32_t generation);
int ushield_policy_cache_install(ushield_policy_cache_entry_t *entry);
int ushield_policy_cache_revoke(uint64_t id);
int ushield_policy_cache_flush(void);
int ushield_policy_check(ushield_policy_check_t *req);
int ushield_task_info(ushield_task_info_t *info);
bool ushield_delegation_authorized(uint32_t scope_kind, uint32_t scope_id, uint32_t task_id,
                                   uint32_t operation_class, uint32_t operation_id,
                                   uint32_t object_type, uint64_t object_id, uint32_t rights,
                                   uint64_t size);

#endif /* USHIELD_POLICY_H */
