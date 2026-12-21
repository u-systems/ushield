#ifndef USHIELD_PROCESS_H
#define USHIELD_PROCESS_H

#include "event.h"
#include "internals.h"
#include "privilege.h"

/*
 * Process lifecycle. Like containers, every entry point authorizes the current
 * task through the privilege framework; the required verb is noted in
 * process.c.
 */
bool ushield_process_is_alive(pid_t pid);
int ushield_process_find_idx(pid_t vpid, uint32_t *cid, uint32_t *pid);
/* Same, but the caller already holds registry.lock (used by group matching). */
int ushield_process_find_idx_locked(pid_t vpid, uint32_t *cid, uint32_t *pid);

int ushield_process_apply_rules(uint32_t cid, uint32_t pid);
int ushield_process_configure_rule_add(uint32_t cid, uint32_t pid, uint32_t rule_id,
                                       ushield_rule_t *rule);
int ushield_process_configure_rule_del(uint32_t cid, uint32_t pid, uint32_t rule_id);
int ushield_process_create(uint32_t cid, uint32_t pid);
/* Register a host process (pid 0 = the caller) into a container. Security:
 * authorizes EXEC on the container, so a non-owner needs a grant. */
int ushield_process_register(uint32_t cid, int32_t host_pid, const char *binary_path);
int ushield_process_start(uint32_t cid, uint32_t pid);
int ushield_process_pause(uint32_t cid, uint32_t pid);
int ushield_process_stop(uint32_t cid, uint32_t pid);
int ushield_process_dump(uint32_t cid, uint32_t pid);

/* Ad-hoc control by host pid (used by PAUSE_TARGET / RESUME_TARGET). */
int ushield_pause_process(pid_t pid);
int ushield_resume_process(pid_t pid);

#endif /* USHIELD_PROCESS_H */
