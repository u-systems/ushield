#ifndef USHIELD_PROCESS_H
#define USHIELD_PROCESS_H

#include "event.h"
#include "internals.h"
#include "privilege.h"

/*
 * Process lifecycle and rules. Like boxes, every entry point authorizes the
 * current task through the privilege framework; the required verb is noted in
 * process.c.
 */
bool ushield_process_is_alive(pid_t pid);
int ushield_process_find_idx(pid_t vpid, uint32_t *bid, uint32_t *pid);
/* Same, but the caller already holds registry.lock (used by box matching). */
int ushield_process_find_idx_locked(pid_t vpid, uint32_t *bid, uint32_t *pid);

/*
 * Seal a host process into a box (pid 0 means "the calling task"; a self-seal
 * is just seal with pid 0). Security: authorizes EXEC on the box, and sealing a
 * *different* pid additionally needs authority over it (same uid or the
 * supervisor), so nobody can conscript another user's process.
 */
int ushield_process_seal(const ushield_seal_request_t *req);

int ushield_process_start(uint32_t bid, uint32_t pid);
int ushield_process_pause(uint32_t bid, uint32_t pid);
int ushield_process_stop(uint32_t bid, uint32_t pid);
int ushield_process_dump(uint32_t bid, uint32_t pid);

/* Ad-hoc control by host pid (used by PAUSE_TARGET / RESUME_TARGET and freeze). */
int ushield_pause_process(pid_t pid);
int ushield_resume_process(pid_t pid);

#endif /* USHIELD_PROCESS_H */
