#ifndef USHIELD_BOX_H
#define USHIELD_BOX_H

#include "event.h"
#include "internals.h"
#include "privilege.h"

/*
 * Box lifecycle. A box is a scope, not a job: it has no "running" state of its
 * own, so the operations are build, destroy, freeze (hold every process
 * inside), thaw, and dump. Every entry point authorizes the *current* task
 * through the privilege framework; the verb each one requires is noted in
 * box.c.
 */
int ushield_box_build(const ushield_box_spec_t *spec);
int ushield_box_destroy(uint32_t bid);
int ushield_box_freeze(uint32_t bid);
int ushield_box_thaw(uint32_t bid);
int ushield_box_dump(const ushield_dump_request_t *req);
/* The one rule writer, for any scope (supervisor, box, process). */
int ushield_rule_apply(const ushield_rule_request_t *req);
/* Effective action for a (box, process, resource): supervisor > process > box >
 * baseline. Returns the action (>= 0) or -errno. */
int ushield_resolve_action(const ushield_resolve_request_t *req);

/* Membership. A box holds a mixed set of "who" (see ushield_member_t); editing
 * it requires CONFIGURE on the box (owner, supervisor, or a grant). */
int ushield_box_member_add(const ushield_member_request_t *req);
int ushield_box_member_del(const ushield_member_request_t *req);

/*
 * The one ACL writer. Every target (box, process, supervisor) resolves its
 * authorization through the same evaluator, so this is the only place a grant
 * is stored or removed. Security: each target checks the verb its own owner
 * model requires before mutating.
 */
int ushield_acl_apply(const ushield_acl_request_t *req);

/* Security: these only ever test the *current* task (no caller-supplied
 * identity), so they cannot be spoofed. `matches_pid` additionally tests a
 * host pid's uid/gid/pid membership, used when one process acts on another. */
bool ushield_box_matches_current(uint32_t bid);
bool ushield_box_matches_pid(uint32_t bid, pid_t pid);

#endif /* USHIELD_BOX_H */
