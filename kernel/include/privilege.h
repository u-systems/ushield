#ifndef USHIELD_PRIVILEGE_H
#define USHIELD_PRIVILEGE_H

#include "../../include/ushield_uapi.h"
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/types.h>

/*
 * The privilege framework.
 *
 * One evaluator decides every access: ushield_authorize(set, verb) for an
 * existing object, ushield_authorize_create(class) for one that does not exist
 * yet. Everything else (owners, ACLs, the supervisor policy) is data that feeds
 * it, so there is a single place to audit instead of one check per type.
 *
 * An ACL set is the reusable unit embedded in every privileged object: the
 * owner, the default (base) mask for non-owners, and the per-principal grants.
 */
typedef struct ushield_acl_set {
    ushield_principal_t owner;
    uint32_t base_mask;
    uint32_t acl_count;
    ushield_acl_t acls[USHIELD_MAX_ACLS];
} ushield_acl_set_t;

/* --- tiny principal helpers (inline: called on every authorization) ------ */

static inline ushield_principal_t ushield_principal_uid(uint32_t uid) {
    ushield_principal_t p = {.kind = USHIELD_PRINCIPAL_UID, .id = uid, .start = 0};
    return p;
}

/* Security: ownership is uid-based, so processes of one user share ownership. */
static inline ushield_principal_t ushield_principal_current_user(void) {
    return ushield_principal_uid(current_cred()->uid.val);
}

/* Security: start_time makes the principal reuse-safe; a recycled pid cannot
 * impersonate it. */
static inline ushield_principal_t ushield_principal_current_task(void) {
    ushield_principal_t p = {.kind = USHIELD_PRINCIPAL_PID,
                             .id = (uint32_t)current->pid,
                             .start = current->start_time};
    return p;
}

static inline bool ushield_principal_eq(const ushield_principal_t *a, const ushield_principal_t *b) {
    return a->kind == b->kind && a->id == b->id && a->start == b->start;
}

/* Security: ANY matches all; a PID entry pins start_time when set. Never
 * matches across kinds, so a uid grant cannot satisfy a pid check. */
static inline bool ushield_principal_matches(const ushield_principal_t *entry,
                                             const ushield_principal_t *actor) {
    if (entry->kind == USHIELD_PRINCIPAL_ANY)
        return true;
    if (entry->kind != actor->kind || entry->id != actor->id)
        return false;
    if (entry->kind == USHIELD_PRINCIPAL_PID && entry->start != 0 && entry->start != actor->start)
        return false;
    return true;
}

/* --- the evaluator and its data ------------------------------------------ */

/* True if the registered supervisor task is still alive (same pid AND start). */
bool ushield_supervisor_alive(void);

/*
 * Access to an existing object for `verb` (USHIELD_PERM_*).
 * Security: always evaluates the *current* task, never a caller-supplied actor,
 * so it cannot authorize someone else. Grants access only through supervisor,
 * ownership, or a held bit; returns -EPERM otherwise and emits no telemetry
 * (the caller logs the denial).
 */
int ushield_authorize(const ushield_acl_set_t *set, uint32_t verb);
int ushield_authorize_acl_only(const ushield_acl_set_t *set, uint32_t verb);

/* Upsert / remove one grant. Callers must hold SHARE, ownership or supervisor. */
int ushield_acl_set(ushield_acl_set_t *set, const ushield_acl_t *entry);
int ushield_acl_del(ushield_acl_set_t *set, const ushield_principal_t *principal);

/* Supervisor policy (global). Reset installs the permissive default. */
void ushield_policy_reset(void);
int ushield_policy_set(const ushield_policy_t *policy);
void ushield_policy_get(ushield_policy_t *out);
/* Does the current task's policy allow `create_class`? (deny rules win) */
bool ushield_policy_allows(uint32_t create_class);

/* --- supervisor password (root sets it; only the salted hash is stored) --- */

/* Hash and store `password` (empty clears). Writes salt+hash back to `out` so
 * the caller can persist them. Security: root only; never stores plaintext. */
int ushield_password_set(const char *password, ushield_password_t *out);

/* Load a previously stored salt+hash (e.g. from the root-only config). Zero
 * salt+hash clears. Security: root only. */
int ushield_password_set_hash(const ushield_password_t *in);

bool ushield_password_enabled(void);

/* Security: root is always accepted (recovery); otherwise the password must
 * match the stored hash. Returns 0 (allow) or -EPERM. */
int ushield_verify_supervisor(const char *password);

#endif /* USHIELD_PRIVILEGE_H */
