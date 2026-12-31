#include "../include/privilege.h"

#include "../include/internals.h"
#include <crypto/hash.h>
#include <linux/pid.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/string.h>

/* The principal helpers and the supervisor/creation checks are inline in
 * privilege.h / internals.h; only the non-trivial logic lives here. */

bool ushield_supervisor_alive(void) {
    struct task_struct *task;
    bool alive = false;

    if (registry.supervisor.kind != USHIELD_PRINCIPAL_PID)
        return false;

    rcu_read_lock();
    task = pid_task(find_vpid((pid_t)registry.supervisor.id), PIDTYPE_PID);
    /* Matching the start time is what makes this reuse-safe. */
    if (task && task->start_time == registry.supervisor.start)
        alive = true;
    rcu_read_unlock();

    return alive;
}

int ushield_authorize_acl_only(const ushield_acl_set_t *set, uint32_t verb) {
    if (!set)
        return -EINVAL;

    ushield_principal_t user = ushield_principal_current_user();
    ushield_principal_t task = ushield_principal_current_task();

    if (ushield_principal_matches(&set->owner, &user) ||
        ushield_principal_matches(&set->owner, &task))
        return 0;

    uint32_t effective = set->base_mask;
    for (uint32_t i = 0; i < set->acl_count; i++) {
        if (ushield_principal_matches(&set->acls[i].principal, &user) ||
            ushield_principal_matches(&set->acls[i].principal, &task))
            effective |= set->acls[i].perms;
    }

    return (effective & verb) ? 0 : -EPERM;
}

int ushield_authorize(const ushield_acl_set_t *set, uint32_t verb) {
    if (!set)
        return -EINVAL;
    if (ushield_is_supervisor_current())
        return 0;
    return ushield_authorize_acl_only(set, verb);
}

int ushield_acl_set(ushield_acl_set_t *set, const ushield_acl_t *entry) {
    if (!set || !entry)
        return -EINVAL;

    for (uint32_t i = 0; i < set->acl_count; i++) {
        if (ushield_principal_eq(&set->acls[i].principal, &entry->principal)) {
            set->acls[i] = *entry;
            return 0;
        }
    }
    if (set->acl_count >= USHIELD_MAX_ACLS)
        return -ENOMEM;
    set->acls[set->acl_count++] = *entry;
    return 0;
}

int ushield_acl_del(ushield_acl_set_t *set, const ushield_principal_t *principal) {
    if (!set || !principal)
        return -EINVAL;

    for (uint32_t i = 0; i < set->acl_count; i++) {
        if (ushield_principal_eq(&set->acls[i].principal, principal)) {
            set->acls[i] = set->acls[set->acl_count - 1];
            memset(&set->acls[set->acl_count - 1], 0, sizeof(set->acls[0]));
            set->acl_count--;
            return 0;
        }
    }
    return -ENOENT;
}

void ushield_policy_reset(void) {
    memset(&registry.policy, 0, sizeof(registry.policy));
    /* Permissive out of the box: any principal may create, and the supervisor
     * tightens it. This is a policy default, not a security guarantee. */
    registry.policy.default_allow = USHIELD_CREATE_ALL;
}

int ushield_policy_set(const ushield_policy_t *policy) {
    if (!policy || policy->rule_count > USHIELD_MAX_POLICY_RULES)
        return -EINVAL;
    memcpy(&registry.policy, policy, sizeof(registry.policy));
    return 0;
}

void ushield_policy_get(ushield_policy_t *out) {
    if (out)
        memcpy(out, &registry.policy, sizeof(registry.policy));
}

bool ushield_policy_allows(uint32_t create_class) {
    ushield_principal_t user = ushield_principal_current_user();
    ushield_principal_t task = ushield_principal_current_task();
    uint32_t allow = registry.policy.default_allow;
    bool denied = false;

    for (uint32_t i = 0; i < registry.policy.rule_count; i++) {
        const ushield_policy_rule_t *rule = &registry.policy.rules[i];
        if (!ushield_principal_matches(&rule->principal, &user) &&
            !ushield_principal_matches(&rule->principal, &task))
            continue;
        allow |= rule->allow;
        if (rule->deny & create_class)
            denied = true;
    }

    return !denied && (allow & create_class);
}

/* Supervisor password ---------------------------------------------------- */

#define USHIELD_PBKDF2_ITERATIONS 100000
#define SHA256_SIZE 32
#define HMAC_BLOCK 64

/* HMAC-SHA256 over the caller's shash descriptor (allocated once per KDF). */
static int hmac_sha256(struct shash_desc *desc, const uint8_t *key, size_t keylen,
                       const uint8_t *msg, size_t msglen, uint8_t out[SHA256_SIZE]) {
    uint8_t k[HMAC_BLOCK] = {0};
    uint8_t pad[HMAC_BLOCK];
    uint8_t inner[SHA256_SIZE];
    int rc;

    if (keylen > HMAC_BLOCK) {
        rc = crypto_shash_digest(desc, key, keylen, k);
        if (rc)
            return rc;
    } else {
        memcpy(k, key, keylen);
    }

    for (size_t i = 0; i < HMAC_BLOCK; i++)
        pad[i] = k[i] ^ 0x36;
    rc = crypto_shash_init(desc);
    if (!rc)
        rc = crypto_shash_update(desc, pad, HMAC_BLOCK);
    if (!rc)
        rc = crypto_shash_update(desc, msg, msglen);
    if (!rc)
        rc = crypto_shash_final(desc, inner);
    if (rc)
        return rc;

    for (size_t i = 0; i < HMAC_BLOCK; i++)
        pad[i] = k[i] ^ 0x5c;
    rc = crypto_shash_init(desc);
    if (!rc)
        rc = crypto_shash_update(desc, pad, HMAC_BLOCK);
    if (!rc)
        rc = crypto_shash_update(desc, inner, SHA256_SIZE);
    if (!rc)
        rc = crypto_shash_final(desc, out);
    return rc;
}

/* PBKDF2-HMAC-SHA256, one 32-byte output block. Security: a memory-hard-enough
 * KDF (100k rounds) so a leaked hash resists offline brute force; the plaintext
 * never leaves here. */
static int pbkdf2_sha256(const char *password, const uint8_t salt[16], uint32_t iterations,
                         uint8_t out[SHA256_SIZE]) {
    struct crypto_shash *tfm;
    struct shash_desc *desc;
    const uint8_t *pw = (const uint8_t *)(password ? password : "");
    size_t pwlen = password ? strlen(password) : 0;
    uint8_t block[20];
    uint8_t u[SHA256_SIZE], t[SHA256_SIZE];
    int rc;

    if (iterations == 0)
        iterations = 1;

    tfm = crypto_alloc_shash("sha256", 0, 0);
    if (IS_ERR(tfm))
        return PTR_ERR(tfm);
    desc = kmalloc(sizeof(*desc) + crypto_shash_descsize(tfm), GFP_KERNEL);
    if (!desc) {
        crypto_free_shash(tfm);
        return -ENOMEM;
    }
    desc->tfm = tfm;

    memcpy(block, salt, 16);
    block[16] = 0;
    block[17] = 0;
    block[18] = 0;
    block[19] = 1;

    rc = hmac_sha256(desc, pw, pwlen, block, sizeof(block), u);
    memcpy(t, u, SHA256_SIZE);
    for (uint32_t i = 1; !rc && i < iterations; i++) {
        rc = hmac_sha256(desc, pw, pwlen, u, SHA256_SIZE, u);
        for (size_t j = 0; j < SHA256_SIZE; j++)
            t[j] ^= u[j];
    }
    if (!rc)
        memcpy(out, t, SHA256_SIZE);

    kfree(desc);
    crypto_free_shash(tfm);
    return rc;
}

/* Constant-time compare so a wrong password leaks no timing information. */
static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

int ushield_password_set(const char *password, ushield_password_t *out) {
    int rc;

    if (!password || password[0] == '\0') {
        memset(registry.supervisor_salt, 0, sizeof(registry.supervisor_salt));
        memset(registry.supervisor_hash, 0, sizeof(registry.supervisor_hash));
        registry.supervisor_iterations = 0;
        registry.supervisor_password_set = false;
        return 0;
    }

    get_random_bytes(registry.supervisor_salt, sizeof(registry.supervisor_salt));
    registry.supervisor_iterations = USHIELD_PBKDF2_ITERATIONS;
    rc = pbkdf2_sha256(password, registry.supervisor_salt, registry.supervisor_iterations,
                       registry.supervisor_hash);
    if (rc)
        return rc;
    registry.supervisor_password_set = true;

    if (out) {
        memcpy(out->salt, registry.supervisor_salt, sizeof(out->salt));
        memcpy(out->hash, registry.supervisor_hash, sizeof(out->hash));
        out->iterations = registry.supervisor_iterations;
    }
    return 0;
}

int ushield_password_set_hash(const ushield_password_t *in) {
    const uint8_t zero_salt[16] = {0};
    const uint8_t zero_hash[32] = {0};
    bool empty;

    if (!in)
        return -EINVAL;

    empty = ct_equal(in->salt, zero_salt, 16) && ct_equal(in->hash, zero_hash, 32);
    memcpy(registry.supervisor_salt, in->salt, sizeof(registry.supervisor_salt));
    memcpy(registry.supervisor_hash, in->hash, sizeof(registry.supervisor_hash));
    registry.supervisor_iterations = in->iterations ? in->iterations : USHIELD_PBKDF2_ITERATIONS;
    registry.supervisor_password_set = !empty;
    return 0;
}

bool ushield_password_enabled(void) {
    return registry.supervisor_password_set;
}

int ushield_verify_supervisor(const char *password) {
    uint8_t out[SHA256_SIZE];

    /* Security: root is always accepted, so a lost password can never lock the
     * box; the password only gates the non-root path. */
    if (current_cred()->uid.val == 0)
        return 0;
    if (!registry.supervisor_password_set)
        return -EPERM;
    if (pbkdf2_sha256(password, registry.supervisor_salt, registry.supervisor_iterations, out) != 0)
        return -EIO;
    return ct_equal(out, registry.supervisor_hash, SHA256_SIZE) ? 0 : -EPERM;
}
