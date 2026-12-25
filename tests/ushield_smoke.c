/*
 * ushield_smoke.c - end-to-end test for the uShield UAPI and privilege model.
 *
 * Opens /dev/ushield, mmaps the telemetry ring, drives the control ioctls and
 * prints the resulting events. It always exercises the owner path and the
 * creation policy; when run as root it also proves the ACL boundary (a
 * dropped-privilege child is denied, then allowed after a grant) and the
 * supervisor creation gate.
 *
 * Build: cc -std=c11 -Wall -Wextra -Iinclude tests/ushield_smoke.c -o ushield_smoke
 * Run:   ./ushield_smoke            (owner + policy paths)
 *        sudo ./ushield_smoke       (adds the ACL + supervisor paths)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_uapi.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_failures;

static void check(const char *what, int ok) {
    printf("  %-46s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok)
        g_failures++;
}

static void skip(const char *what) {
    printf("  %-46s skipped (needs root)\n", what);
}

static void dump_events(const struct ushield_ring_buffer *ring) {
    printf("  telemetry: %u event(s)\n", ring->head - ring->tail);
    for (uint32_t i = ring->tail; i != ring->head; i++) {
        const struct ushield_event *ev = &ring->events[i & (USHIELD_RING_CAPACITY - 1)];
        printf("    type=%-3u box=%u pid=%u  %s\n", ev->event_type, ev->box, ev->pid, ev->message);
    }
}

/* Fork a child at `uid` and return its BOX_FREEZE exit code:
 * 0 = allowed, 1 = denied, other = setup error. */
static int child_try_freeze(int bid, uid_t uid) {
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (setgid(uid) != 0 || setuid(uid) != 0)
            _exit(2);
        int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
        if (fd < 0)
            _exit(3);
        long rc = ioctl(fd, USHIELD_IOC_BOX_FREEZE, &bid);
        close(fd);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}


static long register_supervisor(int fd, const char *pw) {
    ushield_password_t p = {0};
    if (pw)
        snprintf(p.value, sizeof(p.value), "%s", pw);
    return ioctl(fd, USHIELD_IOC_REGISTER_SUPERVISOR, &p);
}

/* Fork a child at `uid` and return its REGISTER exit code:
 * 0 = allowed, 1 = denied, other = setup error. */
static int child_try_register(int fd_unused, uid_t uid, const char *pw) {
    (void)fd_unused;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (setgid(uid) != 0 || setuid(uid) != 0)
            _exit(2);
        int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
        if (fd < 0)
            _exit(3);
        ushield_password_t p = {0};
        if (pw)
            snprintf(p.value, sizeof(p.value), "%s", pw);
        long rc = ioctl(fd, USHIELD_IOC_REGISTER_SUPERVISOR, &p);
        close(fd);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}


/* Fork a child at `uid` that registers as supervisor with `oldpw`, then changes
 * the password to `newpw`. 0 = both allowed, 1 = denied, other = setup error. */
static int child_change_password(uid_t uid, const char *oldpw, const char *newpw) {
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (setgid(uid) != 0 || setuid(uid) != 0)
            _exit(2);
        int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
        if (fd < 0)
            _exit(3);
        ushield_password_t op = {0};
        snprintf(op.value, sizeof(op.value), "%s", oldpw);
        if (ioctl(fd, USHIELD_IOC_REGISTER_SUPERVISOR, &op) < 0)
            _exit(1);
        ushield_password_t np = {0};
        snprintf(np.value, sizeof(np.value), "%s", newpw);
        long rc = ioctl(fd, USHIELD_IOC_SET_PASSWORD, &np);
        close(fd);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}


/* Fork a child at `uid` that tries to add a member to box `bid`.
 * 0 = allowed, 1 = denied. */
static int child_box_member_add(uid_t uid, int bid) {
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (setgid(uid) != 0 || setuid(uid) != 0)
            _exit(2);
        int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
        if (fd < 0)
            _exit(3);
        ushield_member_request_t r = {.box = (uint32_t)bid};
        r.member.kind = USHIELD_MEMBER_UID;
        r.member.id = 0;
        long rc = ioctl(fd, USHIELD_IOC_BOX_MEMBER_ADD, &r);
        close(fd);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

int main(void) {
    int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (fd < 0) {
        fprintf(stderr, "open /dev/" USHIELD_DEVICE_NAME " failed: %s (module loaded?)\n",
                strerror(errno));
        return 1;
    }
    int root = (geteuid() == 0);
    printf("uShield smoke test (uid=%d%s)\n", getuid(), root ? ", root" : "");

    check("PING", ioctl(fd, USHIELD_IOC_PING) == 0);

    uint32_t version = 0;
    ioctl(fd, USHIELD_IOC_GET_VERSION, &version);
    printf("  abi version: 0x%08x\n", version);

    struct ushield_ring_buffer *ring =
        mmap(NULL, sizeof(*ring), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    check("mmap(telemetry ring)", ring != MAP_FAILED);
    if (ring == MAP_FAILED)
        goto out;

    ushield_policy_t policy;
    check("POLICY_GET", ioctl(fd, USHIELD_IOC_POLICY_GET, &policy) == 0);
    printf("  default_allow: 0x%02x\n", policy.default_allow);

    if (root)
        check("REGISTER_SUPERVISOR", register_supervisor(fd, NULL) == 0);
    else
        skip("REGISTER_SUPERVISOR");

    int bid = ioctl(fd, USHIELD_IOC_BOX_BUILD,
                    &(ushield_box_spec_t){.permissions = USHIELD_PERM_ADMIN,
                                          .base_template = USHIELD_BASE_MINIMAL});
    check("BOX_BUILD (owner)", bid >= 0);

    if (bid >= 0 && root) {
        /* A dropped-privilege child is not the owner and has no grant: denied. */
        check("ACL deny: foreign uid cannot FREEZE", child_try_freeze(bid, 65534) == 1);

        ushield_acl_request_t grant = {.target = USHIELD_ACL_TARGET_BOX,
                                       .op = USHIELD_ACL_OP_SET,
                                       .box = (uint32_t)bid,
                                       .entry = {.principal = {.kind = USHIELD_PRINCIPAL_UID,
                                                               .id = 65534},
                                                 .perms = USHIELD_PERM_OBSERVER | USHIELD_PERM_PAUSE}};
        check("ACL set (grant PAUSE to uid 65534)", ioctl(fd, USHIELD_IOC_ACL, &grant) == 0);
        check("ACL allow: granted uid can FREEZE", child_try_freeze(bid, 65534) == 0);

        ushield_acl_request_t revoke = {.target = USHIELD_ACL_TARGET_BOX,
                                        .op = USHIELD_ACL_OP_DEL,
                                        .box = (uint32_t)bid,
                                        .entry = {.principal = {.kind = USHIELD_PRINCIPAL_UID,
                                                                .id = 65534}}};
        check("ACL del", ioctl(fd, USHIELD_IOC_ACL, &revoke) == 0);

        /* Password auth: a non-root process needs the password. */
        ushield_password_t pw = {0};
        snprintf(pw.value, sizeof(pw.value), "hunter2");
        check("SET_PASSWORD (root)", ioctl(fd, USHIELD_IOC_SET_PASSWORD, &pw) == 0);
        check("UNREGISTER_SUPERVISOR (auth test)", ioctl(fd, USHIELD_IOC_UNREGISTER_SUPERVISOR) == 0);
        check("REGISTER wrong password denied", child_try_register(fd, 65534, "wrong") == 1);
        check("REGISTER right password allowed", child_try_register(fd, 65534, "hunter2") == 0);
        check("REGISTER_SUPERVISOR (root, back)", register_supervisor(fd, NULL) == 0);

        /* A supervisor without PASSWD may not rotate the password. */
        check("UNREGISTER_SUPERVISOR (deny rotate)", ioctl(fd, USHIELD_IOC_UNREGISTER_SUPERVISOR) == 0);
        check("rotate denied without PASSWD", child_change_password(65534, "hunter2", "newpass") == 1);
        check("REGISTER_SUPERVISOR (root, back)", register_supervisor(fd, NULL) == 0);

        /* Grant PASSWD on the supervisor role, then a supervisor may rotate it. */
        ushield_acl_request_t sp = {.target = USHIELD_ACL_TARGET_SUPERVISOR,
                                    .op = USHIELD_ACL_OP_SET,
                                    .entry = {.principal = {.kind = USHIELD_PRINCIPAL_UID,
                                                            .id = 65534},
                                              .perms = USHIELD_PERM_PASSWD}};
        check("ACL set (PASSWD on supervisor)", ioctl(fd, USHIELD_IOC_ACL, &sp) == 0);
        check("UNREGISTER_SUPERVISOR (rotate)", ioctl(fd, USHIELD_IOC_UNREGISTER_SUPERVISOR) == 0);
        check("supervisor rotates password", child_change_password(65534, "hunter2", "newpass") == 0);
        check("old password now denied", child_try_register(fd, 65534, "hunter2") == 1);
        check("new password allowed", child_try_register(fd, 65534, "newpass") == 0);

        check("REGISTER_SUPERVISOR (root, back again)", register_supervisor(fd, NULL) == 0);
        ushield_acl_request_t rev = {.target = USHIELD_ACL_TARGET_SUPERVISOR,
                                     .op = USHIELD_ACL_OP_DEL,
                                     .entry = {.principal = {.kind = USHIELD_PRINCIPAL_UID,
                                                             .id = 65534}}};
        ioctl(fd, USHIELD_IOC_ACL, &rev);
        ushield_password_t clear = {0};
        ioctl(fd, USHIELD_IOC_SET_PASSWORD, &clear);
    } else if (bid >= 0) {
        skip("ACL deny/allow with a foreign uid");
    }

    if (bid >= 0) {
        check("BOX_FREEZE (owner)", ioctl(fd, USHIELD_IOC_BOX_FREEZE, &bid) == 0);
        check("BOX_THAW (owner)", ioctl(fd, USHIELD_IOC_BOX_THAW, &bid) == 0);
    }

    ushield_target_config_t cfg = {0};
    snprintf(cfg.binary_path, sizeof(cfg.binary_path), "/tmp/ushield-smoke-target");
    cfg.base_template = USHIELD_BASE_MINIMAL;
    cfg.default_perm_mask = USHIELD_PERM_READ | USHIELD_PERM_EXEC;
    check("REGISTER_TARGET (policy allows)", ioctl(fd, USHIELD_IOC_REGISTER_TARGET, &cfg) == 0);

    /* Membership: the box owner may add and remove members. */
    if (bid >= 0) {
        ushield_member_request_t mreq = {.box = (uint32_t)bid};
        mreq.member.kind = USHIELD_MEMBER_UID;
        mreq.member.id = (uint32_t)getuid();
        check("BOX_MEMBER_ADD (owner)", ioctl(fd, USHIELD_IOC_BOX_MEMBER_ADD, &mreq) == 0);
        if (root) {
            check("BOX_MEMBER_ADD by foreign uid denied", child_box_member_add(65534, bid) == 1);
        } else {
            skip("BOX_MEMBER_ADD by foreign uid (needs root)");
        }
        check("BOX_MEMBER_DEL (owner)", ioctl(fd, USHIELD_IOC_BOX_MEMBER_DEL, &mreq) == 0);
    }

    if (root) {
        /* Supervisor-only configuration. */
        ushield_delta_layer_t layer = {0};
        layer.mount_count = 1;
        layer.mounts[0].op = USHIELD_MOUNT_BIND_RO;
        snprintf(layer.mounts[0].source_path, sizeof(layer.mounts[0].source_path), "/etc");
        snprintf(layer.mounts[0].target_path, sizeof(layer.mounts[0].target_path), "/etc");
        check("PUSH_DELTA", ioctl(fd, USHIELD_IOC_PUSH_DELTA, &layer) == 0);

        ushield_resource_patch_t patch = {0};
        snprintf(patch.binary_path, sizeof(patch.binary_path), "%s", cfg.binary_path);
        patch.resource_type = USHIELD_RES_SYSCALL;
        patch.resource_id = 257;
        patch.action = USHIELD_ACTION_DENY | USHIELD_ACTION_LOG;
        patch.override_errno = -EPERM;
        check("PATCH_RESOURCE", ioctl(fd, USHIELD_IOC_PATCH_RESOURCE, &patch) == 0);

        /* Creation gate: deny everything, drop supervisor, expect refusal. */
        ushield_policy_t deny_all = {.default_allow = 0, .rule_count = 0};
        check("POLICY_SET (deny create)", ioctl(fd, USHIELD_IOC_POLICY_SET, &deny_all) == 0);
        check("UNREGISTER_SUPERVISOR", ioctl(fd, USHIELD_IOC_UNREGISTER_SUPERVISOR) == 0);
        int denied = ioctl(fd, USHIELD_IOC_BOX_BUILD,
                           &(ushield_box_spec_t){.base_template = USHIELD_BASE_EMPTY});
        check("BOX_BUILD denied by policy", denied < 0);

        check("REGISTER_SUPERVISOR (again)", register_supervisor(fd, NULL) == 0);
        ushield_policy_t allow_all = {.default_allow = USHIELD_CREATE_ALL, .rule_count = 0};
        check("POLICY_SET (reset)", ioctl(fd, USHIELD_IOC_POLICY_SET, &allow_all) == 0);
        check("UNREGISTER_TARGET", ioctl(fd, USHIELD_IOC_UNREGISTER_TARGET, &cfg) == 0);
    } else {
        skip("PUSH_DELTA / PATCH_RESOURCE / POLICY_SET / creation gate");
    }

    if (bid >= 0) {
        /* Dump, then seal the caller and destroy. (Freeze is tested above, before
         * the caller itself is a member process.) */
        ushield_dump_request_t dreq = {.box = (uint32_t)bid, .what = USHIELD_DUMP_ALL};
        check("BOX_DUMP (owner)", ioctl(fd, USHIELD_IOC_BOX_DUMP, &dreq) >= 0);

        ushield_seal_request_t sreq = {.box = (uint32_t)bid, .pid = 0};
        snprintf(sreq.binary_path, sizeof(sreq.binary_path), "/tmp/ushield-smoke");
        check("SEAL (self)", ioctl(fd, USHIELD_IOC_SEAL, &sreq) >= 0);

        /* Rule resolution order: supervisor > process > box > baseline. */
        ushield_rule_request_t rreq = {.target = USHIELD_RULE_TARGET_BOX,
                                       .op = USHIELD_RULE_OP_SET,
                                       .box = (uint32_t)bid,
                                       .rule_id = 0};
        rreq.rule.target_count = 1;
        rreq.rule.targets[0].resource = USHIELD_RES_SYSCALL;
        rreq.rule.targets[0].match_id = 257;
        rreq.rule.action = USHIELD_ACTION_ALLOW;
        check("RULE box = ALLOW", ioctl(fd, USHIELD_IOC_RULE, &rreq) == 0);

        ushield_resolve_request_t q = {.box = (uint32_t)bid,
                                       .pid = 0,
                                       .resource = USHIELD_RES_SYSCALL,
                                       .match_id = 257};
        check("resolve box wins", ioctl(fd, USHIELD_IOC_RESOLVE, &q) == USHIELD_ACTION_ALLOW);

        rreq.target = USHIELD_RULE_TARGET_PROCESS;
        rreq.pid = 0;
        rreq.rule.action = USHIELD_ACTION_EMULATE;
        check("RULE process = EMULATE", ioctl(fd, USHIELD_IOC_RULE, &rreq) == 0);
        check("resolve process beats box", ioctl(fd, USHIELD_IOC_RESOLVE, &q) == USHIELD_ACTION_EMULATE);

        if (root) {
            ushield_policy_t base = {.default_allow = USHIELD_CREATE_ALL,
                                     .rule_count = 0,
                                     .baseline_action = USHIELD_ACTION_HOOK};
            check("POLICY_SET baseline = HOOK", ioctl(fd, USHIELD_IOC_POLICY_SET, &base) == 0);

            rreq.target = USHIELD_RULE_TARGET_SUPERVISOR;
            rreq.rule.action = USHIELD_ACTION_DENY;
            check("RULE supervisor = DENY", ioctl(fd, USHIELD_IOC_RULE, &rreq) == 0);
            check("resolve supervisor beats process",
                  ioctl(fd, USHIELD_IOC_RESOLVE, &q) == USHIELD_ACTION_DENY);

            rreq.op = USHIELD_RULE_OP_DEL;
            check("RULE supervisor del", ioctl(fd, USHIELD_IOC_RULE, &rreq) == 0);
            check("resolve back to process",
                  ioctl(fd, USHIELD_IOC_RESOLVE, &q) == USHIELD_ACTION_EMULATE);

            ushield_resolve_request_t q2 = {.box = (uint32_t)bid,
                                            .pid = USHIELD_NO_PROCESS,
                                            .resource = USHIELD_RES_SYSCALL,
                                            .match_id = 9999};
            check("resolve falls to baseline", ioctl(fd, USHIELD_IOC_RESOLVE, &q2) == USHIELD_ACTION_HOOK);
        } else {
            skip("rule order (supervisor / baseline) needs root");
        }

        check("BOX_DESTROY (owner)", ioctl(fd, USHIELD_IOC_BOX_DESTROY, &bid) == 0);
    }

    usleep(50 * 1000);
    dump_events(ring);
    munmap(ring, sizeof(*ring));

out:
    close(fd);
    printf("result: %s\n", g_failures ? "FAILED" : "PASSED");
    return g_failures ? 1 : 0;
}
