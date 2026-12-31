/*
 * ushield_smoke.c - end-to-end test for the µShield UAPI and privilege model.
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
#include <ushield_layer.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <signal.h>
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

/* Every box starts from an empty universe; the layer fold builds the rest. */
static const ushield_view_mount_t *view_mount(const ushield_view_t *v, const char *target) {
    for (uint32_t i = 0; i < v->mount_count; i++)
        if (v->mounts[i].present && strcmp(v->mounts[i].target, target) == 0)
            return &v->mounts[i];
    return NULL;
}

static const ushield_view_env_t *view_env(const ushield_view_t *v, const char *key) {
    for (uint32_t i = 0; i < v->env_count; i++)
        if (v->envs[i].present && strcmp(v->envs[i].key, key) == 0)
            return &v->envs[i];
    return NULL;
}

static void test_layer_model(void) {
    ushield_view_t view = {0};
    ushield_delta_layer_t layers[3] = {0};
    ushield_delta_op_t op;
    ushield_view_t one = {0};
    const ushield_view_mount_t *m;
    const ushield_view_env_t *e;

    /* Layer 0: add a read-only /usr mount and PATH=/bin. */
    if (ushield_op_mount_add(&op, USHIELD_OPF_RO, "/usr", "/usr") == 0)
        ushield_layer_put(&layers[0], &op);
    if (ushield_op_env_add(&op, "PATH", "/bin") == 0)
        ushield_layer_put(&layers[0], &op);

    /* Layer 1: add /tmp, then subtract /usr (layers are not append-only). */
    if (ushield_op_mount_add(&op, USHIELD_OPF_TMPFS, NULL, "/tmp") == 0)
        ushield_layer_put(&layers[1], &op);
    if (ushield_op_mount_sub(&op, "/usr") == 0)
        ushield_layer_put(&layers[1], &op);

    /* Layer 2: rename PATH and rebind /tmp onto host /srv. */
    if (ushield_op_env_mut(&op, "PATH", "PATH2") == 0)
        ushield_layer_put(&layers[2], &op);
    if (ushield_op_mount_mut(&op, USHIELD_OPF_RW, "/tmp", "/srv") == 0)
        ushield_layer_put(&layers[2], &op);

    check("ushield_apply folds a layer list", ushield_apply(&view, layers, 3) == 0);
    check("fold: add then subtract removed /usr", view_mount(&view, "/usr") == NULL);
    check("fold: /tmp still present", view_mount(&view, "/tmp") != NULL);
    m = view_mount(&view, "/tmp");
    check("fold: mut rebinds /tmp to /srv rw",
          m && strcmp(m->source, "/srv") == 0 && (m->flags & USHIELD_OPF_RW));
    check("fold: env mutation renamed PATH", view_env(&view, "PATH") == NULL);
    e = view_env(&view, "PATH2");
    check("fold: renamed env keeps its value", e && strcmp(e->value, "/bin") == 0);

    /* A single layer is just a one element array. */
    check("ushield_apply accepts a single layer",
          ushield_apply(&one, &layers[0], 1) == 0 && one.mount_count == 1);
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

static int self_exe_path(char *buf, size_t len) {
    ssize_t n = readlink("/proc/self/exe", buf, len - 1);
    if (n < 0)
        return -1;
    buf[n] = '\0';
    return 0;
}

/* Fork a child that tries to become the policy engine. 0 = allowed, 1 = denied. */
static int child_try_pe_register(const char *path) {
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int cfd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
        if (cfd < 0)
            _exit(3);
        ushield_pe_register_t req = {0};
        snprintf(req.path, sizeof(req.path), "%s", path);
        long rc = ioctl(cfd, USHIELD_IOC_PE_REGISTER, &req);
        close(cfd);
        _exit(rc == 0 ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void test_policy_plane(int fd, int root) {
    char exe[USHIELD_MAX_PATH];
    ushield_pe_info_t info = {0};
    ushield_pe_register_t reg = {0};
    int registered = 0;

    check("self exe path", self_exe_path(exe, sizeof(exe)) == 0);
    if (!exe[0])
        return;

    memset(&reg, 0, sizeof(reg));
    snprintf(reg.path, sizeof(reg.path), "/definitely/not/ushield");
    check("PE_REGISTER wrong path denied", ioctl(fd, USHIELD_IOC_PE_REGISTER, &reg) < 0);

    memset(&info, 0, sizeof(info));
    check("PE_INFO before register", ioctl(fd, USHIELD_IOC_PE_INFO, &info) == 0 && !info.active);

    memset(&reg, 0, sizeof(reg));
    snprintf(reg.path, sizeof(reg.path), "%s", exe);
    registered = (ioctl(fd, USHIELD_IOC_PE_REGISTER, &reg) == 0);
    check("PE_REGISTER self", registered);

    memset(&info, 0, sizeof(info));
    check("PE_INFO active", ioctl(fd, USHIELD_IOC_PE_INFO, &info) == 0 && info.active &&
                                info.pid == getpid());

    if (registered)
        check("PE_REGISTER second process denied", child_try_pe_register(exe) == 1);

    if (registered) {
        ushield_command_t cmd = {0};
        ushield_command_t recv = {0};
        ushield_command_result_t reply = {0};
        ushield_command_result_t result = {0};

        cmd.kind = 0x1234;
        cmd.data_len = 4;
        memcpy(cmd.data, "ping", 4);
        check("CMD_SUBMIT", ioctl(fd, USHIELD_IOC_CMD_SUBMIT, &cmd) == 0 && cmd.request_id != 0);
        check("PE_RECV", ioctl(fd, USHIELD_IOC_PE_RECV, &recv) == 0 &&
                              recv.request_id == cmd.request_id && recv.kind == 0x1234 &&
                              recv.data_len == 4 && memcmp(recv.data, "ping", 4) == 0);

        reply.request_id = recv.request_id;
        reply.status = 0;
        reply.data_len = 4;
        memcpy(reply.data, "pong", 4);
        check("PE_REPLY", ioctl(fd, USHIELD_IOC_PE_REPLY, &reply) == 0);

        result.request_id = cmd.request_id;
        check("CMD_RESULT", ioctl(fd, USHIELD_IOC_CMD_RESULT, &result) == 0 &&
                                result.status == 0 && result.data_len == 4 &&
                                memcmp(result.data, "pong", 4) == 0);

        uint32_t generation = 1;
        check("POLICY_GENERATION", ioctl(fd, USHIELD_IOC_POLICY_GENERATION, &generation) == 0);

        ushield_policy_cache_entry_t deny = {0};
        deny.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
        deny.scope_id = 7;
        deny.resource = USHIELD_RES_SYSCALL;
        deny.operation = 2;
        deny.object_type = 3;
        deny.object_id = 4;
        deny.rights = USHIELD_PERM_READ;
        deny.action = USHIELD_ACTION_DENY;
        deny.generation = generation;
        check("CACHE_INSTALL deny", ioctl(fd, USHIELD_IOC_CACHE_INSTALL, &deny) == 0 &&
                                      deny.id != 0);

        ushield_policy_check_t check_req = {0};
        check_req.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
        check_req.scope_id = 7;
        check_req.resource = USHIELD_RES_SYSCALL;
        check_req.operation = 2;
        check_req.object_type = 3;
        check_req.object_id = 4;
        check_req.rights = USHIELD_PERM_READ;
        check("POLICY_CHECK deny", ioctl(fd, USHIELD_IOC_POLICY_CHECK, &check_req) == 0 &&
                                      (check_req.action & USHIELD_ACTION_DENY));

        ushield_policy_cache_entry_t allow = {0};
        allow.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
        allow.scope_id = 7;
        allow.resource = USHIELD_RES_SYSCALL;
        allow.operation = 2;
        allow.object_type = 3;
        allow.object_id = 4;
        allow.rights = USHIELD_PERM_READ;
        allow.action = USHIELD_ACTION_ALLOW;
        allow.generation = generation;
        check("CACHE_INSTALL allow without delegation denied",
              ioctl(fd, USHIELD_IOC_CACHE_INSTALL, &allow) < 0);

        void *scratch = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        check("page-protect scratch mmap", scratch != MAP_FAILED);
        if (scratch != MAP_FAILED) {
            *(volatile char *)scratch = 0x5a;
            ushield_page_protect_t pp = {
                .pid = getpid(),
                .start = info.start_time,
                .addr = (uint64_t)(uintptr_t)scratch,
                .len = 4096,
                .flags = USHIELD_PAGE_READ,
            };
            check("PAGE_PROTECT read-only",
                  ioctl(fd, USHIELD_IOC_PAGE_PROTECT, &pp) == 0);
            pp.flags = USHIELD_PAGE_READ | USHIELD_PAGE_WRITE;
            check("PAGE_PROTECT restore rw",
                  ioctl(fd, USHIELD_IOC_PAGE_PROTECT, &pp) == 0);
            munmap(scratch, 4096);
        }

        ushield_callback_record_t cb = {.code_hash = 0x4187761b06842eeeULL};
        check("CALLBACK_REGISTER", ioctl(fd, USHIELD_IOC_CALLBACK_REGISTER, &cb) == 0 &&
                                       cb.callback_id != 0);
        ushield_callback_record_t cq = {.callback_id = cb.callback_id};
        check("CALLBACK_QUERY", ioctl(fd, USHIELD_IOC_CALLBACK_QUERY, &cq) == 0 &&
                                    (cq.flags & USHIELD_CALLBACK_ACTIVE));
        ushield_callback_agent_t ca = {0};
        snprintf(ca.path, sizeof(ca.path), "%s", exe);
        check("CALLBACK_AGENT set", ioctl(fd, USHIELD_IOC_CALLBACK_AGENT, &ca) == 0);

        void *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        check("callback code mmap", code != MAP_FAILED);
        pid_t child = -1;
        if (code != MAP_FAILED) {
            memcpy(code, "ushield-callback", 16);
            child = fork();
            if (child == 0) {
                for (;;)
                    pause();
                _exit(0);
            }
        }
        if (child > 0) {
            ushield_task_info_t ti = {.pid = child};
            int have_start = ioctl(fd, USHIELD_IOC_TASK_INFO, &ti) == 0;
            check("TASK_INFO child", have_start);
            ushield_callback_launch_t cl = {
                .callback_id = cb.callback_id,
                .code_hash = cb.code_hash,
                .child_pid = child,
                .child_start = ti.start_time,
                .code_addr = (uint64_t)(uintptr_t)code,
                .code_len = 16,
            };
            check("CALLBACK_LAUNCH", ioctl(fd, USHIELD_IOC_CALLBACK_LAUNCH, &cl) == 0);
            memset(&cq, 0, sizeof(cq));
            cq.callback_id = cb.callback_id;
            check("CALLBACK_QUERY launched",
                  ioctl(fd, USHIELD_IOC_CALLBACK_QUERY, &cq) == 0 &&
                      (cq.flags & USHIELD_CALLBACK_LAUNCHED) &&
                      (cq.flags & USHIELD_CALLBACK_VALIDATED));
            check("CALLBACK_STOP", ioctl(fd, USHIELD_IOC_CALLBACK_STOP, &cb.callback_id) == 0);
            kill(child, SIGKILL);
            waitpid(child, NULL, 0);
        }
        if (code != MAP_FAILED)
            munmap(code, 4096);
        check("CALLBACK_REVOKE", ioctl(fd, USHIELD_IOC_CALLBACK_REVOKE, &cb.callback_id) == 0);

        ushield_timer_config_t tc = {.interval_ms = 10};
        check("TIMER_SET", ioctl(fd, USHIELD_IOC_TIMER_SET, &tc) == 0);
        usleep(30 * 1000);
        ushield_signal_info_t sinfo = {0};
        check("SIGNAL_INFO", ioctl(fd, USHIELD_IOC_SIGNAL_INFO, &sinfo) == 0 &&
                                 sinfo.count > 0);
        ushield_signal_t sig = {0};
        check("SIGNAL_RECV", ioctl(fd, USHIELD_IOC_SIGNAL_RECV, &sig) == 0 &&
                                 sig.kind == USHIELD_SIGNAL_TIMER);
        tc.interval_ms = 0;
        ioctl(fd, USHIELD_IOC_TIMER_SET, &tc);
    }

    if (root && registered) {
        ushield_delegation_request_t d = {0};
        uint64_t did;
        ushield_policy_cache_entry_t allow = {0};
        ushield_policy_check_t allow_check = {0};
        uint32_t root_gen = 1;

        ioctl(fd, USHIELD_IOC_CACHE_FLUSH);
        ioctl(fd, USHIELD_IOC_POLICY_GENERATION, &root_gen);

        d.op = USHIELD_DELEGATE_OP_SET;
        d.capability.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
        d.capability.scope_id = 7;
        d.capability.operation_class = 1;
        d.capability.operation_id = 2;
        d.capability.object_type = 3;
        d.capability.object_id = 4;
        d.capability.rights = USHIELD_PERM_READ;
        d.capability.max_size = 4096;
        check("DELEGATE set", ioctl(fd, USHIELD_IOC_DELEGATE, &d) == 0 && d.capability.id != 0);
        did = d.capability.id;

        memset(&d, 0, sizeof(d));
        d.op = USHIELD_DELEGATE_OP_QUERY;
        d.capability.id = did;
        check("DELEGATE query", ioctl(fd, USHIELD_IOC_DELEGATE, &d) == 0 &&
                                d.capability.id == did &&
                                (d.capability.flags & USHIELD_DELEGATE_ACTIVE) &&
                                d.capability.scope_id == 7);

        allow.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
        allow.scope_id = 7;
        allow.resource = USHIELD_RES_SYSCALL;
        allow.operation = 2;
        allow.object_type = 3;
        allow.object_id = 4;
        allow.rights = USHIELD_PERM_READ;
        allow.size = 4096;
        allow.action = USHIELD_ACTION_ALLOW;
        allow.generation = 1;
        check("CACHE_INSTALL allow with delegation",
              ioctl(fd, USHIELD_IOC_CACHE_INSTALL, &allow) == 0 && allow.id != 0);
        allow_check.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
        allow_check.scope_id = 7;
        allow_check.resource = USHIELD_RES_SYSCALL;
        allow_check.operation = 2;
        allow_check.object_type = 3;
        allow_check.object_id = 4;
        allow_check.rights = USHIELD_PERM_READ;
        allow_check.size = 4096;
        check("POLICY_CHECK allow", ioctl(fd, USHIELD_IOC_POLICY_CHECK, &allow_check) == 0 &&
                                       (allow_check.action & USHIELD_ACTION_ALLOW));
        if (allow.id)
            ioctl(fd, USHIELD_IOC_CACHE_REVOKE, &allow.id);

        ushield_delegation_check_t ck = {0};
        ck.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
        ck.scope_id = 7;
        ck.operation_class = 1;
        ck.operation_id = 2;
        ck.object_type = 3;
        ck.object_id = 4;
        ck.rights = USHIELD_PERM_READ;
        ck.size = 4096;
        check("DELEGATE check allow", ioctl(fd, USHIELD_IOC_DELEGATE_CHECK, &ck) == 0);
        ck.rights = USHIELD_PERM_WRITE;
        check("DELEGATE check deny", ioctl(fd, USHIELD_IOC_DELEGATE_CHECK, &ck) < 0);

        d.op = USHIELD_DELEGATE_OP_REVOKE;
        d.capability.id = did;
        check("DELEGATE revoke", ioctl(fd, USHIELD_IOC_DELEGATE, &d) == 0);
    } else if (registered) {
        ushield_delegation_request_t d = {0};
        d.op = USHIELD_DELEGATE_OP_SET;
        d.capability.scope_kind = USHIELD_DELEGATE_SCOPE_BOX;
        d.capability.scope_id = 7;
        d.capability.operation_class = 1;
        d.capability.operation_id = 2;
        d.capability.object_type = 3;
        d.capability.object_id = 4;
        d.capability.rights = USHIELD_PERM_READ;
        check("DELEGATE denied for non-root", ioctl(fd, USHIELD_IOC_DELEGATE, &d) < 0);
    }

    if (registered)
        check("PE_EVICT self", ioctl(fd, USHIELD_IOC_PE_EVICT) == 0);
}

int main(void) {
    int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (fd < 0) {
        fprintf(stderr, "open /dev/" USHIELD_DEVICE_NAME " failed: %s (module loaded?)\n",
                strerror(errno));
        return 1;
    }
    int root = (geteuid() == 0);
    printf("µShield smoke test (uid=%d%s)\n", getuid(), root ? ", root" : "");

    check("PING", ioctl(fd, USHIELD_IOC_PING) == 0);

    uint32_t version = 0;
    ioctl(fd, USHIELD_IOC_GET_VERSION, &version);
    printf("  abi version: 0x%08x\n", version);

    test_layer_model();

    struct ushield_ring_buffer *ring =
        mmap(NULL, sizeof(*ring), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    check("mmap(telemetry ring)", ring != MAP_FAILED);
    if (ring == MAP_FAILED)
        goto out;

    test_policy_plane(fd, root);

    ushield_policy_t policy;
    check("POLICY_GET", ioctl(fd, USHIELD_IOC_POLICY_GET, &policy) == 0);
    printf("  default_allow: 0x%02x\n", policy.default_allow);

    if (root)
        check("REGISTER_SUPERVISOR", register_supervisor(fd, NULL) == 0);
    else
        skip("REGISTER_SUPERVISOR");

    int bid = ioctl(fd, USHIELD_IOC_BOX_BUILD,
                    &(ushield_box_spec_t){.permissions = 0});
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
        ushield_delta_op_t op;
        if (ushield_op_mount_add(&op, USHIELD_OPF_RO, "/etc", "/etc") == 0)
            ushield_layer_put(&layer, &op);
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
        int denied = ioctl(fd, USHIELD_IOC_BOX_BUILD, &(ushield_box_spec_t){0});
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
