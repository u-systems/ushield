/*
 * ushieldd - uShield control daemon.
 *
 * Privilege-separated control plane:
 *   ushieldd-core : runs as root, talks to /dev/ushield (ioctls + mmap ring),
 *                   owns the target rules and executes policy.
 *   ushieldd-http : forked worker that drops privileges and can only talk to
 *                   the supervisor over an AF_UNIX socketpair. (HTTP/Web UI is a
 *                   later phase; today the worker just exercises the IPC.)
 *
 * Build: make -C daemon
 * Run:   sudo ./daemon/ushieldd    (needs /dev/ushield and uid 0)
 */
#include "../../include/ushield_uapi.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define LOG_PREFIX "[uShield] "

__attribute__((format(printf, 1, 2))) static void log_info(const char *fmt, ...) {
    va_list ap;
    fputs(LOG_PREFIX, stdout);
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
}

__attribute__((format(printf, 1, 2))) static void log_err(const char *fmt, ...) {
    va_list ap;
    fputs(LOG_PREFIX, stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static void log_perror(const char *what) {
    fprintf(stderr, LOG_PREFIX "%s: %s\n", what, strerror(errno));
}

/* ---- ushieldd-http: unprivileged worker --------------------------------- */

static void run_http_worker(int ipc_fd) {
    log_info("[http] worker started (pid %d, uid %d)\n", getpid(), getuid());

    const char *req = "REQ_REGISTER_TARGET";
    if (write(ipc_fd, req, strlen(req)) < 0)
        log_perror("[http] ipc write");

    char reply[64] = {0};
    ssize_t n = read(ipc_fd, reply, sizeof(reply) - 1);
    if (n > 0)
        log_info("[http] supervisor replied: '%s'\n", reply);

    close(ipc_fd);
    log_info("[http] worker exiting\n");
    exit(EXIT_SUCCESS);
}

/* ---- ushieldd-core: privileged supervisor ---------------------------------- */

static int open_device(void) {
    int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (fd < 0)
        log_perror("open /dev/" USHIELD_DEVICE_NAME);
    return fd;
}

static int register_target(int fd, const char *path, uint32_t perms) {
    ushield_target_config_t cfg = {0};

    snprintf(cfg.binary_path, sizeof(cfg.binary_path), "%s", path);
    cfg.base_template = USHIELD_BASE_MINIMAL;
    cfg.default_perm_mask = perms;

    if (ioctl(fd, USHIELD_IOC_REGISTER_TARGET, &cfg) < 0) {
        log_perror("REGISTER_TARGET");
        return -1;
    }
    log_info("[core] registered target '%s' (perms 0x%02x)\n", path, perms);
    return 0;
}

static int push_delta(int fd, const char *source, const char *target, const char *key,
                      const char *value) {
    ushield_delta_layer_t *layer = calloc(1, sizeof(*layer));
    int rc;

    if (!layer)
        return -1;

    layer->mount_count = 1;
    layer->mounts[0].op = USHIELD_MOUNT_BIND_RO;
    snprintf(layer->mounts[0].source_path, sizeof(layer->mounts[0].source_path), "%s", source);
    snprintf(layer->mounts[0].target_path, sizeof(layer->mounts[0].target_path), "%s", target);

    layer->env_count = 1;
    layer->envs[0].op = USHIELD_ENV_SET;
    snprintf(layer->envs[0].key, sizeof(layer->envs[0].key), "%s", key);
    snprintf(layer->envs[0].value, sizeof(layer->envs[0].value), "%s", value);

    rc = ioctl(fd, USHIELD_IOC_PUSH_DELTA, layer);
    if (rc < 0)
        log_perror("PUSH_DELTA");
    else
        log_info("[core] pushed delta (%s -> %s, %s=%s)\n", source, target, key, value);

    free(layer);
    return rc;
}

static const char *ushield_resource_name_safe(uint32_t resource);

static int patch_resource(int fd, const char *binpath, uint32_t resource, uint64_t id,
                          const char *name, uint32_t action, int32_t errno_override) {
    ushield_resource_patch_t patch = {0};

    snprintf(patch.binary_path, sizeof(patch.binary_path), "%s", binpath);
    patch.resource_type = resource;
    patch.resource_id = id;
    snprintf(patch.resource_name, sizeof(patch.resource_name), "%s", name ? name : "");
    patch.action = action;
    patch.override_errno = errno_override;

    if (ioctl(fd, USHIELD_IOC_PATCH_RESOURCE, &patch) < 0) {
        log_perror("PATCH_RESOURCE");
        return -1;
    }
    log_info("[core] patched %s:%llu on '%s' (action 0x%02x)\n",
             ushield_resource_name_safe(resource), (unsigned long long)id, binpath, action);
    return 0;
}

static const char *ushield_resource_name_safe(uint32_t resource) {
    switch (resource) {
    case USHIELD_RES_SYSCALL:
        return "syscall";
    case USHIELD_RES_MEM:
        return "mem";
    case USHIELD_RES_FD:
        return "fd";
    case USHIELD_RES_FILE:
        return "file";
    case USHIELD_RES_NET:
        return "net";
    case USHIELD_RES_ENV:
        return "env";
    case USHIELD_RES_PROC:
        return "proc";
    default:
        return "res";
    }
}

static void drain_telemetry(struct ushield_ring_buffer *ring) {
    log_info("[core] draining telemetry (%u event(s))\n", ring->head - ring->tail);
    while (ring->tail != ring->head) {
        const struct ushield_event *ev = &ring->events[ring->tail & (USHIELD_RING_CAPACITY - 1)];
        log_info("[event] ts=%llu type=%u box=%u pid=%u syscall=%u action=0x%02x  %s\n",
                 (unsigned long long)ev->timestamp_ns, ev->event_type, ev->box, ev->pid,
                 ev->syscall_nr, ev->action, ev->message);
        ring->tail++;
    }
}


#define USHIELD_CONF_PATH "/etc/ushield/ushield.conf"

static int hex_to_bytes(const char *hex, uint8_t *out, size_t out_len) {
    for (size_t i = 0; i < out_len; i++) {
        char b[3] = {hex[2 * i], hex[2 * i + 1], 0};
        char *end = NULL;
        long v = strtol(b, &end, 16);
        if (end != b + 2)
            return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static void bytes_to_hex(const uint8_t *in, size_t n, char *out) {
    static const char h[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = h[in[i] >> 4];
        out[2 * i + 1] = h[in[i] & 0xf];
    }
    out[2 * n] = '\0';
}

/* Load the stored salt+hash into the kernel (no plaintext anywhere). */
static void load_password(int fd) {
    FILE *f = fopen(USHIELD_CONF_PATH, "r");
    char line[256];
    ushield_password_t pw = {0};
    int have_salt = 0, have_hash = 0;

    if (!f)
        return;
    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        if (strncmp(line, "salt=", 5) == 0 && strlen(line + 5) == 32) {
            hex_to_bytes(line + 5, pw.salt, 16);
            have_salt = 1;
        } else if (strncmp(line, "hash=", 5) == 0 && strlen(line + 5) == 64) {
            hex_to_bytes(line + 5, pw.hash, 32);
            have_hash = 1;
        } else if (strncmp(line, "iterations=", 11) == 0) {
            pw.iterations = (uint32_t)strtoul(line + 11, NULL, 10);
        }
    }
    fclose(f);
    if (have_salt && have_hash && ioctl(fd, USHIELD_IOC_SET_PASSWORD_HASH, &pw) == 0)
        log_info("[core] loaded supervisor password hash from %s\n", USHIELD_CONF_PATH);
}

/* Ask for a password, store only its salted hash, and persist the hash. */
static int set_password(int fd) {
    ushield_password_t pw = {0};
    char *p = getpass("New supervisor password: ");
    char salt_hex[33], hash_hex[65];
    int cfd;

    if (!p)
        return -1;
    snprintf(pw.value, sizeof(pw.value), "%s", p);
    if (ioctl(fd, USHIELD_IOC_SET_PASSWORD, &pw) < 0) {
        log_perror("SET_PASSWORD");
        return -1;
    }
    bytes_to_hex(pw.salt, 16, salt_hex);
    bytes_to_hex(pw.hash, 32, hash_hex);

    mkdir("/etc/ushield", 0700);
    cfd = open(USHIELD_CONF_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (cfd < 0) {
        log_perror("open " USHIELD_CONF_PATH);
        return -1;
    }
    dprintf(cfd, "salt=%s\nhash=%s\niterations=%u\n", salt_hex, hash_hex, pw.iterations);
    close(cfd);
    log_info("[core] supervisor password set (%s, mode 0600)\n", USHIELD_CONF_PATH);
    return 0;
}

int main(int argc, char **argv) {
    int sv[2];
    int dev_fd;
    int status;
    pid_t child;
    char abs_target[USHIELD_MAX_PATH];

    log_info("starting control daemon (pid %d)\n", getpid());

    if (geteuid() != 0) {
        log_err("must run as root (needs /dev/" USHIELD_DEVICE_NAME "); try: sudo %s\n",
                "daemon/ushieldd");
        return EXIT_FAILURE;
    }

    if (argc > 1 && strcmp(argv[1], "--set-password") == 0) {
        int fd = open_device();
        int rc;
        if (fd < 0)
            return EXIT_FAILURE;
        rc = set_password(fd);
        close(fd);
        return rc == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
        log_perror("socketpair");
        return EXIT_FAILURE;
    }

    child = fork();
    if (child < 0) {
        log_perror("fork");
        return EXIT_FAILURE;
    }
    if (child == 0) {
        close(sv[0]);
        run_http_worker(sv[1]);
    }
    close(sv[1]);

    dev_fd = open_device();
    if (dev_fd < 0)
        goto fail;

    load_password(dev_fd);

    ushield_password_t pw = {0};
    if (ioctl(dev_fd, USHIELD_IOC_REGISTER_SUPERVISOR, &pw) < 0) {
        log_perror("REGISTER_SUPERVISOR");
        goto fail;
    }
    log_info("[core] registered as supervisor\n");

    struct ushield_ring_buffer *ring =
        mmap(NULL, sizeof(*ring), PROT_READ | PROT_WRITE, MAP_SHARED, dev_fd, 0);
    if (ring == MAP_FAILED) {
        log_perror("mmap telemetry ring");
        goto fail;
    }

    /* Wait for the worker's request, then service it. */
    char buf[64] = {0};
    if (read(sv[0], buf, sizeof(buf) - 1) > 0) {
        log_info("[core] worker request: '%s'\n", buf);

        char resolved[PATH_MAX];
        if (realpath("dist/test_target", resolved) != NULL) {
            size_t n = strlen(resolved);
            if (n >= sizeof(abs_target)) {
                log_err("[core] resolved target path too long, truncating\n");
                n = sizeof(abs_target) - 1;
            }
            memcpy(abs_target, resolved, n);
            abs_target[n] = '\0';
        } else {
            snprintf(abs_target, sizeof(abs_target), "%s", "/tmp/ushield-smoke-target");
        }

        register_target(dev_fd, abs_target, USHIELD_PERM_READ | USHIELD_PERM_EXEC);
        push_delta(dev_fd, "/etc", "/etc", "USH_SMOKE", "1");
        patch_resource(dev_fd, abs_target, USHIELD_RES_SYSCALL, 257 /* openat */, "/etc/passwd",
                       USHIELD_ACTION_DENY | USHIELD_ACTION_LOG, -EPERM);

        const char *ack = "ACK_TARGET_REGISTERED";
        if (write(sv[0], ack, strlen(ack)) < 0)
            log_perror("ipc ack");
    }

    waitpid(child, &status, 0);
    {
        ushield_target_config_t cfg = {0};
        snprintf(cfg.binary_path, sizeof(cfg.binary_path), "%s", abs_target);
        ioctl(dev_fd, USHIELD_IOC_UNREGISTER_TARGET, &cfg);
    }

    drain_telemetry(ring);

    munmap(ring, sizeof(*ring));
    close(dev_fd);
    close(sv[0]);
    log_info("shutdown clean\n");
    return EXIT_SUCCESS;

fail:
    close(sv[0]);
    if (dev_fd >= 0)
        close(dev_fd);
    return EXIT_FAILURE;
}
