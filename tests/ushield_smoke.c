/*
 * ushield_smoke.c - end-to-end smoke test for the uShield UAPI.
 *
 * Opens /dev/ushield, mmaps the telemetry ring, drives the control ioctls and
 * prints the resulting event stream. Intended to run against a loaded
 * ushield.ko; privileged commands (REGISTER_SUPERVISOR, SEAL_SELF) are only
 * exercised when running as root and are reported as skipped otherwise.
 *
 * Build: cc -std=c11 -Wall -Wextra -Iinclude tests/ushield_smoke.c -o ushield_smoke
 * Run:   ./ushield_smoke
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
#include <unistd.h>

#define OK 0
#define FAIL 1

static int g_failures;

static void check(const char *what, long rc, long expect_zero) {
    int bad = expect_zero ? (rc != 0) : (rc < 0);
    printf("  %-42s %s%s\n", what, bad ? "FAIL" : "ok", bad ? "" : "");
    if (bad)
        g_failures++;
}

static void dump_events(const struct ushield_ring_buffer *ring) {
    printf("  telemetry: %u event(s)\n", ring->head - ring->tail);
    for (uint32_t i = ring->tail; i != ring->head; i++) {
        const struct ushield_event *ev = &ring->events[i & (USHIELD_RING_CAPACITY - 1)];
        printf("    [%llu] type=%u cid=%u pid=%u action=0x%02x result=%d  %s\n",
               (unsigned long long)ev->timestamp_ns, ev->event_type, ev->cid, ev->pid, ev->action,
               ev->result, ev->message);
    }
}

int main(void) {
    int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (fd < 0) {
        fprintf(stderr, "open /dev/" USHIELD_DEVICE_NAME " failed: %s\n", strerror(errno));
        fprintf(stderr, "(is ushield.ko loaded?)\n");
        return 1;
    }

    printf("uShield smoke test (uid=%d)\n", getuid());

    check("PING", ioctl(fd, USHIELD_IOC_PING), 1);

    uint32_t version = 0;
    check("GET_VERSION", ioctl(fd, USHIELD_IOC_GET_VERSION, &version), 1);
    printf("  abi version: 0x%08x\n", version);

    struct ushield_ring_buffer *ring =
        mmap(NULL, sizeof(*ring), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    check("mmap(telemetry ring)", ring == MAP_FAILED ? -1 : 0, 1);
    if (ring == MAP_FAILED)
        goto out_close;

    if (getuid() == 0)
        check("REGISTER_SUPERVISOR", ioctl(fd, USHIELD_IOC_REGISTER_SUPERVISOR), 1);
    else
        printf("  %-42s %s\n", "REGISTER_SUPERVISOR", "skipped (needs root)");

    struct ushield_target_config cfg = {0};
    snprintf(cfg.binary_path, sizeof(cfg.binary_path), "/tmp/ushield-smoke-target");
    cfg.base_template = USHIELD_BASE_MINIMAL;
    cfg.default_perm_mask = USHIELD_PERM_READ | USHIELD_PERM_EXEC;
    check("REGISTER_TARGET", ioctl(fd, USHIELD_IOC_REGISTER_TARGET, &cfg), 1);

    struct ushield_delta_layer layer = {0};
    layer.mount_count = 1;
    layer.mounts[0].op = USHIELD_MOUNT_BIND_RO;
    snprintf(layer.mounts[0].source_path, sizeof(layer.mounts[0].source_path), "/etc");
    snprintf(layer.mounts[0].target_path, sizeof(layer.mounts[0].target_path), "/etc");
    layer.env_count = 1;
    layer.envs[0].op = USHIELD_ENV_SET;
    snprintf(layer.envs[0].key, sizeof(layer.envs[0].key), "USH_SMOKE");
    snprintf(layer.envs[0].value, sizeof(layer.envs[0].value), "1");
    check("PUSH_DELTA", ioctl(fd, USHIELD_IOC_PUSH_DELTA, &layer), 1);

    struct ushield_resource_patch patch = {0};
    snprintf(patch.binary_path, sizeof(patch.binary_path), "%s", cfg.binary_path);
    patch.resource_type = USHIELD_RES_SYSCALL;
    patch.resource_id = 257; /* openat */
    patch.action = USHIELD_ACTION_DENY | USHIELD_ACTION_LOG;
    patch.override_errno = -EPERM;
    check("PATCH_RESOURCE", ioctl(fd, USHIELD_IOC_PATCH_RESOURCE, &patch), 1);

    check("UNREGISTER_TARGET", ioctl(fd, USHIELD_IOC_UNREGISTER_TARGET, &cfg), 1);

    /* Give the ring a moment, then read it back through the mapping. */
    usleep(50 * 1000);
    dump_events(ring);

    munmap(ring, sizeof(*ring));
out_close:
    close(fd);
    printf("result: %s\n", g_failures ? "FAILED" : "PASSED");
    return g_failures ? 1 : 0;
}
