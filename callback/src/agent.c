#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_callback_agent_uapi.h>
#include <ushield_policy_uapi.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_WORKERS 64

struct worker {
    int used;
    uint64_t callback_id;
    int32_t pid;
    uint64_t start;
    void *map;
    size_t map_len;
};

static struct worker workers[MAX_WORKERS];
static volatile sig_atomic_t stopping;
static int dev_fd = -1;
static int listen_fd = -1;

static void on_signal(int sig)
{
    (void)sig;
    stopping = 1;
    if (listen_fd >= 0)
        close(listen_fd);
    listen_fd = -1;
}

static int policy_command(ushield_policy_request_t *req, ushield_command_result_t *res)
{
    ushield_command_t cmd = {0};

    cmd.data_len = sizeof(*req);
    memcpy(cmd.data, req, sizeof(*req));
    if (ioctl(dev_fd, USHIELD_IOC_CMD_SUBMIT, &cmd) < 0)
        return -errno;
    memset(res, 0, sizeof(*res));
    res->request_id = cmd.request_id;
    if (ioctl(dev_fd, USHIELD_IOC_CMD_RESULT, res) < 0)
        return -errno;
    return res->status;
}

static int find_worker(uint64_t id)
{
    for (int i = 0; i < MAX_WORKERS; i++)
        if (workers[i].used && workers[i].callback_id == id)
            return i;
    return -1;
}

static int launch_worker(const ushield_callback_agent_req_t *req, ushield_callback_agent_resp_t *resp)
{
    size_t map_len = (req->code_len + 4095) & ~(size_t)4095;
    int slot = -1;
    void *map;
    pid_t child;
    ushield_task_info_t ti = {.pid = 0};
    ushield_policy_request_t preq = {0};
    ushield_command_result_t pres = {0};
    int rc;

    if (req->code_len == 0 || req->code_len > USHIELD_CALLBACK_MAX_CODE)
        return -EINVAL;
    for (int i = 0; i < MAX_WORKERS; i++) {
        if (!workers[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0)
        return -ENOSPC;
    map = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED)
        return -errno;
    memcpy(map, req->code, req->code_len);
    child = fork();
    if (child < 0) {
        int err = errno;
        munmap(map, map_len);
        return -err;
    }
    if (child == 0) {
        for (;;)
            pause();
        _exit(0);
    }
    ti.pid = child;
    if (ioctl(dev_fd, USHIELD_IOC_TASK_INFO, &ti) < 0) {
        int err = errno;
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(map, map_len);
        return -err;
    }
    preq.op = USHIELD_POLICY_CMD_CALLBACK_LAUNCH;
    preq.u.callback.callback_id = req->callback_id;
    preq.u.callback.code_hash = req->code_hash;
    preq.u.callback.child_pid = child;
    preq.u.callback.child_start = ti.start_time;
    preq.u.callback.code_addr = (uint64_t)(uintptr_t)map;
    preq.u.callback.code_len = req->code_len;
    rc = policy_command(&preq, &pres);
    if (rc != 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        munmap(map, map_len);
        return rc;
    }
    workers[slot].used = 1;
    workers[slot].callback_id = req->callback_id;
    workers[slot].pid = child;
    workers[slot].start = ti.start_time;
    workers[slot].map = map;
    workers[slot].map_len = map_len;
    resp->child_pid = child;
    resp->child_start = ti.start_time;
    return 0;
}

static int stop_worker(const ushield_callback_agent_req_t *req, ushield_callback_agent_resp_t *resp)
{
    int slot = find_worker(req->callback_id);
    ushield_policy_request_t preq = {0};
    ushield_command_result_t pres = {0};
    int rc;

    if (slot < 0)
        return -ENOENT;
    preq.op = USHIELD_POLICY_CMD_CALLBACK_STOP;
    preq.u.callback_id = req->callback_id;
    rc = policy_command(&preq, &pres);
    if (rc == 0) {
        int32_t pid = workers[slot].pid;
        waitpid(pid, NULL, 0);
        munmap(workers[slot].map, workers[slot].map_len);
        memset(&workers[slot], 0, sizeof(workers[slot]));
        resp->child_pid = pid;
    }
    return rc;
}

static int handle_connection(int fd)
{
    ushield_callback_agent_req_t req;
    ushield_callback_agent_resp_t resp = {0};
    ssize_t n;
    size_t off = 0;

    while (off < sizeof(req)) {
        n = read(fd, (char *)&req + off, sizeof(req) - off);
        if (n <= 0)
            return -1;
        off += (size_t)n;
    }
    if (req.op == USHIELD_CALLBACK_OP_LAUNCH)
        resp.status = launch_worker(&req, &resp);
    else if (req.op == USHIELD_CALLBACK_OP_STOP)
        resp.status = stop_worker(&req, &resp);
    else
        resp.status = -EINVAL;
    off = 0;
    while (off < sizeof(resp)) {
        n = write(fd, (char *)&resp + off, sizeof(resp) - off);
        if (n <= 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

int main(void)
{
    struct sockaddr_un addr;
    int fd;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    dev_fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (dev_fd < 0) {
        perror("open /dev/ushield");
        return 1;
    }
    listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", USHIELD_CALLBACK_AGENT_SOCKET);
    unlink(USHIELD_CALLBACK_AGENT_SOCKET);
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        return 1;
    }
    chmod(USHIELD_CALLBACK_AGENT_SOCKET, 0660);
    if (listen(listen_fd, 8) < 0) {
        perror("listen");
        return 1;
    }
    fprintf(stderr, "[callback-agent] listening on %s\n", USHIELD_CALLBACK_AGENT_SOCKET);
    while (!stopping) {
        fd = accept(listen_fd, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR && stopping)
                break;
            continue;
        }
        handle_connection(fd);
        close(fd);
    }
    for (int i = 0; i < MAX_WORKERS; i++) {
        if (workers[i].used) {
            kill(workers[i].pid, SIGKILL);
            waitpid(workers[i].pid, NULL, 0);
            munmap(workers[i].map, workers[i].map_len);
        }
    }
    unlink(USHIELD_CALLBACK_AGENT_SOCKET);
    close(dev_fd);
    return 0;
}
