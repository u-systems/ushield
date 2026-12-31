#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_policy_uapi.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define PERSONALITY_SOCKET "/tmp/ushield-personality.sock"
#define MAX_TASKS 256

typedef struct p_task {
    int used;
    uint32_t id;
    uint32_t box;
    int32_t host_pid;
    uint32_t state;
    uint32_t weight;
    uint64_t ticks;
    uint64_t last_signal;
} p_task_t;

static p_task_t tasks[MAX_TASKS];
static uint32_t current_task;
static uint64_t timer_signals;
static uint64_t other_signals;
static uint32_t last_signal_kind;
static volatile sig_atomic_t stopping;

static void on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

static p_task_t *find_task(uint32_t id)
{
    for (int i = 0; i < MAX_TASKS; i++)
        if (tasks[i].used && tasks[i].id == id)
            return &tasks[i];
    return NULL;
}

static void schedule_next(void)
{
    if (current_task >= MAX_TASKS)
        current_task = 0;
    for (int i = 0; i < MAX_TASKS; i++) {
        uint32_t idx = (current_task + (uint32_t)i + 1) % MAX_TASKS;
        if (tasks[idx].used) {
            current_task = idx;
            tasks[idx].ticks++;
            return;
        }
    }
}

static void process_signal(const ushield_signal_t *sig)
{
    last_signal_kind = sig->kind;
    if (sig->kind == USHIELD_SIGNAL_TIMER) {
        timer_signals++;
        schedule_next();
    } else {
        other_signals++;
        if (sig->pid > 0) {
            for (int i = 0; i < MAX_TASKS; i++) {
                if (tasks[i].used && tasks[i].host_pid == sig->pid) {
                    tasks[i].last_signal = sig->kind;
                    break;
                }
            }
        }
    }
}

static int connect_signal_socket(void)
{
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", USHIELD_POLICY_SIGNAL_SOCKET);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    return fd;
}

static int make_control_socket(void)
{
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", PERSONALITY_SOCKET);
    unlink(PERSONALITY_SOCKET);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(fd, 8) < 0) {
        close(fd);
        return -1;
    }
    chmod(PERSONALITY_SOCKET, 0660);
    return fd;
}

static void reply(int fd, const char *msg)
{
    (void)write(fd, msg, strlen(msg));
}

static void handle_control(int fd)
{
    char buf[256] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0)
        return;
    buf[n] = '\0';
    if (strncmp(buf, "ADD ", 4) == 0) {
        unsigned int box, task;
        int pid = 0;
        if (sscanf(buf + 4, "%u %u %d", &box, &task, &pid) < 2) {
            reply(fd, "ERR args\n");
            return;
        }
        p_task_t *slot = NULL;
        if (task != 0) {
            slot = find_task(task);
        }
        if (!slot) {
            for (int i = 0; i < MAX_TASKS; i++) {
                if (!tasks[i].used) {
                    slot = &tasks[i];
                    break;
                }
            }
        }
        if (!slot) {
            reply(fd, "ERR full\n");
            return;
        }
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        slot->id = task ? task : (uint32_t)(slot - tasks + 1);
        slot->box = box;
        slot->host_pid = (int32_t)pid;
        slot->weight = 1;
        if (current_task == 0 && slot)
            current_task = (uint32_t)(slot - tasks);
        char out[64];
        snprintf(out, sizeof(out), "OK %u\n", slot->id);
        reply(fd, out);
    } else if (strncmp(buf, "DEL ", 4) == 0) {
        uint32_t id = (uint32_t)strtoul(buf + 4, NULL, 0);
        p_task_t *t = find_task(id);
        if (!t) {
            reply(fd, "ERR notfound\n");
            return;
        }
        memset(t, 0, sizeof(*t));
        reply(fd, "OK\n");
    } else if (strncmp(buf, "LIST", 4) == 0) {
        char out[8192];
        size_t off = 0;
        for (int i = 0; i < MAX_TASKS && off < sizeof(out) - 64; i++) {
            if (!tasks[i].used)
                continue;
            off += (size_t)snprintf(out + off, sizeof(out) - off,
                                    "task=%u box=%u pid=%d state=%u ticks=%llu last=%llu\n",
                                    tasks[i].id, tasks[i].box, tasks[i].host_pid,
                                    tasks[i].state, (unsigned long long)tasks[i].ticks,
                                    (unsigned long long)tasks[i].last_signal);
        }
        reply(fd, out);
    } else if (strncmp(buf, "STATS", 5) == 0) {
        char out[256];
        snprintf(out, sizeof(out),
                 "timer=%llu other=%llu last_kind=%u current=%u\n",
                 (unsigned long long)timer_signals, (unsigned long long)other_signals,
                 last_signal_kind, current_task);
        reply(fd, out);
    } else {
        reply(fd, "ERR command\n");
    }
}

int main(void)
{
    int signal_fd = -1;
    int control_fd;
    uint8_t buffer[4096];
    size_t buffered = 0;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    control_fd = make_control_socket();
    if (control_fd < 0) {
        perror("personality control socket");
        return 1;
    }
    fprintf(stderr, "[personality] control socket %s\n", PERSONALITY_SOCKET);
    while (!stopping) {
        struct pollfd fds[2];
        if (signal_fd < 0) {
            signal_fd = connect_signal_socket();
            if (signal_fd < 0) {
                usleep(200 * 1000);
                continue;
            }
        }
        fds[0].fd = signal_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = control_fd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;
        int rc = poll(fds, 2, 200);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (signal_fd >= 0 && fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            for (;;) {
                ssize_t n = read(signal_fd, buffer + buffered, sizeof(buffer) - buffered);
                if (n > 0) {
                    buffered += (size_t)n;
                } else if (n == 0) {
                    close(signal_fd);
                    signal_fd = -1;
                    buffered = 0;
                    break;
                } else {
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        break;
                    close(signal_fd);
                    signal_fd = -1;
                    buffered = 0;
                    break;
                }
                while (buffered >= sizeof(ushield_signal_t)) {
                    ushield_signal_t sig;
                    memcpy(&sig, buffer, sizeof(sig));
                    memmove(buffer, buffer + sizeof(sig), buffered - sizeof(sig));
                    buffered -= sizeof(sig);
                    process_signal(&sig);
                }
            }
        }
        if (fds[1].revents & POLLIN) {
            int cfd = accept(control_fd, NULL, NULL);
            if (cfd >= 0) {
                handle_control(cfd);
                close(cfd);
            }
        }
    }
    if (signal_fd >= 0)
        close(signal_fd);
    close(control_fd);
    unlink(PERSONALITY_SOCKET);
    return 0;
}
