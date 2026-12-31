#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_policy_uapi.h>

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <poll.h>
#include <unistd.h>

typedef struct policy_state {
    pthread_mutex_t lock;
    ushield_pe_rule_t rules[USHIELD_POLICY_MAX_RULES];
    uint32_t rule_count;
    uint32_t generation;
    uint64_t signals;
    uint64_t commands;
    uint64_t cache_installs;
    uint64_t cache_failures;
    uint32_t last_signal;
} policy_state_t;

#define MAX_SIGNAL_CLIENTS 16

static policy_state_t state;
static volatile sig_atomic_t stopping;
static int dev_fd;
static char callback_agent_path[USHIELD_MAX_PATH];
static pthread_mutex_t client_lock = PTHREAD_MUTEX_INITIALIZER;
static int signal_clients[MAX_SIGNAL_CLIENTS];
static int signal_listen_fd = -1;

static void on_signal(int sig)
{
    (void)sig;
    stopping = 1;
}

static int cache_install(const ushield_pe_rule_t *rule, uint32_t generation)
{
    ushield_policy_cache_entry_t entry = {0};

    entry.scope_kind = rule->scope_kind;
    entry.scope_id = rule->scope_id;
    entry.task_id = rule->task_id;
    entry.resource = rule->resource;
    entry.operation = rule->operation;
    entry.object_type = rule->object_type;
    entry.object_id = rule->object_id;
    entry.rights = rule->rights;
    entry.action = rule->action;
    entry.size = rule->size;
    entry.expires_ns = rule->expires_ns;
    entry.generation = generation;
    entry.flags = USHIELD_CACHE_ACTIVE;
    if (ioctl(dev_fd, USHIELD_IOC_CACHE_INSTALL, &entry) == 0) {
        state.cache_installs++;
        return 0;
    }
    state.cache_failures++;
    return -errno;
}

/* Caller holds state.lock. */
static int recompile_locked(const ushield_pe_rule_t *focus, uint32_t focus_id)
{
    uint32_t generation;
    int focus_rc = 0;

    if (state.generation == UINT32_MAX)
        return -EOVERFLOW;
    generation = state.generation + 1;
    if (ioctl(dev_fd, USHIELD_IOC_POLICY_GENERATION, &generation) < 0)
        return -errno;
    state.generation = generation;

    for (uint32_t i = 0; i < state.rule_count; i++) {
        int rc = cache_install(&state.rules[i], generation);
        if (focus && state.rules[i].id == focus_id)
            focus_rc = rc;
        if (rc)
            fprintf(stderr, "[policy] rule %u cache install failed: %d\n",
                    state.rules[i].id, rc);
    }
    (void)focus;
    return focus_rc;
}

static void fill_stats_locked(ushield_policy_stats_t *stats)
{
    memset(stats, 0, sizeof(*stats));
    stats->signals = state.signals;
    stats->commands = state.commands;
    stats->cache_installs = state.cache_installs;
    stats->cache_failures = state.cache_failures;
    stats->rule_count = state.rule_count;
    stats->generation = state.generation;
    stats->last_signal = state.last_signal;
}

static int handle_request(const ushield_policy_request_t *req, ushield_command_result_t *res)
{
    int rc = 0;

    memset(res, 0, sizeof(*res));
    pthread_mutex_lock(&state.lock);
    state.commands++;

    switch (req->op) {
    case USHIELD_POLICY_CMD_PING:
        memcpy(res->data, "pong", 4);
        res->data_len = 4;
        break;
    case USHIELD_POLICY_CMD_STATS:
        fill_stats_locked((ushield_policy_stats_t *)res->data);
        res->data_len = sizeof(ushield_policy_stats_t);
        break;
    case USHIELD_POLICY_CMD_RULE_SET: {
        ushield_pe_rule_t rule = req->u.rule;
        ushield_pe_rule_t *slot = NULL;

        if (rule.scope_kind != USHIELD_DELEGATE_SCOPE_BOX &&
            rule.scope_kind != USHIELD_DELEGATE_SCOPE_TASK) {
            rc = -EINVAL;
            break;
        }
        if (rule.action == USHIELD_ACTION_NONE || rule.resource == USHIELD_RES_NONE) {
            rc = -EINVAL;
            break;
        }
        if (rule.id == 0) {
            if (state.rule_count >= USHIELD_POLICY_MAX_RULES) {
                rc = -ENOSPC;
                break;
            }
            uint32_t max_id = 0;
            for (uint32_t i = 0; i < state.rule_count; i++)
                if (state.rules[i].id > max_id)
                    max_id = state.rules[i].id;
            rule.id = max_id + 1;
            slot = &state.rules[state.rule_count++];
        } else {
            for (uint32_t i = 0; i < state.rule_count; i++) {
                if (state.rules[i].id == rule.id) {
                    slot = &state.rules[i];
                    break;
                }
            }
            if (!slot) {
                rc = -ENOENT;
                break;
            }
        }
        *slot = rule;
        rc = recompile_locked(slot, rule.id);
        if (rc == 0) {
            memcpy(res->data, &rule, sizeof(rule));
            res->data_len = sizeof(rule);
        }
        break;
    }
    case USHIELD_POLICY_CMD_RULE_DEL: {
        uint32_t id = req->u.rule_id;
        uint32_t idx = UINT32_MAX;
        for (uint32_t i = 0; i < state.rule_count; i++) {
            if (state.rules[i].id == id) {
                idx = i;
                break;
            }
        }
        if (idx == UINT32_MAX) {
            rc = -ENOENT;
            break;
        }
        if (idx + 1 < state.rule_count)
            memmove(&state.rules[idx], &state.rules[idx + 1],
                    (state.rule_count - idx - 1) * sizeof(state.rules[0]));
        state.rule_count--;
        rc = recompile_locked(NULL, 0);
        break;
    }
    case USHIELD_POLICY_CMD_RULE_LIST: {
        ushield_policy_rule_list_t list = {0};
        uint32_t n = state.rule_count < 12 ? state.rule_count : 12;
        list.count = state.rule_count;
        for (uint32_t i = 0; i < n; i++)
            list.rules[i] = state.rules[i];
        memcpy(res->data, &list, sizeof(list));
        res->data_len = sizeof(list);
        break;
    }
    case USHIELD_POLICY_CMD_CLEAR:
        state.rule_count = 0;
        rc = recompile_locked(NULL, 0);
        break;
    case USHIELD_POLICY_CMD_CALLBACK_LAUNCH: {
        ushield_callback_launch_t launch = req->u.callback;
        rc = ioctl(dev_fd, USHIELD_IOC_CALLBACK_LAUNCH, &launch) == 0 ? 0 : -errno;
        break;
    }
    case USHIELD_POLICY_CMD_CALLBACK_STOP: {
        uint64_t id = req->u.callback_id;
        rc = ioctl(dev_fd, USHIELD_IOC_CALLBACK_STOP, &id) == 0 ? 0 : -errno;
        break;
    }
    case USHIELD_POLICY_CMD_TIMER_SET: {
        ushield_timer_config_t cfg = {.interval_ms = req->u.interval_ms};
        rc = ioctl(dev_fd, USHIELD_IOC_TIMER_SET, &cfg) == 0 ? 0 : -errno;
        break;
    }
    default:
        rc = -EINVAL;
        break;
    }
    pthread_mutex_unlock(&state.lock);
    res->status = rc;
    return rc;
}

static void broadcast_signal(const ushield_signal_t *sig)
{
    pthread_mutex_lock(&client_lock);
    for (int i = 0; i < MAX_SIGNAL_CLIENTS; i++) {
        if (signal_clients[i] < 0)
            continue;
        ssize_t n = send(signal_clients[i], sig, sizeof(*sig), MSG_NOSIGNAL);
        if (n != (ssize_t)sizeof(*sig)) {
            close(signal_clients[i]);
            signal_clients[i] = -1;
        }
    }
    pthread_mutex_unlock(&client_lock);
}

static void *signal_socket_thread(void *arg)
{
    struct sockaddr_un addr;
    (void)arg;

    signal_listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (signal_listen_fd < 0)
        return NULL;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", USHIELD_POLICY_SIGNAL_SOCKET);
    unlink(USHIELD_POLICY_SIGNAL_SOCKET);
    if (bind(signal_listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(signal_listen_fd, 8) < 0) {
        perror("policy signal socket");
        close(signal_listen_fd);
        signal_listen_fd = -1;
        return NULL;
    }
    chmod(USHIELD_POLICY_SIGNAL_SOCKET, 0660);
    while (!stopping) {
        struct pollfd pfd = {.fd = signal_listen_fd, .events = POLLIN};
        int rc = poll(&pfd, 1, 200);
        if (rc <= 0)
            continue;
        int fd = accept(signal_listen_fd, NULL, NULL);
        if (fd < 0)
            continue;
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0)
            fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        pthread_mutex_lock(&client_lock);
        for (int i = 0; i < MAX_SIGNAL_CLIENTS; i++) {
            if (signal_clients[i] < 0) {
                signal_clients[i] = fd;
                fd = -1;
                break;
            }
        }
        pthread_mutex_unlock(&client_lock);
        if (fd >= 0)
            close(fd);
    }
    for (int i = 0; i < MAX_SIGNAL_CLIENTS; i++) {
        if (signal_clients[i] >= 0) {
            close(signal_clients[i]);
            signal_clients[i] = -1;
        }
    }
    close(signal_listen_fd);
    signal_listen_fd = -1;
    unlink(USHIELD_POLICY_SIGNAL_SOCKET);
    return NULL;
}

static void *signal_thread(void *arg)
{
    (void)arg;
    while (!stopping) {
        ushield_signal_t sig = {0};
        long rc = ioctl(dev_fd, USHIELD_IOC_SIGNAL_RECV, &sig);
        if (rc < 0) {
            if (errno == EAGAIN || errno == EINTR)
                continue;
            if (errno == EPERM || errno == ENODEV)
                break;
            usleep(1000);
            continue;
        }
        pthread_mutex_lock(&state.lock);
        state.signals++;
        state.last_signal = sig.kind;
        pthread_mutex_unlock(&state.lock);
        broadcast_signal(&sig);
    }
    return NULL;
}

static int register_engine(void)
{
    char exe[USHIELD_MAX_PATH];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    ushield_pe_register_t reg = {0};

    if (n < 0)
        return -errno;
    exe[n] = '\0';
    snprintf(reg.path, sizeof(reg.path), "%s", exe);
    if (ioctl(dev_fd, USHIELD_IOC_PE_REGISTER, &reg) < 0)
        return -errno;
    return 0;
}

int main(int argc, char **argv)
{
    pthread_t sig_thread;
    pthread_t sock_thread;
    ushield_policy_stats_t stats;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--callback-agent") == 0 && i + 1 < argc) {
            snprintf(callback_agent_path, sizeof(callback_agent_path), "%s", argv[++i]);
        }
    }
    pthread_mutex_init(&state.lock, NULL);
    for (int i = 0; i < MAX_SIGNAL_CLIENTS; i++)
        signal_clients[i] = -1;
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    dev_fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (dev_fd < 0) {
        perror("open /dev/ushield");
        return 1;
    }
    if (register_engine() < 0) {
        perror("register policy engine");
        close(dev_fd);
        return 1;
    }
    if (ioctl(dev_fd, USHIELD_IOC_POLICY_GENERATION, &(uint32_t){1}) < 0) {
        perror("set generation");
        ioctl(dev_fd, USHIELD_IOC_PE_EVICT);
        close(dev_fd);
        return 1;
    }
    state.generation = 1;
    if (callback_agent_path[0] != '\0') {
        ushield_callback_agent_t agent = {0};
        snprintf(agent.path, sizeof(agent.path), "%s", callback_agent_path);
        if (ioctl(dev_fd, USHIELD_IOC_CALLBACK_AGENT, &agent) < 0)
            perror("set callback agent");
        else
            fprintf(stderr, "[policy] callback agent path %s\n", callback_agent_path);
    }
    if (pthread_create(&sig_thread, NULL, signal_thread, NULL) != 0) {
        ioctl(dev_fd, USHIELD_IOC_PE_EVICT);
        close(dev_fd);
        return 1;
    }
    pthread_create(&sock_thread, NULL, signal_socket_thread, NULL);

    fprintf(stderr, "[policy] registered, generation %u\n", state.generation);
    while (!stopping) {
        ushield_command_t cmd = {0};
        long rc = ioctl(dev_fd, USHIELD_IOC_PE_RECV, &cmd);
        if (rc < 0) {
            if (errno == EAGAIN || errno == EINTR)
                continue;
            if (errno == EPERM || errno == ENODEV)
                break;
            usleep(1000);
            continue;
        }
        if (cmd.data_len < sizeof(ushield_policy_request_t)) {
            ushield_command_result_t bad = {.request_id = cmd.request_id, .status = -EINVAL};
            ioctl(dev_fd, USHIELD_IOC_PE_REPLY, &bad);
            continue;
        }
        ushield_policy_request_t req;
        memcpy(&req, cmd.data, sizeof(req));
        ushield_command_result_t res;
        handle_request(&req, &res);
        res.request_id = cmd.request_id;
        if (ioctl(dev_fd, USHIELD_IOC_PE_REPLY, &res) < 0)
            perror("PE_REPLY");
    }

    pthread_mutex_lock(&state.lock);
    fill_stats_locked(&stats);
    pthread_mutex_unlock(&state.lock);
    fprintf(stderr,
            "[policy] stopping: signals=%llu commands=%llu rules=%llu generation=%u\n",
            (unsigned long long)stats.signals, (unsigned long long)stats.commands,
            (unsigned long long)stats.rule_count, stats.generation);
    stopping = 1;
    pthread_join(sig_thread, NULL);
    pthread_join(sock_thread, NULL);
    ioctl(dev_fd, USHIELD_IOC_PE_EVICT);
    close(dev_fd);
    pthread_mutex_destroy(&state.lock);
    return 0;
}
