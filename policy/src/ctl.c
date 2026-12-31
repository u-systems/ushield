#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_policy_uapi.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int submit(int fd, ushield_policy_request_t *req, ushield_command_result_t *res)
{
    ushield_command_t cmd = {0};

    cmd.data_len = sizeof(*req);
    memcpy(cmd.data, req, sizeof(*req));
    if (ioctl(fd, USHIELD_IOC_CMD_SUBMIT, &cmd) < 0) {
        perror("CMD_SUBMIT");
        return -1;
    }
    memset(res, 0, sizeof(*res));
    res->request_id = cmd.request_id;
    if (ioctl(fd, USHIELD_IOC_CMD_RESULT, res) < 0) {
        perror("CMD_RESULT");
        return -1;
    }
    return res->status;
}

static int parse_scope(const char *s)
{
    if (strcmp(s, "box") == 0)
        return USHIELD_DELEGATE_SCOPE_BOX;
    if (strcmp(s, "task") == 0)
        return USHIELD_DELEGATE_SCOPE_TASK;
    return -1;
}

static int parse_action(const char *s)
{
    if (strcmp(s, "allow") == 0)
        return USHIELD_ACTION_ALLOW;
    if (strcmp(s, "deny") == 0)
        return USHIELD_ACTION_DENY;
    if (strcmp(s, "kill") == 0)
        return USHIELD_ACTION_KILL;
    if (strcmp(s, "hook") == 0)
        return USHIELD_ACTION_HOOK;
    if (strcmp(s, "emulate") == 0)
        return USHIELD_ACTION_EMULATE;
    if (strcmp(s, "log") == 0)
        return USHIELD_ACTION_LOG;
    return -1;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s ping|stats|list|clear\n"
            "       %s rule <allow|deny|kill|hook|emulate|log> <box|task> <scope_id>\n"
            "              <task_id> <resource> <operation> <object_type> <object_id>\n"
            "              <rights> [size]\n"
            "       %s del <rule_id>\n"
            "       %s timer <interval_ms>\n",
            argv0, argv0, argv0, argv0);
}

int main(int argc, char **argv)
{
    int fd;
    ushield_policy_request_t req = {0};
    ushield_command_result_t res;
    int rc;

    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (fd < 0) {
        perror("open /dev/ushield");
        return 1;
    }

    if (strcmp(argv[1], "ping") == 0) {
        req.op = USHIELD_POLICY_CMD_PING;
        rc = submit(fd, &req, &res);
        if (rc == 0)
            printf("pong\n");
    } else if (strcmp(argv[1], "stats") == 0) {
        req.op = USHIELD_POLICY_CMD_STATS;
        rc = submit(fd, &req, &res);
        if (rc == 0 && res.data_len >= sizeof(ushield_policy_stats_t)) {
            ushield_policy_stats_t st;
            memcpy(&st, res.data, sizeof(st));
            printf("signals=%llu commands=%llu cache_installs=%llu cache_failures=%llu "
                   "rules=%llu generation=%u last_signal=%u\n",
                   (unsigned long long)st.signals, (unsigned long long)st.commands,
                   (unsigned long long)st.cache_installs,
                   (unsigned long long)st.cache_failures,
                   (unsigned long long)st.rule_count, st.generation, st.last_signal);
        }
    } else if (strcmp(argv[1], "list") == 0) {
        req.op = USHIELD_POLICY_CMD_RULE_LIST;
        rc = submit(fd, &req, &res);
        if (rc == 0 && res.data_len >= sizeof(ushield_policy_rule_list_t)) {
            ushield_policy_rule_list_t list;
            uint32_t n;
            memcpy(&list, res.data, sizeof(list));
            n = list.count < 12 ? list.count : 12;
            printf("rules=%u\n", list.count);
            for (uint32_t i = 0; i < n; i++)
                printf("  %u scope=%u/%u task=%u res=%u op=%u obj=%u/%llu rights=0x%x "
                       "action=0x%x\n",
                       list.rules[i].id, list.rules[i].scope_kind, list.rules[i].scope_id,
                       list.rules[i].task_id, list.rules[i].resource, list.rules[i].operation,
                       list.rules[i].object_type,
                       (unsigned long long)list.rules[i].object_id, list.rules[i].rights,
                       list.rules[i].action);
        }
    } else if (strcmp(argv[1], "clear") == 0) {
        req.op = USHIELD_POLICY_CMD_CLEAR;
        rc = submit(fd, &req, &res);
    } else if (strcmp(argv[1], "timer") == 0) {
        if (argc != 3) {
            usage(argv[0]);
            close(fd);
            return 2;
        }
        req.op = USHIELD_POLICY_CMD_TIMER_SET;
        req.u.interval_ms = (uint32_t)strtoul(argv[2], NULL, 0);
        rc = submit(fd, &req, &res);
    } else if (strcmp(argv[1], "del") == 0) {
        if (argc != 3) {
            usage(argv[0]);
            close(fd);
            return 2;
        }
        req.op = USHIELD_POLICY_CMD_RULE_DEL;
        req.u.rule_id = (uint32_t)strtoul(argv[2], NULL, 0);
        rc = submit(fd, &req, &res);
    } else if (strcmp(argv[1], "rule") == 0) {
        int action;
        int scope;
        if (argc < 11) {
            usage(argv[0]);
            close(fd);
            return 2;
        }
        action = parse_action(argv[2]);
        scope = parse_scope(argv[3]);
        if (action < 0 || scope < 0) {
            usage(argv[0]);
            close(fd);
            return 2;
        }
        req.op = USHIELD_POLICY_CMD_RULE_SET;
        req.u.rule.action = (uint32_t)action;
        req.u.rule.scope_kind = (uint32_t)scope;
        req.u.rule.scope_id = (uint32_t)strtoul(argv[4], NULL, 0);
        req.u.rule.task_id = (uint32_t)strtoul(argv[5], NULL, 0);
        req.u.rule.resource = (uint32_t)strtoul(argv[6], NULL, 0);
        req.u.rule.operation = (uint32_t)strtoul(argv[7], NULL, 0);
        req.u.rule.object_type = (uint32_t)strtoul(argv[8], NULL, 0);
        req.u.rule.object_id = strtoull(argv[9], NULL, 0);
        req.u.rule.rights = (uint32_t)strtoul(argv[10], NULL, 0);
        if (argc > 11)
            req.u.rule.size = strtoull(argv[11], NULL, 0);
        rc = submit(fd, &req, &res);
        if (rc == 0 && res.data_len >= sizeof(ushield_pe_rule_t)) {
            ushield_pe_rule_t rule;
            memcpy(&rule, res.data, sizeof(rule));
            printf("rule=%u\n", rule.id);
        }
    } else {
        usage(argv[0]);
        close(fd);
        return 2;
    }

    if (rc != 0)
        fprintf(stderr, "policy engine returned %d (%s)\n", rc, strerror(-rc));
    close(fd);
    return rc == 0 ? 0 : 1;
}
