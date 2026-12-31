#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_callback_agent_uapi.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static uint64_t parse_hash(const char *s)
{
    unsigned char bytes[8] = {0};
    uint64_t value = 0;
    size_t len;

    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        s += 2;
    len = strlen(s);
    if (len < 16)
        return 0;
    for (int i = 0; i < 8; i++) {
        char tmp[3] = {s[i * 2], s[i * 2 + 1], 0};
        bytes[i] = (unsigned char)strtoul(tmp, NULL, 16);
    }
    memcpy(&value, bytes, sizeof(value));
    return value;
}

static int connect_agent(void)
{
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", USHIELD_CALLBACK_AGENT_SOCKET);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int send_req(ushield_callback_agent_req_t *req, ushield_callback_agent_resp_t *resp)
{
    int fd = connect_agent();
    size_t off = 0;
    ssize_t n;
    if (fd < 0) {
        perror("connect callback agent");
        return -1;
    }
    while (off < sizeof(*req)) {
        n = write(fd, (char *)req + off, sizeof(*req) - off);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    off = 0;
    while (off < sizeof(*resp)) {
        n = read(fd, (char *)resp + off, sizeof(*resp) - off);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s register <hash_hex> | launch <id> <hash_hex> <code_file> | stop <id>\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "register") == 0) {
        int fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
        ushield_callback_record_t rec = {0};
        if (argc != 3 || fd < 0)
            return 2;
        rec.code_hash = parse_hash(argv[2]);
        if (ioctl(fd, USHIELD_IOC_CALLBACK_REGISTER, &rec) < 0) {
            perror("CALLBACK_REGISTER");
            close(fd);
            return 1;
        }
        printf("callback_id=%llu\n", (unsigned long long)rec.callback_id);
        close(fd);
        return 0;
    }
    if (strcmp(argv[1], "launch") == 0) {
        ushield_callback_agent_req_t req = {0};
        ushield_callback_agent_resp_t resp = {0};
        FILE *f;
        size_t n;
        if (argc != 5)
            return 2;
        req.op = USHIELD_CALLBACK_OP_LAUNCH;
        req.callback_id = strtoull(argv[2], NULL, 0);
        req.code_hash = parse_hash(argv[3]);
        f = fopen(argv[4], "rb");
        if (!f) {
            perror("fopen");
            return 1;
        }
        n = fread(req.code, 1, sizeof(req.code), f);
        fclose(f);
        req.code_len = (uint32_t)n;
        if (send_req(&req, &resp) < 0)
            return 1;
        printf("status=%d child_pid=%d child_start=%llu\n", resp.status, resp.child_pid,
               (unsigned long long)resp.child_start);
        return resp.status == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "stop") == 0) {
        ushield_callback_agent_req_t req = {0};
        ushield_callback_agent_resp_t resp = {0};
        if (argc != 3)
            return 2;
        req.op = USHIELD_CALLBACK_OP_STOP;
        req.callback_id = strtoull(argv[2], NULL, 0);
        if (send_req(&req, &resp) < 0)
            return 1;
        printf("status=%d\n", resp.status);
        return resp.status == 0 ? 0 : 1;
    }
    return 2;
}
