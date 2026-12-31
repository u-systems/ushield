#ifndef USHIELD_CALLBACK_AGENT_UAPI_H
#define USHIELD_CALLBACK_AGENT_UAPI_H

#include "ushield_uapi.h"

#define USHIELD_CALLBACK_AGENT_SOCKET "/tmp/ushield-callback.sock"
#define USHIELD_CALLBACK_MAX_CODE 4096
#define USHIELD_CALLBACK_OP_LAUNCH 1
#define USHIELD_CALLBACK_OP_STOP 2

typedef struct ushield_callback_agent_req {
    uint32_t op;
    uint32_t reserved;
    uint64_t callback_id;
    uint64_t code_hash;
    uint32_t code_len;
    uint32_t reserved2;
    uint8_t code[USHIELD_CALLBACK_MAX_CODE];
} ushield_callback_agent_req_t;

typedef struct ushield_callback_agent_resp {
    int32_t status;
    int32_t reserved;
    int32_t child_pid;
    uint32_t reserved2;
    uint64_t child_start;
} ushield_callback_agent_resp_t;

#endif /* USHIELD_CALLBACK_AGENT_UAPI_H */
