#ifndef USHIELD_UAPI_H
#define USHIELD_UAPI_H

/*
 * uShield UAPI
 * ============
 *
 * The single shared ABI between the Ring 0 module (ushield.ko) and the
 * userspace control daemon (ushieldd). This header must stay:
 *
 *   - self-contained    : include it verbatim from kernel and userspace;
 *   - type-stable       : only fixed-width types, no pid_t/uid_t/pointers,
 *                         so both sides agree byte-for-byte;
 *   - boundary-safe     : never put kernel pointers or function pointers in a
 *                         struct that crosses the ioctl() border.
 *
 * ABI stability: the layout of every struct here is part of the ABI. Add new
 * fields only at the end of a struct, and bump USHIELD_ABI_VERSION.
 */

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#endif

#define USHIELD_ABI_VERSION 0x00030000u /* 0.3.0 */
#define USHIELD_DEVICE_NAME "ushield"
#define USHIELD_CLASS_NAME "ushield"

#define USHIELD_IOC_MAGIC 'u'

/* ------------------------------------------------------------------------- */
/* Limits                                                                    */
/* ------------------------------------------------------------------------- */
#define USHIELD_MAX_PATH 256
#define USHIELD_NAME_MAX 64
#define USHIELD_MAX_RULES 256
#define USHIELD_MAX_ACLS 32
#define USHIELD_MAX_DELTA_LAYERS 8
#define USHIELD_MAX_MOUNTS 16
#define USHIELD_MAX_ENVS 16
#define USHIELD_MAX_RESOURCE_PATCHES 64
#define USHIELD_MAX_CONTAINERS 256
#define USHIELD_MAX_CHILDREN 256
#define USHIELD_MAX_TARGET_RULES 256
#define USHIELD_MAX_POLICY_RULES 16
#define USHIELD_MAX_PASSWORD 64
#define USHIELD_GROUP_NAME_MAX 32
#define USHIELD_MAX_GROUPS 64
#define USHIELD_MAX_GROUP_MEMBERS 32

/* ------------------------------------------------------------------------- */
/* The permission namespace (verbs)                                          */
/*                                                                           */
/* One flat 32-bit space. Access to an object is granted by holding the verb  */
/* bit the operation requires; creation verbs are checked against the         */
/* supervisor policy instead (see USHIELD_CREATE_*).                          */
/* ------------------------------------------------------------------------- */
/* data and domains */
#define USHIELD_PERM_NONE 0x00000000u
#define USHIELD_PERM_READ (1u << 0)
#define USHIELD_PERM_WRITE (1u << 1)
#define USHIELD_PERM_EXEC (1u << 2)
#define USHIELD_PERM_FS (1u << 3)
#define USHIELD_PERM_NET (1u << 4)
#define USHIELD_PERM_ENV (1u << 5)
#define USHIELD_PERM_PROC (1u << 6)
#define USHIELD_PERM_MGMT (1u << 7)
/* object verbs */
#define USHIELD_PERM_VIEW (1u << 8)
#define USHIELD_PERM_CONFIGURE (1u << 9)
#define USHIELD_PERM_START (1u << 10)
#define USHIELD_PERM_STOP (1u << 11)
#define USHIELD_PERM_PAUSE (1u << 12)
#define USHIELD_PERM_DUMP (1u << 13)
#define USHIELD_PERM_DELETE (1u << 14)
#define USHIELD_PERM_SHARE (1u << 15)
#define USHIELD_PERM_PASSWD (1u << 16) /* change the supervisor password */

/* convenience presets (the bits stay the real mechanism) */
#define USHIELD_PERM_OBSERVER (USHIELD_PERM_VIEW | USHIELD_PERM_READ | USHIELD_PERM_DUMP)
#define USHIELD_PERM_OPERATOR                                                                      \
    (USHIELD_PERM_OBSERVER | USHIELD_PERM_START | USHIELD_PERM_STOP | USHIELD_PERM_PAUSE |         \
     USHIELD_PERM_WRITE)
#define USHIELD_PERM_ADMIN                                                                         \
    (USHIELD_PERM_OPERATOR | USHIELD_PERM_CONFIGURE | USHIELD_PERM_DELETE | USHIELD_PERM_SHARE |   \
     USHIELD_PERM_MGMT | USHIELD_PERM_FS | USHIELD_PERM_NET | USHIELD_PERM_ENV |                   \
     USHIELD_PERM_PROC | USHIELD_PERM_EXEC)
#define USHIELD_PERM_ALL 0x0001FFFFu

/* Back-compat aliases (older call sites used RO/WO/XO spelling). */
#define USHIELD_PERM_RO USHIELD_PERM_READ
#define USHIELD_PERM_WO USHIELD_PERM_WRITE
#define USHIELD_PERM_XO USHIELD_PERM_EXEC
#define USHIELD_PERM_RW (USHIELD_PERM_READ | USHIELD_PERM_WRITE)
#define USHIELD_PERM_RX (USHIELD_PERM_READ | USHIELD_PERM_EXEC)
#define USHIELD_PERM_RWX (USHIELD_PERM_READ | USHIELD_PERM_WRITE | USHIELD_PERM_EXEC)

/* ------------------------------------------------------------------------- */
/* Creation classes (gated by the supervisor policy, not by an object)        */
/* ------------------------------------------------------------------------- */
#define USHIELD_CREATE_CONTAINER (1u << 0)
#define USHIELD_CREATE_TARGET (1u << 1)
#define USHIELD_CREATE_PROCESS (1u << 2)
#define USHIELD_CREATE_ACL (1u << 3)
#define USHIELD_CREATE_ALL                                                                         \
    (USHIELD_CREATE_CONTAINER | USHIELD_CREATE_TARGET | USHIELD_CREATE_PROCESS |                   \
     USHIELD_CREATE_ACL)

/* ------------------------------------------------------------------------- */
/* Principals and ACLs                                                       */
/* ------------------------------------------------------------------------- */
typedef enum ushield_principal_kind {
    USHIELD_PRINCIPAL_ANY = 0, /* wildcard, matches everyone */
    USHIELD_PRINCIPAL_UID = 1, /* id is a uid */
    USHIELD_PRINCIPAL_GID = 2, /* id is a gid */
    USHIELD_PRINCIPAL_PID = 3, /* id is a pid, start is its start time */
} ushield_principal_kind_t;

/*
 * A stable identity. PID principals carry the process start time so a
 * recycled pid can never inherit another principal's rights.
 */
typedef struct ushield_principal {
    uint32_t kind; /* ushield_principal_kind_t */
    uint32_t id;   /* uid / gid / pid */
    uint64_t start; /* process start time for PID, else 0 */
} ushield_principal_t;

/* One grant: a principal plus the verb bits it holds. */
typedef struct ushield_acl {
    ushield_principal_t principal;
    uint32_t perms; /* USHIELD_PERM_* */
    uint32_t reserved;
} ushield_acl_t;

/* ACL_ADD / ACL_DEL payload: which container, and the entry to add/remove. */
typedef struct ushield_acl_request {
    uint32_t cid;
    uint32_t reserved;
    ushield_acl_t entry;
} ushield_acl_request_t;

/* ------------------------------------------------------------------------- */
/* Principal groups                                                          */
/*                                                                           */
/* A named, mixed set of "who": users, groups, processes (by pid or by binary */
/* path), containers, or specific processes inside a container. Groups are    */
/* referenced by name in sharing and policy, so an operator can say "share    */
/* this with team-a" once instead of listing every principal everywhere.      */
/* ------------------------------------------------------------------------- */
typedef enum ushield_member_kind {
    USHIELD_MEMBER_ANY = 0,       /* matches everyone */
    USHIELD_MEMBER_UID = 1,       /* id = uid */
    USHIELD_MEMBER_GID = 2,       /* id = gid */
    USHIELD_MEMBER_PID = 3,       /* id = pid, aux = start_time (0 = any) */
    USHIELD_MEMBER_PATH = 4,      /* path = binary path */
    USHIELD_MEMBER_CONTAINER = 5, /* id = container index */
    USHIELD_MEMBER_PROCESS = 6,   /* id = container index, aux = process index */
} ushield_member_kind_t;

typedef struct ushield_member {
    uint32_t kind; /* ushield_member_kind_t */
    uint32_t id;
    uint64_t aux;
    char path[USHIELD_MAX_PATH];
} ushield_member_t;

typedef struct ushield_group {
    char name[USHIELD_GROUP_NAME_MAX];
    uint32_t member_count;
    uint32_t reserved;
    ushield_member_t members[USHIELD_MAX_GROUP_MEMBERS];
} ushield_group_t;

/* ------------------------------------------------------------------------- */
/* Supervisor policy: who may create what                                    */
/* ------------------------------------------------------------------------- */
typedef struct ushield_policy_rule {
    ushield_principal_t principal;
    uint32_t allow; /* USHIELD_CREATE_* allowed for this principal */
    uint32_t deny;  /* USHIELD_CREATE_* denied for this principal (wins) */
} ushield_policy_rule_t;

typedef struct ushield_policy {
    uint32_t default_allow; /* USHIELD_CREATE_* allowed unless a rule says otherwise */
    uint32_t rule_count;
    ushield_policy_rule_t rules[USHIELD_MAX_POLICY_RULES];
} ushield_policy_t;

/* ------------------------------------------------------------------------- */
/* Supervisor password (optional; root is always a valid supervisor)         */
/*                                                                           */
/* The password is a shared secret that lets a non-root process become the    */
/* supervisor. Only the salted SHA-256 is stored, never the password.        */
/* ------------------------------------------------------------------------- */
typedef struct ushield_password {
    char value[USHIELD_MAX_PASSWORD]; /* plaintext, for SET and REGISTER */
    uint8_t salt[16];                 /* out of SET, in for SET_HASH */
    uint8_t hash[32];                 /* out of SET, in for SET_HASH */
    uint32_t iterations;              /* PBKDF2 rounds; out of SET, in for SET_HASH */
} ushield_password_t;

/* ------------------------------------------------------------------------- */
/* Resource classes                                                          */
/* ------------------------------------------------------------------------- */
typedef enum ushield_resource {
    USHIELD_RES_NONE = 0,
    USHIELD_RES_SYSCALL, /* a syscall number */
    USHIELD_RES_MEM,     /* an address range / mapping */
    USHIELD_RES_FD,      /* a file descriptor */
    USHIELD_RES_FILE,    /* a path */
    USHIELD_RES_NET,     /* a socket / address */
    USHIELD_RES_ENV,     /* an environment variable */
    USHIELD_RES_PROC,    /* a process / signal */
    USHIELD_RES_MGMT,    /* sandbox control plane */
} ushield_resource_t;

/* ------------------------------------------------------------------------- */
/* Policy actions                                                            */
/*                                                                           */
/*   HOOK    - READ-ONLY hook. Calls a Ring 3 handler just to observe; the    */
/*             kernel then continues with its normal behavior.                */
/*   EMULATE - READ-WRITE hook. Calls a Ring 3 handler and uses its result:   */
/*             inspect, mutate, and return a synthetic (fake kernel) reply.   */
/* ------------------------------------------------------------------------- */
#define USHIELD_ACTION_NONE 0x00u
#define USHIELD_ACTION_ALLOW 0x01u   /* let the host kernel handle it */
#define USHIELD_ACTION_DENY 0x02u    /* block, optionally with override_errno */
#define USHIELD_ACTION_EMULATE 0x04u /* write hook: synthesize the result */
#define USHIELD_ACTION_HOOK 0x08u    /* read hook: observe only */
#define USHIELD_ACTION_LOG 0x80u     /* stream a telemetry event */

/* ------------------------------------------------------------------------- */
/* Base environment templates                                                */
/* ------------------------------------------------------------------------- */
typedef enum ushield_base_template {
    USHIELD_BASE_BARE = 0,        /* empty root + dev stubs */
    USHIELD_BASE_MINIMAL = 1,     /* stripped distro base (glibc) */
    USHIELD_BASE_HOST_REFLECT = 2 /* read-only copy-on-write view of the host */
} ushield_base_t;

/* ------------------------------------------------------------------------- */
/* Delta layer operations (stacked, non-destructive)                         */
/* ------------------------------------------------------------------------- */
typedef enum ushield_mount_op {
    USHIELD_MOUNT_BIND_RO = 1,
    USHIELD_MOUNT_BIND_RW = 2,
    USHIELD_MOUNT_TMPFS = 3,
    USHIELD_MOUNT_MASK = 4, /* hide a path from the target */
} ushield_mount_op_t;

typedef enum ushield_env_op {
    USHIELD_ENV_SET = 1,
    USHIELD_ENV_UNSET = 2,
    USHIELD_ENV_MIRROR = 3,
    USHIELD_ENV_UNMIRROR = 4,
} ushield_env_op_t;

typedef struct ushield_mount {
    uint32_t op; /* ushield_mount_op_t */
    char source_path[USHIELD_MAX_PATH];
    char target_path[USHIELD_MAX_PATH];
} ushield_mount_t;

typedef struct ushield_env {
    uint32_t op; /* ushield_env_op_t */
    char key[USHIELD_NAME_MAX];
    char value[USHIELD_MAX_PATH];
} ushield_env_t;

typedef struct ushield_delta_layer {
    uint32_t layer_id; /* filled by the kernel on PUSH_DELTA */
    uint32_t mount_count;
    uint32_t env_count;
    uint32_t reserved;
    ushield_mount_t mounts[USHIELD_MAX_MOUNTS];
    ushield_env_t envs[USHIELD_MAX_ENVS];
} ushield_delta_layer_t;

/* ------------------------------------------------------------------------- */
/* Policy rule (data-only: no function pointers ever cross this boundary)    */
/* ------------------------------------------------------------------------- */
typedef struct ushield_rule {
    uint32_t resource; /* ushield_resource_t */
    uint32_t action;   /* USHIELD_ACTION_* */
    uint64_t match_id; /* syscall nr / fd / inode; 0 == any */
    char match_path[USHIELD_MAX_PATH]; /* optional path match; "" == any */
    int32_t override_errno;            /* DENY/EMULATE: errno to return (<0) */
    int32_t reserved_align;
    int64_t custom_ret; /* EMULATE: return value */
    uint32_t flags;     /* reserved, must be 0 */
} ushield_rule_t;

/* ------------------------------------------------------------------------- */
/* Per-binary target registration                                            */
/* ------------------------------------------------------------------------- */
typedef struct ushield_target_config {
    char binary_path[USHIELD_MAX_PATH]; /* absolute, NUL-terminated */
    uint32_t base_template;             /* ushield_base_t */
    uint32_t default_perm_mask;         /* USHIELD_PERM_* */
} ushield_target_config_t;

/* ------------------------------------------------------------------------- */
/* Live resource hot-patch                                                   */
/* ------------------------------------------------------------------------- */
typedef struct ushield_resource_patch {
    char binary_path[USHIELD_MAX_PATH];
    uint32_t resource_type; /* ushield_resource_t */
    uint32_t action;        /* USHIELD_ACTION_* */
    uint64_t resource_id;   /* syscall nr / fd / inode; 0 == any */
    char resource_name[USHIELD_MAX_PATH];
    int32_t override_errno;
    int32_t reserved_align;
    int64_t custom_ret;
} ushield_resource_patch_t;

/* ------------------------------------------------------------------------- */
/* Container / process identity carried by lifecycle ioctls                  */
/* ------------------------------------------------------------------------- */
typedef struct ushield_target {
    uint32_t cid; /* container index */
    uint32_t pid; /* process index within the container */
} ushield_target_t;

/* Register a host process into a container (the launcher knows the child pid
 * and the intended binary path; pid 0 means "the calling task"). */
typedef struct ushield_process_request {
    uint32_t cid;
    int32_t pid;                        /* host pid, or 0 for the caller */
    char binary_path[USHIELD_MAX_PATH]; /* "" -> resolve from /proc */
} ushield_process_request_t;

typedef struct ushield_container_spec {
    uint32_t permissions;   /* default (base) verb mask for the container */
    uint32_t base_template; /* ushield_base_t */
} ushield_container_spec_t;

/* ------------------------------------------------------------------------- */
/* Telemetry event stream                                                    */
/* ------------------------------------------------------------------------- */
#define USHIELD_EVENT_MESSAGE_SIZE 256
#define USHIELD_RING_CAPACITY 1024

typedef enum ushield_event_type {
    USHIELD_EVENT_NONE = 0,

    USHIELD_EVENT_CONTAINER_CREATE = 10,
    USHIELD_EVENT_CONTAINER_START = 11,
    USHIELD_EVENT_CONTAINER_PAUSE = 12,
    USHIELD_EVENT_CONTAINER_STOP = 13,
    USHIELD_EVENT_CONTAINER_DELETE = 14,
    USHIELD_EVENT_CONTAINER_DUMP = 15,
    USHIELD_EVENT_CONTAINER_CONFIGURE = 16,
    USHIELD_EVENT_CONTAINER_READ = 17,
    USHIELD_EVENT_CONTAINER_WRITE = 18,
    USHIELD_EVENT_CONTAINER_EXECUTE = 19,

    USHIELD_EVENT_PROCESS_CREATE = 30,
    USHIELD_EVENT_PROCESS_START = 31,
    USHIELD_EVENT_PROCESS_PAUSE = 32,
    USHIELD_EVENT_PROCESS_STOP = 33,
    USHIELD_EVENT_PROCESS_DUMP = 34,
    USHIELD_EVENT_PROCESS_CONFIGURE = 35,
    USHIELD_EVENT_PROCESS_SEAL = 36,

    USHIELD_EVENT_SUPERVISOR_REGISTER = 50,
    USHIELD_EVENT_SUPERVISOR_UNREGISTER = 51,
    USHIELD_EVENT_SUPERVISOR_SET_PASSWORD = 52,

    USHIELD_EVENT_ACL_SET = 60,
    USHIELD_EVENT_ACL_DEL = 61,
    USHIELD_EVENT_POLICY_SET = 62,
    USHIELD_EVENT_GROUP_SET = 63,
    USHIELD_EVENT_GROUP_DEL = 64,

    USHIELD_EVENT_REQ_PING = 70,
    USHIELD_EVENT_REQ_VERSION = 71,
    USHIELD_EVENT_REQ_OPEN_DEVICE = 72,
    USHIELD_EVENT_REQ_CLOSE_DEVICE = 73,
    USHIELD_EVENT_REQ_INITIALIZE = 74,
    USHIELD_EVENT_REQ_UNINITIALIZE = 75,

    USHIELD_EVENT_ATTENTION = 90, /* policy violation / denied attempt */
} ushield_event_type_t;

#define USEC_(name) USHIELD_EVENT_CONTAINER_##name
#define USEP_(name) USHIELD_EVENT_PROCESS_##name
#define USUP_(name) USHIELD_EVENT_SUPERVISOR_##name
#define USER_(name) USHIELD_EVENT_REQ_##name

struct ushield_event {
    uint64_t timestamp_ns;
    uint32_t event_type; /* ushield_event_type_t */
    uint32_t cid;        /* container index, 0 if n/a */
    uint32_t pid;        /* process index, 0 if n/a */
    int32_t actor_pid;   /* host pid that triggered a control event */
    uint32_t actor_uid;  /* uid of that actor */
    uint32_t syscall_nr; /* syscall number if relevant, 0 otherwise */
    uint32_t action;     /* USHIELD_ACTION_* taken, 0 if n/a */
    int32_t result;      /* synthetic return / errno, 0 if n/a */
    char message[USHIELD_EVENT_MESSAGE_SIZE];
};

struct ushield_ring_buffer {
    uint32_t head;
    uint32_t tail;
    uint32_t capacity;
    uint32_t flags;
    struct ushield_event events[USHIELD_RING_CAPACITY];
};

/* ------------------------------------------------------------------------- */
/* ioctl command set                                                         */
/* ------------------------------------------------------------------------- */
#define USHIELD_IOC_PING _IO(USHIELD_IOC_MAGIC, 0)
#define USHIELD_IOC_GET_VERSION _IOR(USHIELD_IOC_MAGIC, 1, uint32_t)

#define USHIELD_IOC_REGISTER_SUPERVISOR _IOW(USHIELD_IOC_MAGIC, 2, ushield_password_t)
#define USHIELD_IOC_UNREGISTER_SUPERVISOR _IO(USHIELD_IOC_MAGIC, 3)
#define USHIELD_IOC_SEAL_SELF _IOW(USHIELD_IOC_MAGIC, 4, uint32_t)
#define USHIELD_IOC_SET_PASSWORD _IOWR(USHIELD_IOC_MAGIC, 44, ushield_password_t)
#define USHIELD_IOC_SET_PASSWORD_HASH _IOW(USHIELD_IOC_MAGIC, 45, ushield_password_t)

/* Supervisor-role ACL: who may change the password once they are supervisor.
 * Root is the owner and always holds PASSWD; a user-supervisor needs a grant. */
#define USHIELD_IOC_SUPERVISOR_ACL_ADD _IOW(USHIELD_IOC_MAGIC, 46, ushield_acl_request_t)
#define USHIELD_IOC_SUPERVISOR_ACL_DEL _IOW(USHIELD_IOC_MAGIC, 47, ushield_acl_request_t)

#define USHIELD_IOC_REGISTER_TARGET _IOW(USHIELD_IOC_MAGIC, 5, ushield_target_config_t)
#define USHIELD_IOC_UNREGISTER_TARGET _IOW(USHIELD_IOC_MAGIC, 6, ushield_target_config_t)
#define USHIELD_IOC_PAUSE_TARGET _IOW(USHIELD_IOC_MAGIC, 7, uint32_t)
#define USHIELD_IOC_RESUME_TARGET _IOW(USHIELD_IOC_MAGIC, 8, uint32_t)
#define USHIELD_IOC_PUSH_DELTA _IOW(USHIELD_IOC_MAGIC, 9, ushield_delta_layer_t)
#define USHIELD_IOC_PATCH_RESOURCE _IOW(USHIELD_IOC_MAGIC, 10, ushield_resource_patch_t)

#define USHIELD_IOC_CONTAINER_CREATE _IOW(USHIELD_IOC_MAGIC, 16, ushield_container_spec_t)
#define USHIELD_IOC_CONTAINER_START _IOW(USHIELD_IOC_MAGIC, 17, uint32_t)
#define USHIELD_IOC_CONTAINER_PAUSE _IOW(USHIELD_IOC_MAGIC, 18, uint32_t)
#define USHIELD_IOC_CONTAINER_STOP _IOW(USHIELD_IOC_MAGIC, 19, uint32_t)
#define USHIELD_IOC_CONTAINER_DELETE _IOW(USHIELD_IOC_MAGIC, 20, uint32_t)

#define USHIELD_IOC_PROCESS_CREATE _IOW(USHIELD_IOC_MAGIC, 32, ushield_target_t)
#define USHIELD_IOC_PROCESS_START _IOW(USHIELD_IOC_MAGIC, 33, ushield_target_t)
#define USHIELD_IOC_PROCESS_PAUSE _IOW(USHIELD_IOC_MAGIC, 34, ushield_target_t)
#define USHIELD_IOC_PROCESS_STOP _IOW(USHIELD_IOC_MAGIC, 35, ushield_target_t)
#define USHIELD_IOC_PROCESS_CONFIGURE _IOW(USHIELD_IOC_MAGIC, 36, ushield_target_t)
#define USHIELD_IOC_REGISTER_PROCESS _IOW(USHIELD_IOC_MAGIC, 48, ushield_process_request_t)

#define USHIELD_IOC_ACL_ADD _IOW(USHIELD_IOC_MAGIC, 40, ushield_acl_request_t)
#define USHIELD_IOC_ACL_DEL _IOW(USHIELD_IOC_MAGIC, 41, ushield_acl_request_t)
#define USHIELD_IOC_POLICY_SET _IOW(USHIELD_IOC_MAGIC, 42, ushield_policy_t)
#define USHIELD_IOC_POLICY_GET _IOR(USHIELD_IOC_MAGIC, 43, ushield_policy_t)

/* Named principal groups (see ushield_group_t). */
#define USHIELD_IOC_GROUP_ADD _IOW(USHIELD_IOC_MAGIC, 50, ushield_group_t)
#define USHIELD_IOC_GROUP_DEL _IOW(USHIELD_IOC_MAGIC, 51, ushield_group_t) /* uses name */

#endif /* USHIELD_UAPI_H */
