#ifndef USHIELD_EVENT_H
#define USHIELD_EVENT_H

#include "internals.h"
#include <linux/cred.h>
#include <linux/sched.h>

/*
 * Telemetry. `ushield_produce_event` is the raw form; `ushield_produce_event_fmt`
 * formats a message and is what the convenience macros below use. All of them
 * are safe to call from atomic context (the ring is written without sleeping).
 */
void ushield_produce_event(ushield_event_type_t event_type, uint32_t cid, uint32_t pid,
                           int32_t actor_pid, uint32_t actor_uid, uint32_t syscall_nr,
                           uint32_t action, int32_t result, const char *message);

__attribute__((format(printf, 6, 7))) void
ushield_produce_event_fmt(ushield_event_type_t event_type, uint32_t cid, uint32_t pid,
                          int32_t actor_pid, uint32_t actor_uid, const char *fmt, ...);

#define ushield_produce_event_container(event_type, cid, fmt, ...)                                 \
    ushield_produce_event_fmt((event_type), (cid), 0, cp, current_cred()->uid.val, (fmt),          \
                              ##__VA_ARGS__)

#define ushield_produce_event_process(event_type, cid, pid, fmt, ...)                              \
    ushield_produce_event_fmt((event_type), (cid), (pid), 0, 0, (fmt), ##__VA_ARGS__)

#define ushield_produce_event_master(event_type, fmt, ...)                                         \
    ushield_produce_event_fmt((event_type), 0, 0, 0, 0, (fmt), ##__VA_ARGS__)

#define ushield_produce_event_req(event_type, fmt, ...)                                            \
    ushield_produce_event_fmt((event_type), 0, 0, cp, current_cred()->uid.val, (fmt),              \
                              ##__VA_ARGS__)

#define ushield_produce_event_alarm(cid, cpid, fmt, ...)                                           \
    ushield_produce_event_fmt(USHIELD_EVENT_ATTENTION, (cid), (cpid), cp, current_cred()->uid.val, \
                              (fmt), ##__VA_ARGS__)

#define ushield_produce_event_alarm_permd(cid, cpid, fmt, ...)                                     \
    ushield_produce_event_alarm((cid), (cpid), "PERMISSION DENIED: " fmt, ##__VA_ARGS__)

#endif /* USHIELD_EVENT_H */
