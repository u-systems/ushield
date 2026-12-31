#include "../include/event.h"

#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/timekeeping.h>

/*
 * Ring buffer writer. Single producer (whatever context raises the event) and
 * single consumer (an mmap'ing telemetry reader). No locking: the producer owns `head`,
 * the consumer owns `tail`, and the payload slot is written before `head` is
 * published (smp_wmb), exactly like the Linux trace ring.
 */
void ushield_produce_event(ushield_event_type_t event_type, uint32_t box, uint32_t pid,
                           int32_t actor_pid, uint32_t actor_uid, uint32_t syscall_nr,
                           uint32_t action, int32_t result, const char *message) {
    if (!ring_buf)
        return;

    uint32_t idx = ring_buf->head & (USHIELD_RING_CAPACITY - 1);
    struct ushield_event *ev = &ring_buf->events[idx];

    ev->timestamp_ns = ktime_get_ns();
    ev->event_type = event_type;
    ev->box = box;
    ev->pid = pid;
    ev->actor_pid = actor_pid;
    ev->actor_uid = actor_uid;
    ev->syscall_nr = syscall_nr;
    ev->action = action;
    ev->result = result;
    strscpy(ev->message, message ? message : "", USHIELD_EVENT_MESSAGE_SIZE);

    smp_wmb();
    ring_buf->head++;
}

void ushield_produce_event_fmt(ushield_event_type_t event_type, uint32_t box, uint32_t pid,
                               int32_t actor_pid, uint32_t actor_uid, const char *fmt, ...) {
    char msg[USHIELD_EVENT_MESSAGE_SIZE];
    va_list args;

    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    ushield_produce_event(event_type, box, pid, actor_pid, actor_uid, 0, 0, 0, msg);
}
