#include "../include/signal.h"
#include "../include/policy.h"

#include <linux/jiffies.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/wait.h>

static DEFINE_SPINLOCK(signal_lock);
static DECLARE_WAIT_QUEUE_HEAD(signal_wait);
static ushield_signal_t signals[USHIELD_MAX_SIGNALS];
static uint32_t signal_head;
static uint32_t signal_tail;
static uint32_t signal_count;
static uint64_t signal_seq;
static uint64_t signal_emitted;
static uint64_t signal_dropped;

static bool signal_available(void)
{
    bool available;
    unsigned long flags;

    spin_lock_irqsave(&signal_lock, flags);
    available = signal_count != 0;
    spin_unlock_irqrestore(&signal_lock, flags);
    return available;
}

int ushield_signal_init(void)
{
    unsigned long flags;

    spin_lock_irqsave(&signal_lock, flags);
    memset(signals, 0, sizeof(signals));
    signal_head = 0;
    signal_tail = 0;
    signal_count = 0;
    signal_seq = 1;
    signal_emitted = 0;
    signal_dropped = 0;
    spin_unlock_irqrestore(&signal_lock, flags);
    return 0;
}

void ushield_signal_exit(void)
{
    unsigned long flags;

    spin_lock_irqsave(&signal_lock, flags);
    memset(signals, 0, sizeof(signals));
    signal_head = 0;
    signal_tail = 0;
    signal_count = 0;
    spin_unlock_irqrestore(&signal_lock, flags);
    wake_up_interruptible_all(&signal_wait);
}

int ushield_signal_emit(const ushield_signal_t *signal)
{
    unsigned long flags;

    if (!signal)
        return -EINVAL;
    if (!ushield_policy_engine_active()) {
        signal_dropped++;
        return -ENODEV;
    }

    spin_lock_irqsave(&signal_lock, flags);
    if (signal_count >= USHIELD_MAX_SIGNALS) {
        signal_dropped++;
        spin_unlock_irqrestore(&signal_lock, flags);
        return -ENOSPC;
    }
    signals[signal_head] = *signal;
    signals[signal_head].seq = signal_seq++;
    if (!signals[signal_head].timestamp_ns)
        signals[signal_head].timestamp_ns = ktime_get_ns();
    signal_head = (signal_head + 1) % USHIELD_MAX_SIGNALS;
    signal_count++;
    signal_emitted++;
    spin_unlock_irqrestore(&signal_lock, flags);
    wake_up_interruptible_all(&signal_wait);
    return 0;
}

int ushield_signal_recv(ushield_signal_t *signal)
{
    unsigned long flags;
    int wait_rc;

    if (!signal)
        return -EINVAL;
    if (!ushield_policy_engine_is_current())
        return -EPERM;

    wait_rc = wait_event_interruptible_timeout(signal_wait, signal_available(),
                                               msecs_to_jiffies(1000));
    if (wait_rc < 0)
        return wait_rc;
    if (wait_rc == 0)
        return -EAGAIN;

    spin_lock_irqsave(&signal_lock, flags);
    if (signal_count == 0) {
        spin_unlock_irqrestore(&signal_lock, flags);
        return -EAGAIN;
    }
    *signal = signals[signal_tail];
    signal_tail = (signal_tail + 1) % USHIELD_MAX_SIGNALS;
    signal_count--;
    spin_unlock_irqrestore(&signal_lock, flags);
    return 0;
}

int ushield_signal_info(ushield_signal_info_t *info)
{
    unsigned long flags;

    if (!info)
        return -EINVAL;
    memset(info, 0, sizeof(*info));
    spin_lock_irqsave(&signal_lock, flags);
    info->emitted = signal_emitted;
    info->dropped = signal_dropped;
    info->count = signal_count;
    info->capacity = USHIELD_MAX_SIGNALS;
    spin_unlock_irqrestore(&signal_lock, flags);
    return 0;
}

int ushield_signal_flush(void)
{
    unsigned long flags;

    if (!ushield_policy_engine_is_current())
        return -EPERM;
    spin_lock_irqsave(&signal_lock, flags);
    signal_tail = signal_head;
    signal_count = 0;
    spin_unlock_irqrestore(&signal_lock, flags);
    return 0;
}
