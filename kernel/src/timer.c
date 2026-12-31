#include "../include/timer.h"
#include "../include/event.h"
#include "../include/signal.h"

#include <linux/hrtimer.h>
#include <linux/version.h>
#include <linux/ktime.h>
#include <linux/smp.h>

static struct hrtimer ushield_timer;
static uint32_t timer_interval_ms;

static enum hrtimer_restart ushield_timer_cb(struct hrtimer *timer)
{
    if (!timer_interval_ms)
        return HRTIMER_NORESTART;

    ushield_produce_event(USHIELD_EVENT_TIMER_PULSE, 0, 0, 0, 0, 0, 0, 0,
                          "timer pulse");
    ushield_signal_t signal = {
        .kind = USHIELD_SIGNAL_TIMER,
        .cpu = raw_smp_processor_id(),
        .timestamp_ns = ktime_get_ns(),
    };
    ushield_signal_emit(&signal);
    hrtimer_forward_now(timer, ms_to_ktime(timer_interval_ms));
    return HRTIMER_RESTART;
}

int ushield_timer_init(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
    hrtimer_setup(&ushield_timer, ushield_timer_cb, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
#else
    hrtimer_init(&ushield_timer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
    ushield_timer.function = ushield_timer_cb;
#endif
    timer_interval_ms = 0;
    return 0;
}

void ushield_timer_exit(void)
{
    timer_interval_ms = 0;
    hrtimer_cancel(&ushield_timer);
}

int ushield_timer_set(uint32_t interval_ms)
{
    if (interval_ms > 60000)
        return -EINVAL;

    if (interval_ms == 0) {
        timer_interval_ms = 0;
        hrtimer_cancel(&ushield_timer);
        return 0;
    }

    timer_interval_ms = interval_ms;
    hrtimer_cancel(&ushield_timer);
    hrtimer_start(&ushield_timer, ms_to_ktime(interval_ms), HRTIMER_MODE_REL);
    ushield_produce_event_sys(USHIELD_EVENT_TIMER_PULSE,
                              "timer started at %u ms by pid %d\n", interval_ms, current->pid);
    return 0;
}
