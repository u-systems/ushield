#ifndef USHIELD_TIMER_H
#define USHIELD_TIMER_H

#include <linux/types.h>

int ushield_timer_init(void);
void ushield_timer_exit(void);
int ushield_timer_set(uint32_t interval_ms);

#endif /* USHIELD_TIMER_H */
