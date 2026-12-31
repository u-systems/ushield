#ifndef USHIELD_SIGNAL_H
#define USHIELD_SIGNAL_H

#include "../../include/ushield_uapi.h"
#include <linux/types.h>

int ushield_signal_init(void);
void ushield_signal_exit(void);
int ushield_signal_emit(const ushield_signal_t *signal);
int ushield_signal_recv(ushield_signal_t *signal);
int ushield_signal_info(ushield_signal_info_t *info);
int ushield_signal_flush(void);

#endif /* USHIELD_SIGNAL_H */
