#ifndef USHIELD_CALLBACK_H
#define USHIELD_CALLBACK_H

#include "../../include/ushield_uapi.h"
#include <linux/types.h>

int ushield_callback_init(void);
void ushield_callback_exit(void);
int ushield_callback_register(ushield_callback_record_t *record);
int ushield_callback_agent_set(const ushield_callback_agent_t *agent);
int ushield_callback_launch(const ushield_callback_launch_t *launch);
int ushield_callback_query(ushield_callback_record_t *record);
int ushield_callback_revoke(uint64_t callback_id);
int ushield_callback_stop(uint64_t callback_id);

#endif /* USHIELD_CALLBACK_H */
