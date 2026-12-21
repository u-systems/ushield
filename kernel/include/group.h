#ifndef USHIELD_GROUP_H
#define USHIELD_GROUP_H

#include "internals.h"
#include "privilege.h"

/*
 * Named principal groups.
 *
 * A group is a reusable set of "who", used by sharing and policy so an operator
 * writes "grant to team-a" once instead of listing principals everywhere. Any
 * principal may create a group; only its creator (owner) or the supervisor may
 * edit or delete it.
 */
int ushield_group_add(const ushield_group_t *group);
int ushield_group_del(const char *name);

/* Security: these only ever test the *current* task (no caller-supplied
 * identity), so they cannot be spoofed. `matches_pid` additionally tests a
 * host pid's uid/gid/pid membership, used when one process acts on another. */
bool ushield_group_matches_current(const char *name);
bool ushield_group_matches_pid(const char *name, pid_t pid);

#endif /* USHIELD_GROUP_H */
