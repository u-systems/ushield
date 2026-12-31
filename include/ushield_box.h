#ifndef USHIELD_BOX_H
#define USHIELD_BOX_H

#include <stdint.h>
#include <stddef.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define USHIELD_BOX_FORMAT 1u
#define USHIELD_BOX_NAME_MAX 128
#define USHIELD_BOX_OS_MAX 32

typedef struct ushield_box {
    char path[PATH_MAX];
    char name[USHIELD_BOX_NAME_MAX];
    char guest_os[USHIELD_BOX_OS_MAX];
    char host_os[USHIELD_BOX_OS_MAX];
    uint32_t format;
    uint64_t created_ns;
} ushield_box_t;

int ushield_box_init(const char *path, const char *name);
int ushield_box_parse(const char *path, ushield_box_t *box);
int ushield_box_validate(const char *path, ushield_box_t *box);
int ushield_box_snapshot(const char *path, const char *name, const char *kind);

#endif /* USHIELD_BOX_H */
