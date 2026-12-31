#ifndef USHIELD_RUNTIME_H
#define USHIELD_RUNTIME_H

#include <stddef.h>

typedef struct ushield_runtime_ops {
    const char *name;
    int (*map_pages)(void **addr, size_t len, int prot);
    int (*protect_pages)(void *addr, size_t len, int prot);
    int (*unmap_pages)(void *addr, size_t len);
    int (*save_context)(void *dst, size_t len);
    int (*restore_context)(const void *src, size_t len);
    int (*deliver_trap)(int kind, void *frame);
} ushield_runtime_ops_t;

const ushield_runtime_ops_t *ushield_runtime_linux(void);

#endif /* USHIELD_RUNTIME_H */
