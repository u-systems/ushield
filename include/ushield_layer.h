#ifndef USHIELD_LAYER_H
#define USHIELD_LAYER_H

/*
 * µShield layer runtime (userspace).
 *
 * The ABI in ushield_uapi.h defines the data: a delta layer is an ordered list
 * of operations, and every operation is a verb (add / sub / mut), a resource,
 * and up to USHIELD_MAX_OPERANDS operands. This header turns that data into a
 * running environment.
 *
 * A box always starts from an empty universe (only the process itself), so a
 * materialized environment is just the fold of its layers over nothing:
 *
 *     view = EMPTY;  view = apply(view, layer_1);  ...
 *
 * `ushield_apply` is the only fold entry point. It takes a layer array and a
 * count, so both a single layer and a list go through it unchanged: a lone
 * layer is simply a one element array.
 */

#include <stddef.h>
#include <stdint.h>

#include "ushield_uapi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define USHIELD_VIEW_MAX_MOUNTS 64
#define USHIELD_VIEW_MAX_ENVS 64

typedef struct ushield_view_mount {
    char source[USHIELD_MAX_PATH];
    char target[USHIELD_MAX_PATH];
    uint32_t flags; /* USHIELD_OPF_* */
    uint32_t present;
} ushield_view_mount_t;

typedef struct ushield_view_env {
    char key[USHIELD_NAME_MAX];
    char value[USHIELD_MAX_PATH];
    uint32_t flags; /* USHIELD_OPF_* */
    uint32_t present;
} ushield_view_env_t;

typedef struct ushield_view {
    uint32_t mount_count;
    uint32_t env_count;
    uint32_t flags;
    uint32_t reserved;
    ushield_view_mount_t mounts[USHIELD_VIEW_MAX_MOUNTS];
    ushield_view_env_t envs[USHIELD_VIEW_MAX_ENVS];
} ushield_view_t;

/*
 * Fold `count` layers onto `view`, in order. Layers may add, subtract or
 * mutate; later operations see the result of earlier ones. Returns 0, or
 * -EINVAL on a malformed layer or a full view.
 */
int ushield_apply(ushield_view_t *view, const ushield_delta_layer_t *layers, size_t count);

/*
 * Presets. These are ordinary delta layers over the empty base, not a kernel
 * concept: EMPTY shares nothing, MINIMAL exposes the runtime needed by a
 * dynamically linked program, CLONE is a read-only 1:1 host mirror and HOST is
 * a writable 1:1 host mirror.
 */
typedef enum ushield_preset {
    USHIELD_PRESET_EMPTY = 0,
    USHIELD_PRESET_MINIMAL = 1,
    USHIELD_PRESET_CLONE = 2,
    USHIELD_PRESET_HOST = 3,
} ushield_preset_t;

/* Layers for a preset, or NULL / 0 for EMPTY. */
const ushield_delta_layer_t *ushield_preset_layers(ushield_preset_t preset, size_t *count);

/*
 * Operation builders. They keep operand bookkeeping out of call sites; the
 * resulting ushield_delta_op_t is plain ABI data and can be pushed onto a
 * layer with ushield_layer_put.
 */
void ushield_op_reset(ushield_delta_op_t *op);
int ushield_op_mount_add(ushield_delta_op_t *op, uint32_t flags, const char *source,
                         const char *target);
int ushield_op_mount_sub(ushield_delta_op_t *op, const char *target);
int ushield_op_mount_mut(ushield_delta_op_t *op, uint32_t flags, const char *target,
                         const char *source);
int ushield_op_env_add(ushield_delta_op_t *op, const char *key, const char *value);
int ushield_op_env_sub(ushield_delta_op_t *op, const char *key);
int ushield_op_env_mut(ushield_delta_op_t *op, const char *old_key, const char *new_key);
int ushield_layer_put(ushield_delta_layer_t *layer, const ushield_delta_op_t *op);

#ifdef __cplusplus
}
#endif

#endif /* USHIELD_LAYER_H */
