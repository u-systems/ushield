/*
 * layer.c - the µShield layer runtime.
 *
 * Folds delta layers onto an empty base and materializes the resulting view.
 * This is deliberately the only fold in the system: one layer type, one
 * operation shape, one entry point. A layer can add, subtract or mutate, so the
 * result is not append-only; it is just "the base seen by the next layer".
 */
#include <ushield_layer.h>

#include <errno.h>
#include <stdbool.h>
#include <string.h>

/* ---- small bounded string helpers --------------------------------------- */

static int str_copy(char *dst, size_t cap, const char *src) {
    size_t n;

    if (!src)
        return -EINVAL;
    n = strlen(src);
    if (n >= cap)
        return -EINVAL;
    memcpy(dst, src, n + 1);
    return 0;
}

static void operand_str(ushield_operand_t *o, const char *s) {
    size_t n = strlen(s);

    if (n >= sizeof(o->str))
        n = sizeof(o->str) - 1;
    memcpy(o->str, s, n);
    o->str[n] = '\0';
    o->kind = USHIELD_OPERAND_STR;
    o->len = (uint32_t)n;
    o->num = 0;
}

/* ---- operation and layer builders --------------------------------------- */

void ushield_op_reset(ushield_delta_op_t *op) {
    if (op)
        memset(op, 0, sizeof(*op));
}

static void op_init(ushield_delta_op_t *op, uint32_t verb, uint32_t resource, uint32_t flags) {
    ushield_op_reset(op);
    op->op = verb;
    op->resource = resource;
    op->flags = flags;
}

int ushield_op_mount_add(ushield_delta_op_t *op, uint32_t flags, const char *source,
                         const char *target) {
    bool needs_source = (flags & (USHIELD_OPF_TMPFS | USHIELD_OPF_MASK)) == 0;

    if (!op || !target || target[0] == '\0')
        return -EINVAL;
    if (needs_source && (!source || source[0] == '\0'))
        return -EINVAL;
    op_init(op, USHIELD_OP_ADD, USHIELD_RES_MOUNT, flags);
    operand_str(&op->operands[0], source ? source : "");
    operand_str(&op->operands[1], target);
    op->operand_count = 2;
    return 0;
}

int ushield_op_mount_sub(ushield_delta_op_t *op, const char *target) {
    if (!op || !target || target[0] == '\0')
        return -EINVAL;
    op_init(op, USHIELD_OP_SUB, USHIELD_RES_MOUNT, USHIELD_OPF_NONE);
    operand_str(&op->operands[0], target);
    op->operand_count = 1;
    return 0;
}

int ushield_op_mount_mut(ushield_delta_op_t *op, uint32_t flags, const char *target,
                         const char *source) {
    if (!op || !target || !source || target[0] == '\0' || source[0] == '\0')
        return -EINVAL;
    op_init(op, USHIELD_OP_MUT, USHIELD_RES_MOUNT, flags);
    operand_str(&op->operands[0], target);
    operand_str(&op->operands[1], source);
    op->operand_count = 2;
    return 0;
}

int ushield_op_env_add(ushield_delta_op_t *op, const char *key, const char *value) {
    if (!op || !key || !value || key[0] == '\0')
        return -EINVAL;
    op_init(op, USHIELD_OP_ADD, USHIELD_RES_ENV, USHIELD_OPF_NONE);
    operand_str(&op->operands[0], key);
    operand_str(&op->operands[1], value);
    op->operand_count = 2;
    return 0;
}

int ushield_op_env_sub(ushield_delta_op_t *op, const char *key) {
    if (!op || !key || key[0] == '\0')
        return -EINVAL;
    op_init(op, USHIELD_OP_SUB, USHIELD_RES_ENV, USHIELD_OPF_NONE);
    operand_str(&op->operands[0], key);
    op->operand_count = 1;
    return 0;
}

int ushield_op_env_mut(ushield_delta_op_t *op, const char *old_key, const char *new_key) {
    if (!op || !old_key || !new_key || old_key[0] == '\0' || new_key[0] == '\0')
        return -EINVAL;
    op_init(op, USHIELD_OP_MUT, USHIELD_RES_ENV, USHIELD_OPF_NONE);
    operand_str(&op->operands[0], old_key);
    operand_str(&op->operands[1], new_key);
    op->operand_count = 2;
    return 0;
}

int ushield_layer_put(ushield_delta_layer_t *layer, const ushield_delta_op_t *op) {
    if (!layer || !op)
        return -EINVAL;
    if (layer->op_count >= USHIELD_MAX_LAYER_OPS)
        return -EINVAL;
    layer->ops[layer->op_count++] = *op;
    return 0;
}

/* ---- view: mounts -------------------------------------------------------- */

static ushield_view_mount_t *mount_find(ushield_view_t *v, const char *target) {
    for (uint32_t i = 0; i < v->mount_count; i++) {
        if (v->mounts[i].present && strcmp(v->mounts[i].target, target) == 0)
            return &v->mounts[i];
    }
    return NULL;
}

static int mount_upsert(ushield_view_t *v, const char *source, const char *target,
                        uint32_t flags) {
    ushield_view_mount_t *m = mount_find(v, target);

    if (!m) {
        if (v->mount_count >= USHIELD_VIEW_MAX_MOUNTS)
            return -EINVAL;
        m = &v->mounts[v->mount_count++];
    }
    if (str_copy(m->source, sizeof(m->source), source) ||
        str_copy(m->target, sizeof(m->target), target))
        return -EINVAL;
    m->flags = flags;
    m->present = 1;
    return 0;
}

static int mount_del(ushield_view_t *v, const char *target) {
    for (uint32_t i = 0; i < v->mount_count; i++) {
        if (v->mounts[i].present && strcmp(v->mounts[i].target, target) == 0) {
            v->mounts[i] = v->mounts[v->mount_count - 1];
            memset(&v->mounts[v->mount_count - 1], 0, sizeof(v->mounts[0]));
            v->mount_count--;
            return 0;
        }
    }
    return 0; /* subtracting something absent is a no-op */
}

static int mount_mut(ushield_view_t *v, const char *target, const char *source, uint32_t flags) {
    ushield_view_mount_t *m = mount_find(v, target);

    if (!m)
        return mount_upsert(v, source, target, flags);
    if (str_copy(m->source, sizeof(m->source), source))
        return -EINVAL;
    m->flags = flags;
    return 0;
}

/* ---- view: environment --------------------------------------------------- */

static ushield_view_env_t *env_find(ushield_view_t *v, const char *key) {
    for (uint32_t i = 0; i < v->env_count; i++) {
        if (v->envs[i].present && strcmp(v->envs[i].key, key) == 0)
            return &v->envs[i];
    }
    return NULL;
}

static int env_upsert(ushield_view_t *v, const char *key, const char *value, uint32_t flags) {
    ushield_view_env_t *e = env_find(v, key);

    if (!e) {
        if (v->env_count >= USHIELD_VIEW_MAX_ENVS)
            return -EINVAL;
        e = &v->envs[v->env_count++];
    }
    if (str_copy(e->key, sizeof(e->key), key) || str_copy(e->value, sizeof(e->value), value))
        return -EINVAL;
    e->flags = flags;
    e->present = 1;
    return 0;
}

static int env_del(ushield_view_t *v, const char *key) {
    for (uint32_t i = 0; i < v->env_count; i++) {
        if (v->envs[i].present && strcmp(v->envs[i].key, key) == 0) {
            v->envs[i] = v->envs[v->env_count - 1];
            memset(&v->envs[v->env_count - 1], 0, sizeof(v->envs[0]));
            v->env_count--;
            return 0;
        }
    }
    return 0;
}

static int env_mut(ushield_view_t *v, const char *old_key, const char *new_key) {
    ushield_view_env_t *e = env_find(v, old_key);

    if (!e)
        return -EINVAL;
    if (str_copy(e->key, sizeof(e->key), new_key))
        return -EINVAL;
    return 0;
}

/* ---- fold ---------------------------------------------------------------- */

static int apply_op(ushield_view_t *view, const ushield_delta_op_t *op) {
    if (op->operand_count > USHIELD_MAX_OPERANDS)
        return -EINVAL;
    if (op->resource == USHIELD_RES_MOUNT) {
        switch (op->op) {
        case USHIELD_OP_ADD:
            if (op->operand_count < 2)
                return -EINVAL;
            return mount_upsert(view, op->operands[0].str, op->operands[1].str, op->flags);
        case USHIELD_OP_SUB:
            if (op->operand_count < 1)
                return -EINVAL;
            return mount_del(view, op->operands[0].str);
        case USHIELD_OP_MUT:
            if (op->operand_count < 2)
                return -EINVAL;
            return mount_mut(view, op->operands[0].str, op->operands[1].str, op->flags);
        default:
            return -EINVAL;
        }
    }
    if (op->resource == USHIELD_RES_ENV) {
        switch (op->op) {
        case USHIELD_OP_ADD:
            if (op->operand_count < 2)
                return -EINVAL;
            return env_upsert(view, op->operands[0].str, op->operands[1].str, op->flags);
        case USHIELD_OP_SUB:
            if (op->operand_count < 1)
                return -EINVAL;
            return env_del(view, op->operands[0].str);
        case USHIELD_OP_MUT:
            if (op->operand_count < 2)
                return -EINVAL;
            return env_mut(view, op->operands[0].str, op->operands[1].str);
        default:
            return -EINVAL;
        }
    }
    return 0; /* resources this runtime does not materialize are inert */
}

int ushield_apply(ushield_view_t *view, const ushield_delta_layer_t *layers, size_t count) {
    if (!view || (count && !layers))
        return -EINVAL;

    for (size_t li = 0; li < count; li++) {
        const ushield_delta_layer_t *layer = &layers[li];
        if (layer->op_count > USHIELD_MAX_LAYER_OPS)
            return -EINVAL;
        for (uint32_t oi = 0; oi < layer->op_count; oi++) {
            int rc = apply_op(view, &layer->ops[oi]);
            if (rc)
                return rc;
        }
    }
    return 0;
}

/* ---- presets ------------------------------------------------------------- */

static ushield_delta_layer_t g_preset_minimal;
static ushield_delta_layer_t g_preset_clone;
static ushield_delta_layer_t g_preset_host;
static int g_presets_ready;

static void preset_mount(ushield_delta_layer_t *layer, uint32_t flags, const char *path) {
    ushield_delta_op_t op;

    if (ushield_op_mount_add(&op, flags, path, path) == 0)
        ushield_layer_put(layer, &op);
}

static void build_presets(void) {
    static const char *const minimal[] = {"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", NULL};

    if (g_presets_ready)
        return;
    for (int i = 0; minimal[i]; i++)
        preset_mount(&g_preset_minimal, USHIELD_OPF_RO, minimal[i]);
    preset_mount(&g_preset_clone, USHIELD_OPF_RO, "/");
    preset_mount(&g_preset_host, USHIELD_OPF_RW, "/");
    g_presets_ready = 1;
}

const ushield_delta_layer_t *ushield_preset_layers(ushield_preset_t preset, size_t *count) {
    build_presets();
    if (count)
        *count = 1;
    switch (preset) {
    case USHIELD_PRESET_MINIMAL:
        return &g_preset_minimal;
    case USHIELD_PRESET_CLONE:
        return &g_preset_clone;
    case USHIELD_PRESET_HOST:
        return &g_preset_host;
    case USHIELD_PRESET_EMPTY:
    default:
        if (count)
            *count = 0;
        return NULL;
    }
}
