#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_translator.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ushield_translation_unit_t units[USHIELD_TRANSLATION_MAX_UNITS];
static size_t unit_count;

static int translate_stub(uint32_t op, const uint8_t *in, size_t in_len, uint8_t *out,
                          size_t out_cap, size_t *out_len)
{
    (void)op;
    (void)in;
    (void)in_len;
    (void)out;
    (void)out_cap;
    if (out_len)
        *out_len = 0;
    return -ENOSYS;
}

int ushield_translator_register(const ushield_translation_unit_t *unit)
{
    if (!unit || !unit->name[0] || unit_count >= USHIELD_TRANSLATION_MAX_UNITS)
        return -EINVAL;
    if (ushield_translator_find(unit->name))
        return -EEXIST;
    units[unit_count++] = *unit;
    return 0;
}

const ushield_translation_unit_t *ushield_translator_find(const char *name)
{
    if (!name)
        return NULL;
    for (size_t i = 0; i < unit_count; i++)
        if (strcmp(units[i].name, name) == 0)
            return &units[i];
    return NULL;
}

const ushield_translation_unit_t *ushield_translator_for(const char *guest_os,
                                                         const char *host_os)
{
    if (!guest_os || !host_os)
        return NULL;
    for (size_t i = 0; i < unit_count; i++)
        if (strcmp(units[i].guest_os, guest_os) == 0 &&
            strcmp(units[i].host_os, host_os) == 0)
            return &units[i];
    return NULL;
}

int ushield_translator_sidecar_path(const char *box_path, const char *unit, const char *key,
                                    char *out, size_t out_cap)
{
    if (!box_path || !unit || !key || !out || out_cap == 0)
        return -EINVAL;
    if (snprintf(out, out_cap, "%s/internal/sidecars/%s/%s.sidecar", box_path, unit,
                 key) >= (int)out_cap)
        return -ENAMETOOLONG;
    return 0;
}

static void init_units(void)
{
    ushield_translation_unit_t u;

    memset(&u, 0, sizeof(u));
    snprintf(u.name, sizeof(u.name), "windows-linux");
    snprintf(u.guest_os, sizeof(u.guest_os), "windows");
    snprintf(u.host_os, sizeof(u.host_os), "linux");
    u.translate = translate_stub;
    ushield_translator_register(&u);

    memset(&u, 0, sizeof(u));
    snprintf(u.name, sizeof(u.name), "linux-windows");
    snprintf(u.guest_os, sizeof(u.guest_os), "linux");
    snprintf(u.host_os, sizeof(u.host_os), "windows");
    u.translate = translate_stub;
    ushield_translator_register(&u);
}

int main(int argc, char **argv)
{
    init_units();
    if (argc < 2 || strcmp(argv[1], "--list") == 0) {
        for (size_t i = 0; i < unit_count; i++)
            printf("%s %s->%s\n", units[i].name, units[i].guest_os, units[i].host_os);
        return 0;
    }
    if (strcmp(argv[1], "--find") == 0 && argc == 4) {
        const ushield_translation_unit_t *u = ushield_translator_for(argv[2], argv[3]);
        if (!u) {
            fprintf(stderr, "no translation unit for %s->%s\n", argv[2], argv[3]);
            return 1;
        }
        printf("%s\n", u->name);
        return 0;
    }
    if (strcmp(argv[1], "--sidecar") == 0 && argc == 5) {
        char out[4096];
        int rc = ushield_translator_sidecar_path(argv[2], argv[3], argv[4], out, sizeof(out));
        if (rc) {
            fprintf(stderr, "sidecar path: %s\n", strerror(-rc));
            return 1;
        }
        printf("%s\n", out);
        return 0;
    }
    fprintf(stderr, "usage: %s --list | --find <guest> <host> | --sidecar <box> <unit> <key>\n",
            argv[0]);
    return 2;
}
