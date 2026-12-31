#ifndef USHIELD_TRANSLATOR_H
#define USHIELD_TRANSLATOR_H

#include <stddef.h>
#include <stdint.h>

#define USHIELD_TRANSLATION_MAX_UNITS 16
#define USHIELD_TRANSLATION_NAME_MAX 32
#define USHIELD_TRANSLATION_OS_MAX 16

typedef int (*ushield_translate_fn)(uint32_t op, const uint8_t *in, size_t in_len,
                                    uint8_t *out, size_t out_cap, size_t *out_len);

typedef struct ushield_translation_unit {
    char name[USHIELD_TRANSLATION_NAME_MAX];
    char guest_os[USHIELD_TRANSLATION_OS_MAX];
    char host_os[USHIELD_TRANSLATION_OS_MAX];
    ushield_translate_fn translate;
} ushield_translation_unit_t;

int ushield_translator_register(const ushield_translation_unit_t *unit);
const ushield_translation_unit_t *ushield_translator_find(const char *name);
const ushield_translation_unit_t *ushield_translator_for(const char *guest_os,
                                                         const char *host_os);
int ushield_translator_sidecar_path(const char *box_path, const char *unit,
                                    const char *key, char *out, size_t out_cap);

#endif /* USHIELD_TRANSLATOR_H */
