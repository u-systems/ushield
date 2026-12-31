#ifndef USHIELD_ARCH_LINUX_X86_64_H
#define USHIELD_ARCH_LINUX_X86_64_H

#include <linux/types.h>

int ushield_arch_init(bool traps);
void ushield_arch_exit(void);
const char *ushield_arch_name(void);
int ushield_arch_page_protect(int32_t pid, uint64_t start, uint64_t addr, uint64_t len,
                              uint32_t flags);

#endif /* USHIELD_ARCH_LINUX_X86_64_H */
