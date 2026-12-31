#ifndef USHIELD_ARCH_H
#define USHIELD_ARCH_H

/*
 * Compile-time architecture selection. The core only sees core.h. The selected
 * adapter owns the native trap frame and the kprobe/exception bindings.
 */
#if defined(CONFIG_X86_64)
#include "arch/linux/x86_64.h"
#else
#error "ushield: no trap adapter for this architecture yet"
#endif

#endif /* USHIELD_ARCH_H */
