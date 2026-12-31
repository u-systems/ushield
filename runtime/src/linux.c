#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_runtime.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int linux_map_pages(void **addr, size_t len, int prot)
{
    void *p;
    if (!addr || len == 0)
        return -EINVAL;
    p = mmap(NULL, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return -errno;
    *addr = p;
    return 0;
}

static int linux_protect_pages(void *addr, size_t len, int prot)
{
    if (!addr || len == 0)
        return -EINVAL;
    return mprotect(addr, len, prot) == 0 ? 0 : -errno;
}

static int linux_unmap_pages(void *addr, size_t len)
{
    if (!addr || len == 0)
        return -EINVAL;
    return munmap(addr, len) == 0 ? 0 : -errno;
}

static int linux_save_context(void *dst, size_t len)
{
    (void)dst;
    (void)len;
    return -ENOSYS;
}

static int linux_restore_context(const void *src, size_t len)
{
    (void)src;
    (void)len;
    return -ENOSYS;
}

static int linux_deliver_trap(int kind, void *frame)
{
    (void)kind;
    (void)frame;
    return -ENOSYS;
}

static const ushield_runtime_ops_t linux_ops = {
    .name = "linux",
    .map_pages = linux_map_pages,
    .protect_pages = linux_protect_pages,
    .unmap_pages = linux_unmap_pages,
    .save_context = linux_save_context,
    .restore_context = linux_restore_context,
    .deliver_trap = linux_deliver_trap,
};

const ushield_runtime_ops_t *ushield_runtime_linux(void)
{
    return &linux_ops;
}

int main(void)
{
    const ushield_runtime_ops_t *ops = ushield_runtime_linux();
    printf("runtime=%s map=%s protect=%s unmap=%s context=%s trap=%s\n",
           ops->name, ops->map_pages ? "yes" : "no", ops->protect_pages ? "yes" : "no",
           ops->unmap_pages ? "yes" : "no", ops->save_context ? "base" : "no",
           ops->deliver_trap ? "base" : "no");
    return 0;
}
