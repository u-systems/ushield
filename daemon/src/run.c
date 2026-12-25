/*
 * ushield-run - userspace container launcher for uShield.
 *
 * Builds a real container out of Linux namespaces (user, mount, pid, uts, ipc)
 * and runs a program inside it, then registers the process with ushield.ko so
 * the kernel policy/telemetry plane knows about it.
 *
 * Ring 0 enforcement (memory firewall, syscall gate) is not wired up yet, so
 * this is isolation-by-namespace: it virtualizes the kernel's *view* without
 * trapping syscalls on the fast path. Sharing (a host path into the container,
 * a container path out, or two containers together) is a bind mount or an fd,
 * never a syscall filter.
 *
 * Usage:
 *   ushield-run [--base empty|minimal|clone|host]
 *               [-b SRC:DST[:ro|rw]]   bind a host path in (repeatable)
 *               [-t PATH]              tmpfs at PATH (repeatable)
 *               [-k PATH]              mask PATH with a tmpfs (repeatable)
 *               [-e KEY=VAL]           set an environment variable (repeatable)
 *               [--net host|none]      share the host netns (default) or isolate
 *               -- PROGRAM [ARGS...]
 *
 * Needs unprivileged user namespaces (the default on this host); run as root to
 * use the host's uid without the user namespace.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_uapi.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define STACK_SIZE (1024 * 1024)

struct run_opts {
    uid_t uid;
    gid_t gid;
    int dev_fd;
    int bid;
    const char *base;
    const char *root;      /* host staging dir for the new root */
    int net_host;
    char **binds;
    int nbind;
    char **tmpfs;
    int ntmpfs;
    char **masks;
    int nmask;
    char **envs;
    int nenv;
    char **prog;           /* program + args (NULL terminated) */
};

static void die(const char *fmt, ...) {
    va_list ap;
    fputs("ushield-run: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

static void warnx(const char *what) {
    fprintf(stderr, "ushield-run: %s: %s\n", what, strerror(errno));
}

static void path_join(char *out, size_t cap, const char *root, const char *path) {
    snprintf(out, cap, "%s%s", root, path[0] == '/' ? path : "/");
    if (path[0] != '/')
        strncat(out, path, cap - strlen(out) - 1);
}

static void mkdir_p(const char *path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
                fprintf(stderr, "ushield-run: mkdir %s: %s\n", tmp, strerror(errno));
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        fprintf(stderr, "ushield-run: mkdir %s: %s\n", tmp, strerror(errno));
}

static void write_file(const char *path, const char *data) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return;
    ssize_t n = write(fd, data, strlen(data));
    (void)n;
    close(fd);
}

/* Bind-mount `src` at `dst` inside the new root, read-only unless ro == 0. */
static void bind_into(const char *root, const char *src, const char *dst, int ro) {
    char target[PATH_MAX];
    path_join(target, sizeof(target), root, dst);
    mkdir_p(target);

    /* Source must resolve inside the *host* tree (we have not chrooted yet). */
    char host_src[PATH_MAX];
    snprintf(host_src, sizeof(host_src), "%s", src);

    if (getenv("USHIELD_DEBUG")) {
        struct stat st;
        fprintf(stderr, "  bind %s -> %s (ro=%d) src=%s tgt=%s\n", host_src, target, ro,
                stat(host_src, &st) == 0 ? "ok" : strerror(errno),
                stat(target, &st) == 0 ? "ok" : strerror(errno));
    }
    if (mount(host_src, target, NULL, MS_BIND | MS_REC, NULL) != 0) {
        warnx(src);
        return;
    }
    if (ro) {
        /* A read-only remount is refused (EINVAL) for mounts owned by another
         * user namespace; keep the bind in that case rather than failing. */
        unsigned long flags = MS_BIND | MS_REMOUNT | MS_RDONLY;
        if (mount(NULL, target, NULL, flags, NULL) != 0 && errno != EINVAL && errno != EPERM)
            warnx("remount ro");
    }
}

static int child_main(void *arg) {
    struct run_opts *o = arg;
    char buf[128];

    /* 1. Map uid/gid 0 in the new user namespace to the caller. */
    write_file("/proc/self/setgroups", "deny");
    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)o->uid);
    write_file("/proc/self/uid_map", buf);
    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)o->gid);
    write_file("/proc/self/gid_map", buf);

    /* 2. Stop mount propagation out of this namespace. */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
        warnx("mount --make-private");

    /* 3. Lay down the new root. */
    if (getenv("USHIELD_DEBUG"))
        fprintf(stderr, "root=%s base=%s\n", o->root, o->base);
    mkdir_p(o->root);
    const char *dirs[] = {"/proc", "/dev", "/sys", "/tmp", "/etc", "/usr",
                          "/lib",  "/bin", "/sbin", NULL};
    for (int i = 0; dirs[i]; i++) {
        char p[PATH_MAX];
        path_join(p, sizeof(p), o->root, dirs[i]);
        if (mkdir(p, 0755) != 0 && errno != EEXIST)
            fprintf(stderr, "ushield-run: mkdir %s: %s\n", p, strerror(errno));
    }

    if (strcmp(o->base, "host") == 0) {
        bind_into(o->root, "/", "/", 0); /* 1:1 host mirror, reachable */
    } else if (strcmp(o->base, "clone") == 0) {
        bind_into(o->root, "/", "/", 1); /* mediated 1:1 mirror, read-only */
    } else if (strcmp(o->base, "minimal") == 0) {
        const char *ro[] = {"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", NULL};
        for (int i = 0; ro[i]; i++)
            bind_into(o->root, ro[i], ro[i], 1);
    }
    /* EMPTY binds nothing; every base still needs /dev and /proc below. */
    /* Every base still needs /dev and /proc. */
    bind_into(o->root, "/dev", "/dev", 1);
    {
        char proc[PATH_MAX];
        path_join(proc, sizeof(proc), o->root, "/proc");
        if (mount("proc", proc, "proc", 0, NULL) != 0)
            warnx("mount proc");
    }

    /* 4. Apply delta mounts (bind / tmpfs / mask), in order. */
    for (int i = 0; i < o->nbind; i++) {
        char spec[PATH_MAX * 2];
        snprintf(spec, sizeof(spec), "%s", o->binds[i]);
        int ro = 1;
        char *colon = strrchr(spec, ':');
        if (colon && (strcmp(colon, ":ro") == 0 || strcmp(colon, ":rw") == 0)) {
            ro = strcmp(colon, ":ro") == 0;
            *colon = '\0';
            colon = strrchr(spec, ':');
        }
        if (!colon)
            die("bad bind '%s' (want SRC:DST[:ro|rw])", o->binds[i]);
        *colon = '\0';
        bind_into(o->root, spec, colon + 1, ro);
    }
    for (int i = 0; i < o->ntmpfs; i++) {
        char dst[PATH_MAX];
        path_join(dst, sizeof(dst), o->root, o->tmpfs[i]);
        mkdir_p(dst);
        mount("tmpfs", dst, "tmpfs", 0, "mode=0755");
    }
    for (int i = 0; i < o->nmask; i++) {
        char dst[PATH_MAX];
        path_join(dst, sizeof(dst), o->root, o->masks[i]);
        mkdir_p(dst);
        mount("tmpfs", dst, "tmpfs", 0, "mode=0000"); /* hide the path */
    }

    /* 5. Enter the new root. */
    if (chdir(o->root) != 0 || chroot(".") != 0 || chdir("/") != 0)
        die("chroot into the container root failed");

    /* 6. Environment. */
    for (int i = 0; i < o->nenv; i++)
        putenv(o->envs[i]);

    /* 7. Register the process with ushield.ko (fd was opened before fork, so it
     *    survives the namespace change). */
    if (o->dev_fd >= 0 && o->bid >= 0) {
        ushield_seal_request_t req = {0};
        req.box = (uint32_t)o->bid;
        req.pid = 0; /* the calling task */
        snprintf(req.binary_path, sizeof(req.binary_path), "%s", o->prog[0]);
        ioctl(o->dev_fd, USHIELD_IOC_SEAL, &req);
    }

    /* 8. Run the program. */
    execvp(o->prog[0], o->prog);
    fprintf(stderr, "ushield-run: exec %s: %s\n", o->prog[0], strerror(errno));
    _exit(127);
}

static void usage(void) {
    fputs("usage: ushield-run [--base empty|minimal|clone|host] [-b SRC:DST[:ro|rw]] "
          "[-t PATH] [-k PATH] [-e K=V] [--net host|none] -- PROGRAM [ARGS...]\n",
          stderr);
    exit(2);
}

int main(int argc, char **argv) {
    struct run_opts o = {.dev_fd = -1, .bid = -1, .base = "minimal", .net_host = 1,
                         .uid = getuid(), .gid = getgid()};
    o.binds = calloc(argc, sizeof(char *));
    o.tmpfs = calloc(argc, sizeof(char *));
    o.masks = calloc(argc, sizeof(char *));
    o.envs = calloc(argc, sizeof(char *));

    int i = 1;
    for (; i < argc; i++) {
        if (strcmp(argv[i], "--base") == 0 && i + 1 < argc)
            o.base = argv[++i];
        else if (strcmp(argv[i], "-b") == 0 && i + 1 < argc)
            o.binds[o.nbind++] = argv[++i];
        else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc)
            o.tmpfs[o.ntmpfs++] = argv[++i];
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
            o.masks[o.nmask++] = argv[++i];
        else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc)
            o.envs[o.nenv++] = argv[++i];
        else if (strcmp(argv[i], "--net") == 0 && i + 1 < argc)
            o.net_host = strcmp(argv[++i], "host") == 0;
        else if (strcmp(argv[i], "--") == 0) {
            i++;
            break;
        } else
            usage();
    }
    if (i >= argc)
        usage();
    o.prog = &argv[i];

    /* Create the container in the kernel (optional: it may be unloaded). */
    o.dev_fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (o.dev_fd >= 0) {
        ushield_box_spec_t spec = {.permissions = USHIELD_PERM_ADMIN};
        if (strcmp(o.base, "empty") == 0)
            spec.base_template = USHIELD_BASE_EMPTY;
        else if (strcmp(o.base, "clone") == 0)
            spec.base_template = USHIELD_BASE_CLONE;
        else if (strcmp(o.base, "host") == 0)
            spec.base_template = USHIELD_BASE_HOST;
        else
            spec.base_template = USHIELD_BASE_MINIMAL;
        o.bid = (int)ioctl(o.dev_fd, USHIELD_IOC_BOX_BUILD, &spec);
        if (o.bid < 0) {
            warnx("BOX_BUILD");
            o.bid = -1;
        }
    }

    char tmpl[] = "/tmp/ushield-root-XXXXXX";
    o.root = mkdtemp(tmpl);
    if (!o.root)
        die("mkdtemp failed");

    int flags = CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC;
    if (geteuid() != 0)
        flags |= CLONE_NEWUSER; /* map root inside; only unprivileged needs it */
    if (!o.net_host)
        flags |= CLONE_NEWNET;

    char *stack = malloc(STACK_SIZE);
    if (!stack)
        die("malloc stack failed");
    pid_t pid = clone(child_main, stack + STACK_SIZE, flags | SIGCHLD, &o);
    if (pid < 0)
        die("clone failed (user namespaces enabled?): %s", strerror(errno));

    int status = 0;
    waitpid(pid, &status, 0);

    /* Tear down the staging root and the kernel container. */
    char cmd[PATH_MAX + 32];
    snprintf(cmd, sizeof(cmd), "umount -R %s 2>/dev/null; rmdir %s 2>/dev/null", o.root, o.root);
    if (system(cmd) != 0) { /* best effort */ }
    if (o.dev_fd >= 0) {
        if (o.bid >= 0)
            ioctl(o.dev_fd, USHIELD_IOC_BOX_DESTROY, &o.bid);
        close(o.dev_fd);
    }
    free(stack);

    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 128 + WTERMSIG(status);
}
