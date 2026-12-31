/*
 * ushield-run - userspace box launcher for µShield.
 *
 * Builds a real container out of Linux namespaces (user, mount, pid, uts, ipc)
 * and runs a program inside it, then registers the process with ushield.ko so
 * the kernel policy/telemetry plane knows about it.
 *
 * The environment is a fold of delta layers over an empty base. `--base` picks
 * a named preset (ordinary layer arrays), and every `-b/-t/-k/-e` appends one
 * operation to a command line layer. Both are run through ushield_apply().
 *
 * Ring 0 enforcement (memory firewall, syscall gate) is not wired up yet, so
 * this is isolation-by-namespace: it virtualizes the kernel's *view* without
 * trapping syscalls on the fast path. Sharing (a host path into the box, a box
 * path out, or two boxes together) is a bind mount or an fd, never a syscall
 * filter.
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
#include <ushield_layer.h>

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
    ushield_preset_t preset;
    ushield_delta_layer_t cli; /* one op per -b/-t/-k/-e */
    const char *root;          /* host staging dir for the new root */
    int net_host;
    char **prog; /* program + args (NULL terminated) */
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
    ssize_t n;
    if (fd < 0)
        return;
    n = write(fd, data, strlen(data));
    (void)n;
    close(fd);
}

static void cli_put(struct run_opts *o, const ushield_delta_op_t *op) {
    if (ushield_layer_put(&o->cli, op) != 0)
        die("too many delta operations");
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

/* Materialize one view's mounts inside the staging root. */
static void mount_view(const char *root, const ushield_view_t *view) {
    for (uint32_t i = 0; i < view->mount_count; i++) {
        const ushield_view_mount_t *m = &view->mounts[i];
        char dst[PATH_MAX];
        if (!m->present)
            continue;
        if (m->flags & USHIELD_OPF_TMPFS) {
            path_join(dst, sizeof(dst), root, m->target);
            mkdir_p(dst);
            mount("tmpfs", dst, "tmpfs", 0, "mode=0755");
        } else if (m->flags & USHIELD_OPF_MASK) {
            path_join(dst, sizeof(dst), root, m->target);
            mkdir_p(dst);
            mount("tmpfs", dst, "tmpfs", 0, "mode=0000"); /* hide the path */
        } else {
            bind_into(root, m->source, m->target, !(m->flags & USHIELD_OPF_RW));
        }
    }
}

static int child_main(void *arg) {
    struct run_opts *o = arg;
    char buf[128];
    const ushield_delta_layer_t *preset;
    size_t preset_count = 0;
    ushield_view_t *view;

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
        fprintf(stderr, "root=%s preset=%d\n", o->root, (int)o->preset);
    mkdir_p(o->root);
    const char *dirs[] = {"/proc", "/dev", "/sys", "/tmp", "/etc", "/usr",
                          "/lib",  "/bin", "/sbin", NULL};
    for (int i = 0; dirs[i]; i++) {
        char p[PATH_MAX];
        path_join(p, sizeof(p), o->root, dirs[i]);
        if (mkdir(p, 0755) != 0 && errno != EEXIST)
            fprintf(stderr, "ushield-run: mkdir %s: %s\n", p, strerror(errno));
    }

    /* 4. Preset layers (empty base + preset). */
    view = calloc(1, sizeof(*view));
    if (!view)
        die("calloc view failed");
    preset = ushield_preset_layers(o->preset, &preset_count);
    if (ushield_apply(view, preset, preset_count) != 0)
        die("preset apply failed");
    mount_view(o->root, view);

    /* Every base still needs /dev and /proc, regardless of preset. */
    bind_into(o->root, "/dev", "/dev", 1);
    {
        char proc[PATH_MAX];
        path_join(proc, sizeof(proc), o->root, "/proc");
        if (mount("proc", proc, "proc", 0, NULL) != 0)
            warnx("mount proc");
    }

    /* 5. Command line layer, applied on top and in order. */
    memset(view, 0, sizeof(*view));
    if (ushield_apply(view, &o->cli, 1) != 0)
        die("cli apply failed");
    mount_view(o->root, view);

    /* 6. Enter the new root. */
    if (chdir(o->root) != 0 || chroot(".") != 0 || chdir("/") != 0)
        die("chroot into the box root failed");

    /* 7. Environment from the command line layer. */
    for (uint32_t i = 0; i < view->env_count; i++) {
        const ushield_view_env_t *e = &view->envs[i];
        size_t n;
        char *kv;
        if (!e->present)
            continue;
        n = strlen(e->key) + strlen(e->value) + 2;
        kv = malloc(n);
        if (!kv)
            die("malloc env failed");
        snprintf(kv, n, "%s=%s", e->key, e->value);
        putenv(kv);
    }

    /* 8. Register the process with ushield.ko (fd was opened before fork, so it
     *    survives the namespace change). */
    if (o->dev_fd >= 0 && o->bid >= 0) {
        ushield_seal_request_t req = {0};
        req.box = (uint32_t)o->bid;
        req.pid = 0; /* the calling task */
        snprintf(req.binary_path, sizeof(req.binary_path), "%s", o->prog[0]);
        ioctl(o->dev_fd, USHIELD_IOC_SEAL, &req);
    }

    /* 9. Run the program. */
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

static ushield_preset_t parse_preset(const char *name) {
    if (strcmp(name, "empty") == 0)
        return USHIELD_PRESET_EMPTY;
    if (strcmp(name, "clone") == 0)
        return USHIELD_PRESET_CLONE;
    if (strcmp(name, "host") == 0)
        return USHIELD_PRESET_HOST;
    return USHIELD_PRESET_MINIMAL;
}

static void add_bind(struct run_opts *o, char *spec) {
    int ro = 1;
    char *colon;
    ushield_delta_op_t op;
    char buf[PATH_MAX * 2];

    snprintf(buf, sizeof(buf), "%s", spec);
    colon = strrchr(buf, ':');
    if (colon && (strcmp(colon, ":ro") == 0 || strcmp(colon, ":rw") == 0)) {
        ro = strcmp(colon, ":ro") == 0;
        *colon = '\0';
        colon = strrchr(buf, ':');
    }
    if (!colon)
        die("bad bind '%s' (want SRC:DST[:ro|rw])", spec);
    *colon = '\0';
    if (ushield_op_mount_add(&op, ro ? USHIELD_OPF_RO : USHIELD_OPF_RW, buf, colon + 1) != 0)
        die("bad bind '%s'", spec);
    cli_put(o, &op);
}

static void add_tmpfs(struct run_opts *o, const char *path, uint32_t flags) {
    ushield_delta_op_t op;
    if (ushield_op_mount_add(&op, flags, NULL, path) != 0)
        die("bad mount '%s'", path);
    cli_put(o, &op);
}

static void add_env(struct run_opts *o, char *spec) {
    ushield_delta_op_t op;
    char *eq = strchr(spec, '=');
    if (!eq)
        die("bad environment '%s' (want KEY=VAL)", spec);
    *eq = '\0';
    if (ushield_op_env_add(&op, spec, eq + 1) != 0)
        die("bad environment '%s'", spec);
    cli_put(o, &op);
}

int main(int argc, char **argv) {
    struct run_opts o = {.dev_fd = -1,
                         .bid = -1,
                         .preset = USHIELD_PRESET_MINIMAL,
                         .net_host = 1,
                         .uid = getuid(),
                         .gid = getgid()};
    int i = 1;

    for (; i < argc; i++) {
        if (strcmp(argv[i], "--base") == 0 && i + 1 < argc)
            o.preset = parse_preset(argv[++i]);
        else if (strcmp(argv[i], "-b") == 0 && i + 1 < argc)
            add_bind(&o, argv[++i]);
        else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc)
            add_tmpfs(&o, argv[++i], USHIELD_OPF_TMPFS);
        else if (strcmp(argv[i], "-k") == 0 && i + 1 < argc)
            add_tmpfs(&o, argv[++i], USHIELD_OPF_MASK);
        else if (strcmp(argv[i], "-e") == 0 && i + 1 < argc)
            add_env(&o, argv[++i]);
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

    /* Create the box in the kernel (optional: it may be unloaded). */
    o.dev_fd = open("/dev/" USHIELD_DEVICE_NAME, O_RDWR);
    if (o.dev_fd >= 0) {
        ushield_box_spec_t spec = {.permissions = USHIELD_PERM_ADMIN};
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

    /* Tear down the staging root and the kernel box. */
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
