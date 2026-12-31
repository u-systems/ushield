#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ushield_box.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int mkdir_p(const char *path)
{
    if (mkdir(path, 0755) == 0)
        return 0;
    if (errno != EEXIST)
        return -errno;
    struct stat st;
    if (stat(path, &st) < 0)
        return -errno;
    return S_ISDIR(st.st_mode) ? 0 : -ENOTDIR;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) < 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void trim_line(char *s)
{
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r'))
        s[--n] = '\0';
}

static int read_meta(const char *path, ushield_box_t *box)
{
    FILE *f = fopen(path, "r");
    char line[512];
    if (!f)
        return errno == ENOENT ? 0 : -errno;
    while (fgets(line, sizeof(line), f)) {
        char *eq;
        trim_line(line);
        eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq++ = '\0';
        if (strcmp(line, "ushield-box-format") == 0)
            box->format = (uint32_t)strtoul(eq, NULL, 10);
        else if (strcmp(line, "name") == 0)
            snprintf(box->name, sizeof(box->name), "%s", eq);
        else if (strcmp(line, "created_ns") == 0)
            box->created_ns = strtoull(eq, NULL, 10);
        else if (strcmp(line, "guest_os") == 0)
            snprintf(box->guest_os, sizeof(box->guest_os), "%s", eq);
        else if (strcmp(line, "host_os") == 0)
            snprintf(box->host_os, sizeof(box->host_os), "%s", eq);
    }
    fclose(f);
    return 0;
}

static int write_meta(const char *path, const ushield_box_t *box)
{
    char *tmp = NULL;
    FILE *f;
    if (asprintf(&tmp, "%s.tmp", path) < 0)
        return -ENOMEM;
    f = fopen(tmp, "w");
    if (!f) {
        int err = errno;
        free(tmp);
        return -err;
    }
    fprintf(f,
            "ushield-box-format=%u\n"
            "name=%s\n"
            "created_ns=%llu\n"
            "guest_os=%s\n"
            "host_os=%s\n",
            box->format, box->name, (unsigned long long)box->created_ns, box->guest_os,
            box->host_os);
    if (fclose(f) != 0) {
        int err = errno;
        unlink(tmp);
        free(tmp);
        return -err;
    }
    if (rename(tmp, path) < 0) {
        int err = errno;
        unlink(tmp);
        free(tmp);
        return -err;
    }
    free(tmp);
    return 0;
}

static int check_symlink(const char *path, const char *relative)
{
    char target[PATH_MAX];
    ssize_t n = readlink(path, target, sizeof(target) - 1);
    if (n < 0)
        return -errno;
    target[n] = '\0';
    if (target[0] == '/')
        return -EXDEV;
    if (strstr(target, "..") != NULL) {
        char copy[PATH_MAX];
        char *save = NULL;
        char *part;
        snprintf(copy, sizeof(copy), "%s", target);
        for (part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save))
            if (strcmp(part, "..") == 0)
                return -EXDEV;
    }
    (void)relative;
    return 0;
}

static int walk_tree(const char *root, const char *relative)
{
    char path[PATH_MAX];
    DIR *dir;
    struct dirent *ent;
    int rc = 0;

    if (relative[0])
        snprintf(path, sizeof(path), "%s/%s", root, relative);
    else
        snprintf(path, sizeof(path), "%s", root);
    dir = opendir(path);
    if (!dir)
        return -errno;
    while ((ent = readdir(dir)) != NULL) {
        char child_rel[PATH_MAX * 2];
        char *child_path = NULL;
        struct stat st;
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
            continue;
        if (relative[0])
            snprintf(child_rel, sizeof(child_rel), "%s/%s", relative, ent->d_name);
        else
            snprintf(child_rel, sizeof(child_rel), "%s", ent->d_name);
        if (asprintf(&child_path, "%s/%s", root, child_rel) < 0) {
            rc = -ENOMEM;
            break;
        }
        if (lstat(child_path, &st) < 0) {
            rc = -errno;
            free(child_path);
            break;
        }
        if (S_ISLNK(st.st_mode)) {
            rc = check_symlink(child_path, child_rel);
        } else if (S_ISDIR(st.st_mode)) {
            rc = walk_tree(root, child_rel);
        }
        free(child_path);
        if (rc)
            break;
    }
    closedir(dir);
    return rc;
}

int ushield_box_parse(const char *path, ushield_box_t *box)
{
    char meta[PATH_MAX];
    struct stat st;
    int rc;

    if (!path || !box)
        return -EINVAL;
    memset(box, 0, sizeof(*box));
    snprintf(box->path, sizeof(box->path), "%s", path);
    snprintf(box->name, sizeof(box->name), "%s", "box");
    snprintf(box->guest_os, sizeof(box->guest_os), "%s", "linux");
    snprintf(box->host_os, sizeof(box->host_os), "%s", "linux");
    box->format = USHIELD_BOX_FORMAT;
    rc = snprintf(meta, sizeof(meta), "%s/box", path) < 0 ? -EINVAL : 0;
    if (rc)
        return rc;
    if (stat(path, &st) < 0 || !S_ISDIR(st.st_mode))
        return -ENOTDIR;
    if (stat(meta, &st) < 0 || !S_ISDIR(st.st_mode))
        return -ENOENT;
    snprintf(meta, sizeof(meta), "%s/internal", path);
    if (stat(meta, &st) < 0 || !S_ISDIR(st.st_mode))
        return -ENOENT;
    snprintf(meta, sizeof(meta), "%s/state", path);
    if (stat(meta, &st) < 0 || !S_ISDIR(st.st_mode))
        return -ENOENT;
    snprintf(meta, sizeof(meta), "%s/internal/box.meta", path);
    rc = read_meta(meta, box);
    if (rc)
        return rc;
    if (box->format != USHIELD_BOX_FORMAT)
        return -EINVAL;
    return 0;
}

int ushield_box_validate(const char *path, ushield_box_t *box)
{
    char root[PATH_MAX];
    ushield_box_t local;
    int rc;

    if (!box)
        box = &local;
    rc = ushield_box_parse(path, box);
    if (rc)
        return rc;
    snprintf(root, sizeof(root), "%s/box", path);
    return walk_tree(root, "");
}

int ushield_box_init(const char *path, const char *name)
{
    char p[PATH_MAX * 2];
    ushield_box_t box;
    int rc;

    if (!path)
        return -EINVAL;
    rc = mkdir_p(path);
    if (rc)
        return rc;
    snprintf(p, sizeof(p), "%s/box", path);
    if ((rc = mkdir_p(p)))
        return rc;
    snprintf(p, sizeof(p), "%s/internal", path);
    if ((rc = mkdir_p(p)))
        return rc;
    snprintf(p, sizeof(p), "%s/state", path);
    if ((rc = mkdir_p(p)))
        return rc;
    memset(&box, 0, sizeof(box));
    snprintf(box.path, sizeof(box.path), "%s", path);
    snprintf(box.name, sizeof(box.name), "%s", name ? name : "box");
    snprintf(box.guest_os, sizeof(box.guest_os), "%s", "linux");
    snprintf(box.host_os, sizeof(box.host_os), "%s", "linux");
    box.format = USHIELD_BOX_FORMAT;
    box.created_ns = now_ns();
    snprintf(p, sizeof(p), "%s/internal/box.meta", path);
    return write_meta(p, &box);
}

int ushield_box_snapshot(const char *path, const char *name, const char *kind)
{
    char p[PATH_MAX * 2];
    ushield_box_t box;
    FILE *f;
    int rc;

    if (!path || !name || !*name)
        return -EINVAL;
    rc = ushield_box_parse(path, &box);
    if (rc)
        return rc;
    snprintf(p, sizeof(p), "%s/state/%s", path, name);
    rc = mkdir_p(p);
    if (rc && rc != -EEXIST)
        return rc;
    snprintf(p, sizeof(p), "%s/state/%s/snapshot.meta", path, name);
    f = fopen(p, "w");
    if (!f)
        return -errno;
    fprintf(f,
            "ushield-snapshot-format=1\n"
            "kind=%s\n"
            "created_ns=%llu\n"
            "tasks=0\n"
            "pages=0\n",
            kind ? kind : "environment", (unsigned long long)now_ns());
    if (fclose(f) != 0)
        return -errno;
    return 0;
}

static void usage(const char *argv0)
{
    fprintf(stderr,
            "usage: %s init <dir> [name]\n"
            "       %s info <dir>\n"
            "       %s validate <dir>\n"
            "       %s snapshot <dir> <name> [environment|memory]\n",
            argv0, argv0, argv0, argv0);
}

int main(int argc, char **argv)
{
    ushield_box_t box;
    int rc = 0;

    if (argc < 2) {
        usage(argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "init") == 0 && argc >= 3) {
        rc = ushield_box_init(argv[2], argc > 3 ? argv[3] : "box");
    } else if (strcmp(argv[1], "info") == 0 && argc == 3) {
        rc = ushield_box_parse(argv[2], &box);
        if (rc == 0)
            printf("path=%s name=%s format=%u guest=%s host=%s created_ns=%llu\n",
                   box.path, box.name, box.format, box.guest_os, box.host_os,
                   (unsigned long long)box.created_ns);
    } else if (strcmp(argv[1], "validate") == 0 && argc == 3) {
        rc = ushield_box_validate(argv[2], &box);
        if (rc == 0)
            printf("valid\n");
    } else if (strcmp(argv[1], "snapshot") == 0 && argc >= 4) {
        rc = ushield_box_snapshot(argv[2], argv[3], argc > 4 ? argv[4] : "environment");
    } else {
        usage(argv[0]);
        return 2;
    }
    if (rc != 0)
        fprintf(stderr, "ushield-box: %s\n", strerror(-rc));
    return rc == 0 ? 0 : 1;
}
