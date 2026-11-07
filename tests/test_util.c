// SPDX-License-Identifier: MIT OR GPL-2.0
/* Shared helpers for unit tests: temporary directory fixtures. */
#define _XOPEN_SOURCE 700

#include <ftw.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>

#include "test_util.h"

static void join(char *out, size_t len, const char *root, const char *relpath)
{
    int n = snprintf(out, len, "%s/%s", root, relpath);
    if (n < 0 || (size_t)n >= len) {
        fprintf(stderr, "fixture path too long: %s/%s\n", root, relpath);
        abort();
    }
}

void fixture_create(char *buf, size_t len)
{
    const char *tmp = getenv("TMPDIR");
    int n = snprintf(buf, len, "%s/oomblame-test-XXXXXX", tmp ? tmp : "/tmp");
    if (n < 0 || (size_t)n >= len || mkdtemp(buf) == NULL) {
        perror("fixture_create");
        abort();
    }
}

void fixture_mkdir(const char *root, const char *relpath)
{
    char path[PATH_MAX];
    join(path, sizeof(path), root, relpath);
    if (mkdir(path, 0755) != 0) {
        perror(path);
        abort();
    }
}

uint64_t fixture_inode(const char *root, const char *relpath)
{
    char path[PATH_MAX];
    struct stat st;
    join(path, sizeof(path), root, relpath);
    if (stat(path, &st) != 0) {
        perror(path);
        abort();
    }
    return st.st_ino;
}

static int remove_entry(const char *path, const struct stat *st, int flag,
                        struct FTW *ftw)
{
    (void)st;
    (void)flag;
    (void)ftw;
    if (remove(path) != 0)
        perror(path);
    return 0;
}

void fixture_destroy(const char *root)
{
    /* FTW_DEPTH: children before parents; FTW_PHYS: don't follow symlinks. */
    if (nftw(root, remove_entry, 16, FTW_DEPTH | FTW_PHYS) != 0)
        perror(root);
}
