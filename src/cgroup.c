// SPDX-License-Identifier: MIT OR GPL-2.0

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "cgroup.h"

#define DOCKER_PREFIX "docker-"
#define SCOPE_SUFFIX ".scope"
#define PREFIX_LEN (sizeof(DOCKER_PREFIX) - 1)
#define SUFFIX_LEN (sizeof(SCOPE_SUFFIX) - 1)

/* Returns a pointer to the ID if name is exactly docker-<64 hex>.scope, else NULL. */
static const char *docker_scope_id(const char *name)
{
    const char *id = name + PREFIX_LEN;

    if (strlen(name) != PREFIX_LEN + CONTAINER_ID_LEN + SUFFIX_LEN ||
        strncmp(name, DOCKER_PREFIX, PREFIX_LEN) != 0 ||
        strcmp(id + CONTAINER_ID_LEN, SCOPE_SUFFIX) != 0) {
        return NULL;
    }
    for (size_t i = 0; i < CONTAINER_ID_LEN; i++) {
        if (!isxdigit((unsigned char)id[i])) {
            return NULL;
        }
    }
    return id;
}

int container_cache_update(struct container_cache *cache, const char *dir)
{
    DIR *dp = opendir(dir);
    struct dirent *ep;
    struct stat st;
    int ret = 0;

    if (!dp) {
        perror(dir);
        return -1;
    }

    cache->count = 0;
    for (;;) {
        const char *id;

        /* readdir() returns NULL both at the end and on error; only errno tells them apart. */
        errno = 0;
        ep = readdir(dp);
        if (!ep) {
            if (errno != 0) {
                perror("readdir");
                ret = -1;
            }
            break;
        }

        id = docker_scope_id(ep->d_name);
        if (!id) {
            continue;
        }
        if (fstatat(dirfd(dp), ep->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            /* ENOENT is normal: the container stopped mid-scan. */
            if (errno != ENOENT) {
                perror(ep->d_name);
            }
            continue;
        }
        if (!S_ISDIR(st.st_mode)) {
            continue;
        }
        if (cache->count == MAX_CONTAINER_CACHE) {
            fprintf(stderr, "container cache full (%d entries), ignoring the rest\n",
                    MAX_CONTAINER_CACHE);
            break;
        }

        struct container *c = &cache->entries[cache->count++];

        memcpy(c->id, id, CONTAINER_ID_LEN);
        c->id[CONTAINER_ID_LEN] = '\0';
        c->cgroup_id = st.st_ino;
    }

    (void)closedir(dp);
    return ret < 0 ? ret : (int)cache->count;
}

/* Linear scan: at MAX_CONTAINER_CACHE entries this is cheaper than keeping a sorted index. */
const char *match_cgroup_to_container(const struct container_cache *cache, uint64_t cgroup_id)
{
    for (size_t i = 0; i < cache->count; i++) {
        if (cache->entries[i].cgroup_id == cgroup_id) {
            return cache->entries[i].id;
        }
    }
    return NULL;
}
