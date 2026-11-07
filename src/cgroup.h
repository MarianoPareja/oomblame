/* SPDX-License-Identifier: MIT OR GPL-2.0 */
/* Maps cgroup IDs to Docker containers by scanning cgroup v2 directories. */
#ifndef OOMBLAME_CGROUP_H
#define OOMBLAME_CGROUP_H

#include <stddef.h>
#include <stdint.h>

/* Full ID as hex text: https://docs.docker.com/engine/containers/run/#container-identification */
#define CONTAINER_ID_LEN 64
#define MAX_CONTAINER_CACHE 512
/* Where Docker's systemd cgroup driver creates container scopes. */
#define SYSTEM_SLICE_DIRECTORY "/sys/fs/cgroup/system.slice"

struct container {
    char id[CONTAINER_ID_LEN + 1]; /* 64 hex chars + '\0' */
    uint64_t cgroup_id;            /* scope directory inode, same as bpf_get_current_cgroup_id() */
};

/* Public so the daemon can allocate it statically instead of under memory pressure. */
struct container_cache {
    struct container entries[MAX_CONTAINER_CACHE];
    size_t count;
};

/*
 * Replaces the cache contents with the docker-<id>.scope cgroups found in dir.
 * Returns the number of containers cached, or -1 on error (the cache then holds
 * whatever was scanned before the error).
 */
int container_cache_update(struct container_cache *cache, const char *dir);

/* Returns the ID of the container owning cgroup_id, or NULL if there is none. */
const char *match_cgroup_to_container(const struct container_cache *cache, uint64_t cgroup_id);

#endif /* OOMBLAME_CGROUP_H */
