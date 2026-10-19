/* SPDX-License-Identifier: MIT OR GPL-2.0 */

#include <linux/types.h>

struct docker_container_info {
    // Based on the official docker documentation: https://docs.docker.com/engine/containers/run/#container-identification
    __u64 docker_container_long_id;
    __u64 docker_container_cgroup;
};

int MAX_CONTAINERS_CACHE = 100; 
