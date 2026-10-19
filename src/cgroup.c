#include <stdint.h>
#include <sys/stat.h>
#include <stdio.h>
#include <dirent.h>
#include <string.h>
#include <sys/types.h>

#include "cgroup.h"

// Docker containers have 64 hexadecimal values. So 32 bytes of data in total.
#define CONTAINER_ID_LEN 64
#define MAX_CONTAINER_CACHE 512
#define SYSTEM_SLICE_DIRECTORY "/sys/fs/cgroup/system.slice"


struct container {
    char id[CONTAINER_ID_LEN+1]; /*64 hex chars + '/0'*/
    uint64_t cgroup_id;
};

struct container_cache{
    struct container entries[MAX_CONTAINER_CACHE];
    size_t count;
};

struct container_cache cache;

int updateCotainerCache(struct container_cache *cache){
    int container_count = 0;
    struct stat st;

    DIR *dp;
    struct dirent *ep;
    dp = opendir(SYSTEM_SLICE_DIRECTORY);

    if (dp != NULL){
        while ((ep = readdir(dp)) != NULL && container_count < MAX_CONTAINER_CACHE)
            if (!strncmp(ep->d_name, "docker-", 7)){

                if (fstatat(dirfd(dp), ep->d_name, &st, 0) != 0) {
                    /* This means that the container disappeared mid scanning */
                    perror(ep->d_name);
                    continue;
                }
                cache->entries[container_count].cgroup_id = st.st_ino;

                memcpy(cache->entries[container_count].id, ep->d_name+7, CONTAINER_ID_LEN);
                cache->entries[container_count].id[CONTAINER_ID_LEN] = '\0';
                container_count += 1;
                cache->count=container_count;

            }
        (void)closedir(dp);
        return container_count;
    }
    else
    {
        perror("Couldn't open" SYSTEM_SLICE_DIRECTORY);
        return -1;
    }
}
