// SPDX-License-Identifier: MIT OR GPL-2.0

// User-space daemon: loads the BPF program, consumes ring buffer events and
// handles clean shutdown on SIGTERM/SIGINT.

#include "../build/oomblame.skel.h"
#include "./oomblame.h"
#include "./cgroup.h"
#include "./report.h"

#include <bpf/libbpf.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>

// It's possible that this needs to handle more than 1 OOM event at a time
// so it's need to be larger than the ring buffer size. ~4MB should be enough.
#define OOM_REPORT_BUFFER_BYTES (int)(4*1024*1024)
#define OOM_REPORT_MAX_TASKS (OOM_REPORT_BUFFER_BYTES / sizeof(struct oom_blame_task_info))
/* How often the container cache is fully rebuilt. */
#define CACHE_REFRESH_SEC 300


struct oom_blame_task_info oom_tasks[OOM_REPORT_MAX_TASKS];
struct records_count {
    uint16_t processed;
    uint32_t dropped;
};

struct event_ctx {
    struct records_count records;
    uint16_t report_index;
    uint64_t no_kill;
    struct container_cache *cache;
};
static struct event_ctx event_ctx;

/* Scratch space for rescans, so a failed scan never leaves the real cache half-filled. */
static struct container_cache scan_cache;

/* Replaces cache with a fresh scan; on failure the old contents are kept. */
static void cache_refresh(struct container_cache *cache){
    if (container_cache_update(&scan_cache, SYSTEM_SLICE_DIRECTORY) < 0){
        fprintf(stderr, "Error when updating the container cache, keeping the previous one\n");
        return;
    }
    *cache = scan_cache;
}

/*
 * Adds containers started since the last refresh, keeping existing entries:
 * a container killed by this OOM may already be gone from disk.
 */
static void cache_add_new(struct container_cache *cache){
    if (container_cache_update(&scan_cache, SYSTEM_SLICE_DIRECTORY) < 0){
        return;
    }
    for (size_t i = 0; i < scan_cache.count && cache->count < MAX_CONTAINER_CACHE; i++){
        if (!match_cgroup_to_container(cache, scan_cache.entries[i].cgroup_id)){
            cache->entries[cache->count++] = scan_cache.entries[i];
        }
    }
}

static int store_task(struct event_ctx *e_ctx, void *data, size_t size){
    if (size != sizeof(struct oom_blame_task_info)){
        fprintf(stderr, "Corrupted format, expected %zu bytes and got %zu\n",
                sizeof(struct oom_blame_task_info), size);
        return 0;
    }

    struct oom_blame_task_info *oom_data = (struct oom_blame_task_info *)data;

    if (!(e_ctx->report_index < OOM_REPORT_MAX_TASKS)){
        e_ctx->records.dropped += 1;
        return 0;
    } else {
        oom_tasks[e_ctx->report_index] = *oom_data;
        e_ctx->records.processed += 1;
        e_ctx->report_index += 1;
    }

    return 0;
}

static void mark_killed(struct event_ctx *e_ctx, uint64_t oom_id, uint32_t tgid, uint8_t killed){
    for (size_t i = e_ctx->report_index; i > 0; i--){
        struct oom_blame_task_info *t = &oom_tasks[i - 1];

        if (t->hdr.oom_id == oom_id && t->tgid == tgid){
            t->killed = killed;
            return;
        }
    }
}

static int store_group_kill(struct event_ctx *e_ctx, const struct oomblame_group_kill *kill,
                            size_t size){
    if (size != sizeof(*kill)){
        fprintf(stderr, "Corrupted group kill event, expected %zu bytes and got %zu\n",
                sizeof(*kill), size);
        return 0;
    }
    mark_killed(e_ctx, kill->hdr.oom_id, kill->tgid, OOMBLAME_KILLED_GROUP);
    return 0;
}

static void print_cgroup(const struct container_cache *cache, uint64_t cgroup_id){
    const char *id = match_cgroup_to_container(cache, cgroup_id);

    if (id){
        fprintf(stderr, "docker:%.12s", id);
    } else {
        fprintf(stderr, "cgroup:%" PRIu64, cgroup_id);
    }
}

static void print_kill(struct event_ctx *e_ctx, const struct oomblame_end *end){
    fprintf(stderr, "OOM %" PRIu64 ": killed %.*s (pid %" PRIu32 ", %" PRIu64 " KiB RSS) in ",
            (uint64_t)end->hdr.oom_id, (int)sizeof(end->victim_comm), end->victim_comm,
            end->victim_tgid, (uint64_t)end->victim_rss * (uint64_t)sysconf(_SC_PAGESIZE) / 1024);
    print_cgroup(e_ctx->cache, end->victim_cgroup_id);
    if (end->limit_cgroup_id){
        fprintf(stderr, ", memory limit of ");
        print_cgroup(e_ctx->cache, end->limit_cgroup_id);
    } else {
        fprintf(stderr, ", host out of memory");
    }
    if (e_ctx->no_kill){
        fprintf(stderr, " (%" PRIu64 " earlier OOMs killed nothing)", e_ctx->no_kill);
        e_ctx->no_kill = 0;
    }
    fputc('\n', stderr);
}

static int print_information(struct event_ctx *e_ctx,
                             const struct oomblame_end *end_ev, size_t size){
    if (size != sizeof(*end_ev)){
        fprintf(stderr, "Corrupted end event, expected %zu bytes and got %zu\n",
                sizeof(*end_ev), size);
        return 0;
    }

    const struct oomblame_event_hdr *event_hdr = &end_ev->hdr;
    uint64_t dropped = (uint64_t)end_ev->dropped + e_ctx->records.dropped;

    e_ctx->records.dropped = 0;

    if (end_ev->lost_reports){
        fprintf(stderr, "WARNING: %" PRIu32 " earlier OOM reports were lost (buffer full)\n",
                end_ev->lost_reports);
    }

    size_t n = e_ctx->report_index;
    size_t start = 0;
    size_t end;

    /* Tasks arrive in order: older OOMs first, then this one, then newer ones. */
    while (start < n && oom_tasks[start].hdr.oom_id < event_hdr->oom_id){
        start++;
    }
    end = start;
    while (end < n && oom_tasks[end].hdr.oom_id == event_hdr->oom_id){
        end++;
    }

    if (end_ev->outcome == OOMBLAME_KILLED){
        /* A container started since the last refresh isn't cached yet. */
        bool unknown = !match_cgroup_to_container(e_ctx->cache, end_ev->victim_cgroup_id);

        for (size_t i = start; i < end && !unknown; i++){
            unknown = !match_cgroup_to_container(e_ctx->cache, oom_tasks[i].cgroup_id);
        }
        if (unknown){
            cache_add_new(e_ctx->cache);
        }

        mark_killed(e_ctx, event_hdr->oom_id, end_ev->victim_tgid, OOMBLAME_KILLED_VICTIM);
        print_kill(e_ctx, end_ev);
        if (end_ev->group_killed){
            fprintf(stderr, "OOM %" PRIu64 ": %" PRIu32 " more processes killed: memory.oom.group=1 "
                    "kills the whole cgroup\n", (uint64_t)event_hdr->oom_id, end_ev->group_killed);
        }
        if (dropped){
            fprintf(stderr, "OOM %" PRIu64 ": INCOMPLETE, %" PRIu64 " processes missing from this report\n",
                    (uint64_t)event_hdr->oom_id, dropped);
        } else if (start == end){
            fprintf(stderr, "OOM %" PRIu64 ": no process list: the kernel didn't scan or log its processes\n",
                    (uint64_t)event_hdr->oom_id);
        }
        if (report_tree(oom_tasks + start, end - start, e_ctx->cache, stderr) != 0){
            fprintf(stderr, "Unable to print report data (tree format) to stderr\n");
        }
    } else {
        e_ctx->no_kill++;
    }

    /* Drop the reported tasks and any stale ones before them; keep newer ones. */
    memmove(oom_tasks, oom_tasks + end, (n - end) * sizeof(oom_tasks[0]));
    e_ctx->report_index = n - end;

    return 0;
}

/* Every record starts with oomblame_event_hdr; its type says what follows. */
static int handle_event(void *ctx, void *data, size_t size){
    struct event_ctx *e_ctx = (struct event_ctx *)ctx;
    const struct oomblame_event_hdr *hdr = data;

    if (size < sizeof(*hdr)){
        fprintf(stderr, "Corrupted event, expected at least %zu bytes and got %zu\n",
                sizeof(*hdr), size);
        return 0;
    }

    switch (hdr->type){
    case OOMBLAME_EV_TASK:
        return store_task(e_ctx, data, size);
    case OOMBLAME_EV_GROUP_KILL:
        return store_group_kill(e_ctx, data, size);
    case OOMBLAME_EV_END:
        return print_information(e_ctx, data, size);
    default:
        fprintf(stderr, "Unknown event type %u\n", hdr->type);
        return 0;
    }
}



/* Returns -1 if the setting can't be read. */
static int read_vm_setting(const char *name){
    char path[64];
    int value = -1;
    FILE *f;

    snprintf(path, sizeof(path), "/proc/sys/vm/%s", name);
    f = fopen(path, "r");
    if (!f){
        fprintf(stderr, "WARNING: can't read %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (fscanf(f, "%d", &value) != 1){
        fprintf(stderr, "WARNING: unexpected value in %s\n", path);
        value = -1;
    }
    fclose(f);
    return value;
}

static void check_vm_settings(void){
    int panic = read_vm_setting("panic_on_oom");

    if (panic == 1){
        fprintf(stderr, "WARNING: vm.panic_on_oom=1: the host panics on a global OOM, "
                "so it won't be reported\n");
    } else if (panic == 2){
        fprintf(stderr, "WARNING: vm.panic_on_oom=2: the host panics on any OOM, "
                "so none will be reported\n");
    }

    if (read_vm_setting("oom_kill_allocating_task") > 0){
        fprintf(stderr, "INFO: vm.oom_kill_allocating_task=1: global OOMs kill the process that "
                "asked for memory, and have no badness scores\n");
    }

    if (read_vm_setting("oom_dump_tasks") == 0){
        fprintf(stderr, "INFO: vm.oom_dump_tasks=0: some reports may have no process list\n");
    }
}

int main (){

    struct oomblame_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err = 0;
    static struct container_cache cntr_cache;

    event_ctx.cache = &cntr_cache;

    skel = oomblame_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "failed to open/load BPF skeleton: %s\n", strerror(errno));
        return 1;
    }

    err = oomblame_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "failed to attach BPF programs: %s\n", strerror(-err));
        goto cleanup;
    }

    rb = ring_buffer__new(
            bpf_map__fd(skel->maps.events),
            handle_event,
            &event_ctx,
            NULL
    );
    if (!rb) {
        err = -errno;
        fprintf(stderr, "failed to create events ring buffer: %s\n", strerror(errno));
        goto cleanup;
    }


    check_vm_settings();

    time_t next_refresh = 0;

    while (true){
        struct timespec now;

        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec >= next_refresh){
            cache_refresh(&cntr_cache);
            next_refresh = now.tv_sec + CACHE_REFRESH_SEC;
        }

        err = ring_buffer__poll(rb, 100);
        if (err == -EINTR)
            continue;
        if (err < 0){
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }

cleanup:
    ring_buffer__free(rb);
    oomblame_bpf__destroy(skel);
    return err < 0 ? 1 : 0;
}
