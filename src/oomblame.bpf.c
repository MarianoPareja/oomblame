// SPDX-License-Identifier: MIT OR GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "./oomblame.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1*1024*1024); // 1 MiB; power of 2
} events SEC(".maps");

/* Every ring buffer record carries an 8-byte header and is rounded up to 8 bytes. */
#define RB_RECORD_SIZE(sz) ((((sz) + 8) + 7) & ~7UL)


/*
 * Kernel 6.2+: rss_stat is an array of percpu_counter; .count is the
 * approximate global value and may be briefly negative (same as
 * percpu_counter_read_positive() in the kernel).
 */
static __always_inline __u64 read_rss(struct mm_struct *mm, int member)
{
    s64 v = BPF_CORE_READ(mm, rss_stat[member].count);

    return v < 0 ? 0 : (__u64)v;
}

/* ID of the current OOM; 0 means none has happened yet. */
static __u64 oom_seq;
/* pid_tgid of the thread inside out_of_memory(), 0 when none is. */
static __u64 oom_owner;


SEC("fentry/out_of_memory")
int BPF_PROG(on_oom_enter, struct oom_control *oc){
    __sync_fetch_and_add(&oom_seq, 1);
    oom_owner = bpf_get_current_pid_tgid();
    return 0;
}

SEC("fentry/oom_badness")
int BPF_PROG(on_oom_badness, struct task_struct *p, unsigned long totalpages)
{
    struct oom_blame_task_info *e;
    struct mm_struct *mm;

    /* Also called when /proc/<pid>/oom_score is read: only record calls from the OOM itself. */
    if (bpf_get_current_pid_tgid() != oom_owner) {
        return 0;
    }

    /* kernel threads and fully exited tasks have no mm: nothing to report */
    mm = BPF_CORE_READ(p, mm);
    if (!mm) {
        return 0;
    }

    /* Keep room for END: a truncated report beats a lost one. */
    __u64 used = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA);
    __u64 cap  = bpf_ringbuf_query(&events, BPF_RB_RING_SIZE);
    if (cap - used < RB_RECORD_SIZE(sizeof(*e)) + RB_RECORD_SIZE(sizeof(struct oomblame_event_hdr))) {
        return 0;
    }

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }

    /* ring buffer memory is NOT zeroed: clear stale bytes from older records */
    __builtin_memset(e, 0, sizeof(*e));

    e->hdr.oom_id     = oom_seq;
    e->hdr.type       = OOMBLAME_EV_TASK;
    e->boot_ns        = bpf_ktime_get_boot_ns();

    e->pid            = BPF_CORE_READ(p, pid);
    e->tgid           = BPF_CORE_READ(p, tgid);
    e->ppid           = BPF_CORE_READ(p, real_parent, tgid);
    e->uid            = BPF_CORE_READ(p, real_cred, uid.val);
    e->oom_score_adj  = BPF_CORE_READ(p, signal, oom_score_adj);
    e->cgroup_id      = BPF_CORE_READ(p, cgroups, dfl_cgrp, kn, id);
    BPF_CORE_READ_STR_INTO(&e->comm, p, comm);

    e->total_vm       = BPF_CORE_READ(mm, total_vm);
    e->pgtables_bytes = BPF_CORE_READ(mm, pgtables_bytes.counter);
    e->anon_pages     = read_rss(mm, MM_ANONPAGES);
    e->file_pages     = read_rss(mm, MM_FILEPAGES);
    e->shmem_pages    = read_rss(mm, MM_SHMEMPAGES);
    e->swap_ents      = read_rss(mm, MM_SWAPENTS);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("fexit/out_of_memory")
int BPF_PROG(on_oom_exit, struct oom_control *oc, bool ret){

    struct oomblame_event_hdr *ev_hdr;

    oom_owner = 0;

    ev_hdr = bpf_ringbuf_reserve(&events, sizeof(*ev_hdr), 0);
    if (!ev_hdr) {
        return 0;
    }

    __builtin_memset(ev_hdr, 0, sizeof(*ev_hdr));
    ev_hdr->oom_id = oom_seq;
    ev_hdr->type = OOMBLAME_EV_END;

    bpf_ringbuf_submit(ev_hdr, 0);

    return 0;
}
