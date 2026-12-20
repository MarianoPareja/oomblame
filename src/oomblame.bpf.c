// SPDX-License-Identifier: MIT OR GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#include "./oomblame.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4*1024*1024); // 4 MiB; power of 2
} events SEC(".maps");

/* Every ring buffer record carries an 8-byte header and is rounded up to 8 bytes. */
#define RB_RECORD_SIZE(sz) ((((sz) + 8) + 7) & ~7UL)


/* rss_stat before 6.2 */
struct mm_rss_stat___old {
    atomic_long_t count[4];
} __attribute__((preserve_access_index));

struct mm_struct___old {
    struct mm_rss_stat___old rss_stat;
} __attribute__((preserve_access_index));

static __always_inline __u64 read_rss(struct mm_struct *mm, int member)
{
    struct mm_struct___old *old = (void *)mm;
    s64 v;

    if (bpf_core_field_exists(old->rss_stat.count)) {
        v = BPF_CORE_READ(old, rss_stat.count[member].counter);
    } else {
        v = BPF_CORE_READ(mm, rss_stat[member].count);
    }

    return v < 0 ? 0 : (__u64)v;
}

#define MAX_THREADS_SCANNED 64

/* Like the kernel's find_lock_task_mm() */
static __always_inline struct mm_struct *find_task_mm(struct task_struct *p)
{
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    struct list_head *head, *pos;
    struct signal_struct *signal;

    if (mm) {
        return mm;
    }

    signal = BPF_CORE_READ(p, signal);
    head = &signal->thread_head;
    pos = BPF_CORE_READ(head, next);

    for (int i = 0; i < MAX_THREADS_SCANNED && pos && pos != head; i++) {
        struct task_struct *t =
            (void *)pos - bpf_core_field_offset(struct task_struct, thread_node);

        mm = BPF_CORE_READ(t, mm);
        if (mm) {
            return mm;
        }
        pos = BPF_CORE_READ(pos, next);
    }
    return NULL;
}

/* ID of the current OOM; 0 means none has happened yet. */
static __u64 oom_seq;
/* pid_tgid of the thread inside out_of_memory(), 0 when none is. */
static __u64 oom_owner;
static __u32 dropped;
static __u32 lost_reports;
static __u32 group_killed;
static bool scanned;
static __u32 victim_tgid;
static __u64 victim_cgroup_id;
static __u64 victim_rss;
static char victim_comm[TASK_COMM_LEN];


SEC("fentry/out_of_memory")
int BPF_PROG(on_oom_enter, struct oom_control *oc){
    oom_seq++;
    oom_owner = bpf_get_current_pid_tgid();
    victim_tgid = 0;
    dropped = 0;
    group_killed = 0;
    scanned = false;
    return 0;
}

/* Keep room for END: a truncated report beats a lost one. */
static __always_inline bool has_room(__u64 size)
{
    __u64 used = bpf_ringbuf_query(&events, BPF_RB_AVAIL_DATA);
    __u64 cap  = bpf_ringbuf_query(&events, BPF_RB_RING_SIZE);

    return cap - used > RB_RECORD_SIZE(size) + RB_RECORD_SIZE(sizeof(struct oomblame_end));
}

static __always_inline int send_task(struct task_struct *p, bool scored, long badness)
{
    struct oom_blame_task_info *e;
    struct mm_struct *mm;

    /* kernel threads and fully exited tasks have no mm: nothing to report */
    mm = find_task_mm(p);
    if (!mm) {
        return 0;
    }

    if (!has_room(sizeof(*e))) {
        dropped++;
        return 0;
    }

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        dropped++;
        return 0;
    }

    /* ring buffer memory is NOT zeroed: clear stale bytes from older records */
    __builtin_memset(e, 0, sizeof(*e));

    e->hdr.oom_id     = oom_seq;
    e->hdr.type       = OOMBLAME_EV_TASK;
    e->boot_ns        = bpf_ktime_get_boot_ns();
    e->scored         = scored;
    e->badness        = badness;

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

SEC("fexit/oom_badness")
int BPF_PROG(on_oom_badness, struct task_struct *p, unsigned long totalpages, long badness)
{
    /* Also called when /proc/<pid>/oom_score is read: only record calls from the OOM itself. */
    if (bpf_get_current_pid_tgid() != oom_owner) {
        return 0;
    }
    scanned = true;
    return send_task(p, true, badness);
}

/* The kernel's own task dump: the only list when no scores were seen. */
SEC("kprobe/dump_task")
int BPF_KPROBE(on_dump_task, struct task_struct *p)
{
    if (scanned || bpf_get_current_pid_tgid() != oom_owner) {
        return 0;
    }
    return send_task(p, false, 0);
}

/* oc->chosen may already be freed by the time out_of_memory() returns. */
SEC("kprobe/oom_kill_process")
int BPF_KPROBE(on_oom_kill, struct oom_control *oc)
{
    struct task_struct *victim;
    struct mm_struct *mm;

    if (bpf_get_current_pid_tgid() != oom_owner) {
        return 0;
    }

    victim = BPF_CORE_READ(oc, chosen);
    victim_tgid = BPF_CORE_READ(victim, tgid);
    victim_cgroup_id = BPF_CORE_READ(victim, cgroups, dfl_cgrp, kn, id);
    BPF_CORE_READ_STR_INTO(&victim_comm, victim, comm);

    mm = find_task_mm(victim);
    victim_rss = mm ? read_rss(mm, MM_ANONPAGES) + read_rss(mm, MM_FILEPAGES) +
                      read_rss(mm, MM_SHMEMPAGES) : 0;
    return 0;
}

/* Called for every process in the cgroup when memory.oom.group is set. */
SEC("kprobe/oom_kill_memcg_member")
int BPF_KPROBE(on_group_kill, struct task_struct *p)
{
    struct oomblame_group_kill *e;
    __u32 tgid = BPF_CORE_READ(p, tgid);

    if (bpf_get_current_pid_tgid() != oom_owner || tgid == victim_tgid || tgid == 1 ||
        BPF_CORE_READ(p, signal, oom_score_adj) == -1000 || !find_task_mm(p)) {
        return 0;
    }
    group_killed++;

    if (!has_room(sizeof(*e))) {
        return 0;
    }
    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        return 0;
    }
    e->hdr.oom_id = oom_seq;
    e->hdr.type = OOMBLAME_EV_GROUP_KILL;
    e->hdr.pad = 0;
    e->tgid = tgid;
    e->pad = 0;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("fexit/out_of_memory")
int BPF_PROG(on_oom_exit, struct oom_control *oc, bool ret){

    struct oomblame_end *end;

    oom_owner = 0;

    end = bpf_ringbuf_reserve(&events, sizeof(*end), 0);
    if (!end) {
        if (victim_tgid) {
            lost_reports++;
        }
        return 0;
    }

    __builtin_memset(end, 0, sizeof(*end));
    end->hdr.oom_id = oom_seq;
    end->hdr.type = OOMBLAME_EV_END;
    end->dropped = dropped;
    end->lost_reports = lost_reports;
    lost_reports = 0;
    end->limit_cgroup_id = BPF_CORE_READ(oc, memcg, css.cgroup, kn, id);

    if (victim_tgid) {
        end->outcome = OOMBLAME_KILLED;
        end->victim_tgid = victim_tgid;
        end->victim_cgroup_id = victim_cgroup_id;
        end->victim_rss = victim_rss;
        end->group_killed = group_killed;
        __builtin_memcpy(end->victim_comm, victim_comm, sizeof(end->victim_comm));
    } else if ((long)BPF_CORE_READ(oc, chosen) == -1) {
        end->outcome = OOMBLAME_SCAN_ABORTED;
    } else {
        end->outcome = OOMBLAME_NO_KILL;
    }

    bpf_ringbuf_submit(end, 0);

    return 0;
}
