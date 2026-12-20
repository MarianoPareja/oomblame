// SPDX-License-Identifier: MIT OR GPL-2.0
#ifndef OOMBLAME_H
#define OOMBLAME_H

#ifndef TASK_COMM_LEN
#define TASK_COMM_LEN 16
#endif

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif


enum oomblame_event_type : __u8 { OOMBLAME_EV_BEGIN = 1, OOMBLAME_EV_TASK, OOMBLAME_EV_END,
                                 OOMBLAME_EV_GROUP_KILL };

/* Starts every ring buffer record, so user space can dispatch on type. */
struct oomblame_event_hdr {
    __u64 oom_id;             /* groups all records from one OOM invocation */
    __u32 type;               /* enum oomblame_event_type */
    __u32 pad;
};

_Static_assert(sizeof(struct oomblame_event_hdr) == 16, "event header layout changed");

/*
 * One OOM candidate, sent through the ring buffer. Mirrors the per-task line
 * printed by dump_task() in mm/oom_kill.c.
 *
 * Shared betwween BFP and use space: fixed-width types only, ordered largest
 * to smallest, explicit padding so both compilers producde the same layout.
 * Memory counter are in pages unless notes; user space converts.
 */
struct oom_blame_task_info {
    struct oomblame_event_hdr hdr; /* type == OOMBLAME_EV_TASK */
    __u64 cgroup_id;          /* task->cgroups->dfl_cgrp->kn->id */
    __u64 total_vm;           /* mm->total_vm (pages) */
    __u64 anon_pages;         /* mm->rss_stat[MM_ANONPAGES] (pages) */
    __u64 file_pages;         /* mm->rss_stat[MM_FILEPAGES] (pages) */
    __u64 shmem_pages;        /* mm->rss_stat[MM_SHMEMPAGES] (pages) */
    __u64 swap_ents;          /* mm->rss_stat[MM_SWAPENTS] (pages) */
    __u64 pgtables_bytes;     /* mm->pgtables_bytes.counter (BYTES, not pages) */
    __u64 boot_ns;            /* bpf_ktime_get_boot_ns(): ns since boot, incl. suspend */
    __s64 badness;            /* INT64_MIN if ineligible */
    __u32 pid;                /* task->pid (thread ID) */
    __u32 tgid;               /* task->tgid (what userland calls the PID) */
    __u32 ppid;               /* task->real_parent->tgid (0 if unreadable) */
    __u32 uid;                /* task->real_cred->uid.val */
    char comm[TASK_COMM_LEN]; /* task->comm */
    __s16 oom_score_adj;      /* task->signal->oom_score_adj, -1000..1000 */
    __u8 scored;              /* 0 if the kernel didn't compute a badness */
    __u8 killed;              /* enum oomblame_killed, set by user space */
    __u8 pad[4];              /* explicit tail padding to 8-byte alignment */
};

_Static_assert(sizeof(struct oom_blame_task_info) == 128, "event layout changed");

enum oomblame_killed {
    OOMBLAME_NOT_KILLED = 0,
    OOMBLAME_KILLED_VICTIM,
    OOMBLAME_KILLED_GROUP,    /* memory.oom.group */
};

struct oomblame_group_kill {
    struct oomblame_event_hdr hdr;
    __u32 tgid;
    __u32 pad;
};

_Static_assert(sizeof(struct oomblame_group_kill) == 24, "group kill event layout changed");

enum oomblame_outcome {
    OOMBLAME_NO_KILL = 0,
    OOMBLAME_KILLED,
    OOMBLAME_SCAN_ABORTED,    /* an earlier victim is still exiting */
};

struct oomblame_end {
    struct oomblame_event_hdr hdr;
    __u64 limit_cgroup_id;    /* 0 for a global OOM */
    __u64 victim_cgroup_id;
    __u64 victim_rss;         /* pages */
    __u32 victim_tgid;
    __u32 outcome;
    char victim_comm[TASK_COMM_LEN];
    __u32 dropped;
    __u32 lost_reports;       /* earlier kills whose END didn't fit */
    __u32 group_killed;       /* not counting the victim */
    __u32 pad;
};

_Static_assert(sizeof(struct oomblame_end) == 80, "end event layout changed");
#endif /* OOMBLAME_H */
