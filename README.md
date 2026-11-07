# oomblame

> Find out which container — and which process inside it — actually caused an OOM kill.

## The problem

When a Linux host runs out of memory, the kernel's OOM killer picks a victim and logs a task dump. On a host running many containers, that log falls short:

- **It doesn't map processes to containers.** You get PIDs and command names, not which container they belong to.
- **The victim isn't necessarily the culprit.** The kernel kills the process with the highest score, often a large, long-lived one like `mysqld`, even if a different container caused the memory growth.
- **Container-level metrics aren't enough.** Tools like cAdvisor show *which container* grew over time, but not *which process inside it* was responsible at the moment of the kill.

## The idea

`oomblame` hooks into the kernel's OOM path with eBPF and records a snapshot at the moment the OOM killer runs, while the processes involved still exist:

1. During the kernel's task dump, capture each candidate process along with its memory usage and cgroup ID.
2. Resolve cgroup IDs to container names.
3. Report the OOM event with per-container and per-process attribution: who was killed, and who was using the memory.

The result answers the question the kernel log can't: *who's to blame for this OOM?*

## How it works (planned)

- **Kernel side:** eBPF program (C, libbpf, CO-RE) attached via `fentry` to the OOM task-dump path, with `kprobe` as a fallback.
- **Transport:** BPF ring buffer to stream events to user space.
- **User side:** C daemon that consumes events, maps cgroups to containers, and writes structured logs.

## Requirements

- Linux with cgroup v2 (unified hierarchy) and BTF (`CONFIG_DEBUG_INFO_BTF=y`)
- Root, or `CAP_BPF` + `CAP_PERFMON`
- Docker using the `systemd` cgroup driver (the default on cgroup v2).
  Check with `docker info --format '{{.CgroupDriver}}'`. The legacy
  `cgroupfs` driver is not supported.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [GPL-2.0](LICENSE-GPL-2.0), at your option.


### Extra considerations to add

1. The function is loaded in the kernel and is triggered  when an OOM events happens.
2. This gets all the info needed from each task (cgroup2 mainly and pass it over using the ring buffer).
3. The userspace program reads this information and is in charge of mapping the tasks to the contianers and buidling a report.

NOTES:
- If a container is killed there could be a race condition is **lazy lookup** is done after an OOM event so we might not able to get the correct container ID
as it could change.
Instread, the approach is having a cache of the containers IDs and do a lazy rescan when an OOM event happens. The cache is updated every 5 mins.



