# oomblame

> Find out which container, and which process inside it, was using the memory when the OOM killer ran.

When a Linux host runs out of memory, the kernel kills a process and logs a list of the others. On a host with many containers, that log doesn't tell you which container each process belongs to, and the process that was killed isn't always the one that caused the problem.

`oomblame` uses eBPF to record every process the OOM killer considered, at the moment it ran, and groups them by container:

```
OOM 1: killed report-job (pid 82, 390216 KiB RSS) in docker:8ae61e4c1cae, host out of memory
OOM 1: 6 tasks in 3 cgroups, 404316 KiB RSS
   PID      COMM                RSS_KiB     %   ANON_KiB   FILE_KiB  SHMEM_KiB   SWAP_KiB PGTBL_KiB   ADJ    BADNESS UID
docker:8ae61e4c1cae  (2 tasks, 390928 KiB, 96.7%)
├─ 82       report-job           390216  96.5     389504          0        712          0      796     0      97801 0  killed
└─ 79       cron                    712   0.2          0          0        712          0       40     0        217 0
cgroup:1  (2 tasks, 11964 KiB, 3.0%)
├─ 70       oomblame              11252   2.8        364       8192       2696          0       72     0       2847 0
└─ 80       idle                    712   0.2          0          0        712          0       40 -1000 ineligible 0
docker:fa9224d671b9  (2 tasks, 1424 KiB, 0.4%)
├─ 77       web                     712   0.2          0          0        712          0       40     0        218 0
└─ 78       web                     712   0.2          0          0        712          0       36     0        216 0
```

It reports both host-wide OOMs and containers that hit their own memory limit.

## Requirements

- Linux 5.10 or later on x86_64, with BTF (`CONFIG_DEBUG_INFO_BTF=y`) and cgroup v2
- Root
- For container IDs: Docker with the `systemd` cgroup driver. Check with `docker info --format '{{.CgroupDriver}}'`. Processes outside Docker containers are grouped by cgroup ID.

Tested on Debian (5.10, 6.1, 6.12), Rocky Linux 9 (5.14), Ubuntu 22.04 (5.15) and Arch Linux (7.2).

## Build and run

You need `clang`, `bpftool`, `libbpf`, `pkg-config`, `make` and a C compiler.

```sh
make
sudo ./build/oomblame
```

Reports are written to stderr. To try it safely, run a process that goes over its own 100 MB limit:

```sh
sudo systemd-run --scope -p MemoryMax=100M -p MemorySwapMax=0 tail /dev/zero
```

## Reading the report

| Value | Meaning |
|---|---|
| `ADJ` | The process's `oom_score_adj`, from -1000 (never kill) to 1000 (kill first) |
| `BADNESS` | The score the kernel gave the process, in pages. The highest is killed. This is not the value in `/proc/<pid>/oom_score` |
| `ineligible` | The kernel would not consider killing this process during this OOM |
| `n/a` | The kernel didn't score processes for this OOM |
| `killed` | The process the kernel chose |
| `killed (oom.group)` | Killed along with it, because its cgroup has `memory.oom.group=1` |

| Message | Meaning |
|---|---|
| `N earlier OOMs killed nothing` | The OOM killer ran but didn't choose a process, usually because an earlier victim was still exiting |
| `INCOMPLETE, N processes missing` | Some processes didn't fit in the buffer |
| `N earlier OOM reports were lost` | Whole reports didn't fit in the buffer |
| `no process list` | The kernel neither scanned nor logged its processes |

## Kernel settings that affect reports

`oomblame` checks these in `/proc/sys/vm/` when it starts, and prints a message if one isn't at its default:

| Setting | Effect |
|---|---|
| `panic_on_oom=1` or `2` | The host panics instead of killing a process, so there is no report. `1` only applies to host-wide OOMs |
| `oom_kill_allocating_task=1` | Host-wide OOMs kill the process that asked for memory, which may not be the largest. Badness is `n/a` |
| `oom_dump_tasks=0` | The process list is missing when the kernel doesn't score processes |

## Limitations

- On some kernels, such as Debian's 5.10, badness is always `n/a`, and many OOMs within a few seconds can leave later reports without a process list.
- Since Linux 7.0 the kernel uses more exact memory counts than `oomblame` reads, so values can differ slightly from `dmesg`.
- Memory that doesn't belong to a process, such as page cache and kernel memory, isn't shown.
- Kills by `systemd-oomd` or `earlyoom` aren't reported, because they don't use the kernel's OOM killer.
- arm64 is untested.

## How it works

- **BPF program:** hooks the kernel's OOM killer and sends one event per process, plus a final event with the victim, through a ring buffer.
- **Daemon:** collects the events of each OOM, matches cgroup IDs to Docker containers and prints the report. It keeps a cache of containers, because a killed container may be gone by the time the report is built.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [GPL-2.0](LICENSE-GPL-2.0), at your option.
