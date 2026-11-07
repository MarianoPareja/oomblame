/* SPDX-License-Identifier: MIT OR GPL-2.0 */

/* OOM report formatting. */
#ifndef OOMBLAME_REPORT_H
#define OOMBLAME_REPORT_H

#include <stddef.h>
#include <stdio.h>

/* Only used through pointers here, so the full definitions aren't needed. */
struct container_cache;
struct oom_blame_task_info;

/*
 * Both functions print the n tasks of one OOM event to out, grouped by cgroup.
 * Groups are ordered by total RSS, largest first, and tasks within a group are
 * also ordered largest first. cache maps each cgroup to a Docker container ID.
 *
 * tasks is sorted in place, so the caller's array order changes.
 * Return 0 on success (also when n == 0, which prints nothing). Return -1 if
 * memory can't be allocated or writing to out fails.
 */

/* Human-readable tree: a header line, then one section per cgroup. */
int report_tree(struct oom_blame_task_info *tasks, size_t n,
		const struct container_cache *cache, FILE *out);

/* One JSON object per OOM event on a single line (NDJSON). */
int report_json(struct oom_blame_task_info *tasks, size_t n,
		const struct container_cache *cache, FILE *out);

#endif /* OOMBLAME_REPORT_H */
