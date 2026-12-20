// SPDX-License-Identifier: MIT OR GPL-2.0

// OOM report formatting: a human-readable tree and one-line JSON (NDJSON).

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "./cgroup.h"
#include "./oomblame.h"
#include "./report.h"

/* Container ID length shown in the tree, same as `docker ps`. */
#define SHORT_ID_LEN 12

/* Literal format strings so -Wformat still checks every argument. */
#define TREE_HDR_FMT "   %-8s %-16s %10s %5s %10s %10s %10s %10s %8s %5s %10s %s\n"
#define TREE_ROW_FMT "%s %-8" PRIu32 " %-16.*s %10" PRIu64 " %5.1f %10" PRIu64 \
	" %10" PRIu64 " %10" PRIu64 " %10" PRIu64 " %8" PRIu64 " %5d %10s %" PRIu32 "%s\n"

struct cgroup_group {
	uint64_t cgroup_id;
	const char *container; /* NULL if the cgroup isn't a known container */
	size_t start;          /* index of the group's first task in the sorted array */
	size_t count;
	uint64_t rss_kib;      /* sum of the group's task RSS */
};

/* Everything both formats need, computed once per report. */
struct report {
	struct cgroup_group *groups;
	size_t ngroups;
	uint64_t page_kib;
	uint64_t total_kib;
};

struct task_mem_kib {
	uint64_t rss, anon, file, shmem, swap, pgtables;
};

/* Same definition as dump_task() in mm/oom_kill.c: get_mm_rss() = anon + file + shmem. */
static uint64_t task_rss_pages(const struct oom_blame_task_info *t)
{
	return (uint64_t)t->anon_pages + t->file_pages + t->shmem_pages;
}

static void task_mem_kib(const struct oom_blame_task_info *t, uint64_t page_kib,
			 struct task_mem_kib *m)
{
	m->rss = task_rss_pages(t) * page_kib;
	m->anon = (uint64_t)t->anon_pages * page_kib;
	m->file = (uint64_t)t->file_pages * page_kib;
	m->shmem = (uint64_t)t->shmem_pages * page_kib;
	m->swap = (uint64_t)t->swap_ents * page_kib;
	m->pgtables = (uint64_t)t->pgtables_bytes / 1024;
}

static bool task_eligible(const struct oom_blame_task_info *t)
{
	return t->badness != INT64_MIN;
}

static const char *killed_label(const struct oom_blame_task_info *t)
{
	switch (t->killed) {
	case OOMBLAME_KILLED_VICTIM:
		return "  killed";
	case OOMBLAME_KILLED_GROUP:
		return "  killed (oom.group)";
	default:
		return "";
	}
}

static double pct(uint64_t part, uint64_t total)
{
	return total ? 100.0 * (double)part / (double)total : 0.0;
}

/* Cgroup ascending to make groups contiguous, then RSS descending inside a group. */
static int cmp_task(const void *pa, const void *pb)
{
	const struct oom_blame_task_info *a = pa, *b = pb;
	uint64_t ra, rb;

	if (a->cgroup_id != b->cgroup_id) {
		return (a->cgroup_id > b->cgroup_id) - (a->cgroup_id < b->cgroup_id);
	}
	ra = task_rss_pages(a);
	rb = task_rss_pages(b);
	return (ra < rb) - (ra > rb);
}

/* Orders whole cgroups by total RSS, descending; ID breaks ties for deterministic output. */
static int cmp_group(const void *pa, const void *pb)
{
	const struct cgroup_group *a = pa, *b = pb;

	if (a->rss_kib != b->rss_kib) {
		return (a->rss_kib < b->rss_kib) - (a->rss_kib > b->rss_kib);
	}
	return (a->cgroup_id > b->cgroup_id) - (a->cgroup_id < b->cgroup_id);
}

/*
 * Sorts tasks in place and fills r with one group per cgroup, ordered by
 * total RSS. On success the caller releases r with report_finish().
 */
static int report_prepare(struct oom_blame_task_info *tasks, size_t n,
			  const struct container_cache *cache, struct report *r)
{
	long page_size = sysconf(_SC_PAGESIZE);
	size_t g = 0;

	if (page_size <= 0) {
		perror("sysconf(_SC_PAGESIZE)");
		return -1;
	}
	r->page_kib = (uint64_t)page_size / 1024;

	qsort(tasks, n, sizeof(tasks[0]), cmp_task);

	/* Worst case every task is in its own cgroup. */
	r->groups = calloc(n, sizeof(*r->groups));
	if (!r->groups) {
		perror("calloc report groups");
		return -1;
	}

	r->total_kib = 0;
	for (size_t i = 0; i < n; i++) {
		uint64_t rss_kib = task_rss_pages(&tasks[i]) * r->page_kib;

		if (i == 0 || tasks[i].cgroup_id != tasks[i - 1].cgroup_id) {
			r->groups[g].cgroup_id = tasks[i].cgroup_id;
			r->groups[g].container = match_cgroup_to_container(cache, tasks[i].cgroup_id);
			r->groups[g].start = i;
			g++;
		}
		r->groups[g - 1].count++;
		r->groups[g - 1].rss_kib += rss_kib;
		r->total_kib += rss_kib;
	}

	qsort(r->groups, g, sizeof(r->groups[0]), cmp_group);
	r->ngroups = g;
	return 0;
}

static int report_finish(struct report *r, FILE *out)
{
	free(r->groups);
	return ferror(out) ? -1 : 0;
}

/*
 * RFC 8259 string. Reads at most max bytes, so a non-NUL-terminated comm
 * can't overrun. Anything outside printable ASCII becomes \u00XX: comm is
 * arbitrary bytes and the output must stay valid UTF-8.
 */
static void json_put_str(FILE *out, const char *s, size_t max)
{
	fputc('"', out);
	for (size_t i = 0; i < max && s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c == '"' || c == '\\') {
			fputc('\\', out);
			fputc(c, out);
		} else if (c < 0x20 || c >= 0x7f) {
			fprintf(out, "\\u%04x", c);
		} else {
			fputc(c, out);
		}
	}
	fputc('"', out);
}

int report_tree(struct oom_blame_task_info *tasks, size_t n,
		const struct container_cache *cache, FILE *out)
{
	struct report r;

	if (n == 0) {
		return 0;
	}
	if (report_prepare(tasks, n, cache, &r) < 0) {
		return -1;
	}

	fprintf(out, "OOM %" PRIu64 ": %zu tasks in %zu cgroups, %" PRIu64 " KiB RSS\n",
		(uint64_t)tasks[0].hdr.oom_id, n, r.ngroups, r.total_kib);
	fprintf(out, TREE_HDR_FMT, "PID", "COMM", "RSS_KiB", "%", "ANON_KiB", "FILE_KiB",
		"SHMEM_KiB", "SWAP_KiB", "PGTBL_KiB", "ADJ", "BADNESS", "UID");

	for (size_t g = 0; g < r.ngroups; g++) {
		const struct cgroup_group *grp = &r.groups[g];

		if (grp->container) {
			fprintf(out, "docker:%.*s", SHORT_ID_LEN, grp->container);
		} else {
			fprintf(out, "cgroup:%" PRIu64, grp->cgroup_id);
		}
		fprintf(out, "  (%zu tasks, %" PRIu64 " KiB, %.1f%%)\n",
			grp->count, grp->rss_kib, pct(grp->rss_kib, r.total_kib));

		for (size_t i = 0; i < grp->count; i++) {
			const struct oom_blame_task_info *t = &tasks[grp->start + i];
			struct task_mem_kib m;
			char badness[24] = "ineligible";

			if (!t->scored) {
				snprintf(badness, sizeof(badness), "n/a");
			} else if (task_eligible(t)) {
				snprintf(badness, sizeof(badness), "%" PRId64, (int64_t)t->badness);
			}
			task_mem_kib(t, r.page_kib, &m);
			fprintf(out, TREE_ROW_FMT, i + 1 == grp->count ? "└─" : "├─",
				t->tgid, (int)sizeof(t->comm), t->comm,
				m.rss, pct(m.rss, r.total_kib), m.anon, m.file, m.shmem,
				m.swap, m.pgtables, t->oom_score_adj, badness, t->uid,
				killed_label(t));
		}
	}

	return report_finish(&r, out);
}

int report_json(struct oom_blame_task_info *tasks, size_t n,
		const struct container_cache *cache, FILE *out)
{
	struct report r;

	if (n == 0) {
		return 0;
	}
	if (report_prepare(tasks, n, cache, &r) < 0) {
		return -1;
	}

	/* %.1f is locale-dependent: this relies on never calling setlocale(LC_NUMERIC). */
	fprintf(out, "{\"oom_id\":%" PRIu64 ",\"total_rss_kib\":%" PRIu64 ",\"cgroups\":[",
		(uint64_t)tasks[0].hdr.oom_id, r.total_kib);

	for (size_t g = 0; g < r.ngroups; g++) {
		const struct cgroup_group *grp = &r.groups[g];

		fprintf(out, "%s{\"cgroup_id\":%" PRIu64 ",\"container\":",
			g ? "," : "", grp->cgroup_id);
		if (grp->container) {
			json_put_str(out, grp->container, CONTAINER_ID_LEN);
		} else {
			fputs("null", out);
		}
		fprintf(out, ",\"rss_kib\":%" PRIu64 ",\"pct\":%.1f,\"tasks\":[",
			grp->rss_kib, pct(grp->rss_kib, r.total_kib));

		for (size_t i = 0; i < grp->count; i++) {
			const struct oom_blame_task_info *t = &tasks[grp->start + i];
			struct task_mem_kib m;

			task_mem_kib(t, r.page_kib, &m);
			fprintf(out, "%s{\"pid\":%" PRIu32 ",\"tgid\":%" PRIu32 ",\"ppid\":%" PRIu32
				",\"uid\":%" PRIu32 ",\"comm\":",
				i ? "," : "", t->pid, t->tgid, t->ppid, t->uid);
			json_put_str(out, t->comm, sizeof(t->comm));
			fprintf(out, ",\"rss_kib\":%" PRIu64 ",\"pct\":%.1f,\"anon_kib\":%" PRIu64
				",\"file_kib\":%" PRIu64 ",\"shmem_kib\":%" PRIu64 ",\"swap_kib\":%" PRIu64
				",\"pgtables_kib\":%" PRIu64 ",\"oom_score_adj\":%d,\"boot_ns\":%" PRIu64
				",\"killed\":%s",
				m.rss, pct(m.rss, r.total_kib), m.anon, m.file, m.shmem, m.swap,
				m.pgtables, t->oom_score_adj, (uint64_t)t->boot_ns,
				t->killed ? "true" : "false");
			if (!t->scored) {
				fputs(",\"eligible\":null,\"badness\":null}", out);
			} else if (task_eligible(t)) {
				fprintf(out, ",\"eligible\":true,\"badness\":%" PRId64 "}",
					(int64_t)t->badness);
			} else {
				fputs(",\"eligible\":false,\"badness\":null}", out);
			}
		}
		fputs("]}", out);
	}
	fputs("]}\n", out);

	return report_finish(&r, out);
}
