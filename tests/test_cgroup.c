// SPDX-License-Identifier: MIT OR GPL-2.0
/* Unit tests for src/cgroup.c, run against fake cgroup trees in $TMPDIR. */
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "cgroup.h"
#include "test_util.h"

#define FAKE_ID "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

/* Each test builds its own fixture, runs the code under test, asserts, and
 * cleans up. Tests must not depend on each other or on run order. */

static void test_finds_docker_scope(void)
{
    char root[PATH_MAX];
    fixture_create(root, sizeof(root));
    fixture_mkdir(root, "docker-" FAKE_ID ".scope");

    static struct container_cache cache;
    assert(container_cache_update(&cache, root) == 1);
    assert(cache.count == 1);
    assert(strcmp(cache.entries[0].id, FAKE_ID) == 0);
    assert(cache.entries[0].cgroup_id == fixture_inode(root, "docker-" FAKE_ID ".scope"));

    fixture_destroy(root);
}

static void test_ignores_non_scope_entries(void)
{
    char root[PATH_MAX];
    fixture_create(root, sizeof(root));
    fixture_mkdir(root, "docker.service");

    static struct container_cache cache;
    assert(container_cache_update(&cache, root) == 0);
    assert(cache.count == 0);

    fixture_destroy(root);
}

/* To add a test: write a static void test_x(void) above, list it here. */
static const struct {
    const char *name;
    void (*fn)(void);
} tests[] = {
    { "finds_docker_scope", test_finds_docker_scope },
    { "ignores_non_scope_entries", test_ignores_non_scope_entries },
};

int main(void)
{
    size_t n = sizeof(tests) / sizeof(tests[0]);

    for (size_t i = 0; i < n; i++) {
        printf("%-40s ", tests[i].name);
        fflush(stdout);
        tests[i].fn(); /* a failed assert aborts here and names the line */
        printf("ok\n");
    }
    printf("%zu/%zu passed\n", n, n);
    return 0;
}
