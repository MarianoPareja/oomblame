/* SPDX-License-Identifier: MIT OR GPL-2.0 */
/* Shared helpers for unit tests: temporary directory fixtures. */
#ifndef OOMBLAME_TEST_UTIL_H
#define OOMBLAME_TEST_UTIL_H

#include <stddef.h>
#include <stdint.h>

/* Create a fresh, empty directory under $TMPDIR (or /tmp) and write its
 * path into buf. Aborts the test on failure. */
void fixture_create(char *buf, size_t len);

/* Create root/relpath as a directory (parents must already exist). */
void fixture_mkdir(const char *root, const char *relpath);

/* Inode number of root/relpath: what the code under test should report as
 * the cgroup ID for that directory. */
uint64_t fixture_inode(const char *root, const char *relpath);

/* Recursively delete the fixture directory. */
void fixture_destroy(const char *root);

#endif /* OOMBLAME_TEST_UTIL_H */
