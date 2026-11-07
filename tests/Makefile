# SPDX-License-Identifier: MIT OR GPL-2.0
# Unit tests. Run with `make -C tests` (or `make test` once the top-level
# Makefile delegates here). Each test_<module> binary links src/<module>.c.

SRC   := ../src
BUILD := ../build/tests

CC      ?= cc
CFLAGS  := -std=c11 -D_POSIX_C_SOURCE=200809L -g -O1 -Wall -Wextra -Wshadow -I$(SRC) -I.
# -UNDEBUG: the tests rely on assert(), so never let NDEBUG compile it out.
CFLAGS  += -UNDEBUG -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS := -fsanitize=address,undefined

TESTS := test_cgroup

# test_<module> = test_<module>.c + test_util.c + src/<module>.c
$(BUILD)/test_cgroup: test_cgroup.c test_util.c $(SRC)/cgroup.c

.PHONY: all run clean
all: run

run: $(addprefix $(BUILD)/,$(TESTS))
	@set -e; for t in $^; do echo "== $$t"; $$t; done

$(BUILD)/%: | $(BUILD)
	$(CC) $(CFLAGS) $(filter %.c,$^) -o $@ $(LDFLAGS)

$(BUILD):
	mkdir -p $@

clean:
	rm -rf $(BUILD)
