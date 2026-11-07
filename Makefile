# SPDX-License-Identifier: MIT OR GPL-2.0
# Pipeline: vmlinux.h -> oomblame.bpf.o -> oomblame.skel.h -> oomblame.

SRC   := src
BUILD := build

CLANG      ?= clang
BPFTOOL    ?= bpftool
PKG_CONFIG ?= pkg-config

# BPF_PROG() reads arguments from registers, which are arch-specific.
ARCH := $(shell uname -m | sed -e 's/x86_64/x86/' -e 's/aarch64/arm64/')

# Tunable; required flags live in their own variables so overriding these
# never drops them.
CFLAGS     ?= -O2 -g
BPF_CFLAGS ?= -O2 -g

STD      := -std=c11 -D_POSIX_C_SOURCE=200809L
WARNINGS := -Wall -Wextra -Wshadow
# No -Wextra: BPF_PROG() generates an unused `ctx` parameter.
BPF_WARNINGS := -Wall
CPPFLAGS += -I$(SRC) -MMD -MP
LDLIBS   += $(shell $(PKG_CONFIG) --libs libbpf)

OBJS := $(BUILD)/oomblame.o $(BUILD)/cgroup.o $(BUILD)/report.o
BIN  := $(BUILD)/oomblame

.PHONY: all test clean
.DELETE_ON_ERROR:

all: $(BIN)

$(BUILD)/vmlinux.h: | $(BUILD)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

# -isystem keeps vmlinux.h's warnings out of our output.
$(BUILD)/oomblame.bpf.o: $(SRC)/oomblame.bpf.c $(BUILD)/vmlinux.h
	$(CLANG) $(BPF_CFLAGS) $(BPF_WARNINGS) -target bpf -D__TARGET_ARCH_$(ARCH) \
		$(CPPFLAGS) -isystem $(BUILD) -c $< -o $@

$(BUILD)/oomblame.skel.h: $(BUILD)/oomblame.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

# Generated header: -MMD can't see it until after the first build.
$(BUILD)/oomblame.o: $(BUILD)/oomblame.skel.h

$(BUILD)/%.o: $(SRC)/%.c | $(BUILD)
	$(CC) $(STD) $(CFLAGS) $(WARNINGS) $(CPPFLAGS) -c $< -o $@

$(BIN): $(OBJS)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)

$(BUILD):
	mkdir -p $@

test:
	$(MAKE) -C tests run

clean:
	rm -rf $(BUILD)

-include $(OBJS:.o=.d) $(BUILD)/oomblame.bpf.d
