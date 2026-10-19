// SPDX-License-Identifier: MIT OR GPL-2.0

// Kernel-side BPF program: hooks the OOM path and sends a snapshot of each
// candidate task to user space through a ring buffer.
