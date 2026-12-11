# Dynamic Stride Scheduler using Linux sched_ext

## Overview

This project implements a Dynamic Stride Scheduler using Linux sched_ext and eBPF.

It uses proportional-share scheduling through virtual pass values and dynamically adjusts task ticket allocations based on runtime behavior using an exponentially weighted moving average (EWMA).

It uses per-CPU dispatch queues to reduce contention.

## Features

- Stride-based proportional-share scheduling
- Dynamic ticket adjustment using runtime EWMA
- Ticket bounds: 25–400
- Per-CPU dispatch queues
- Virtual pass adjustment during CPU migration
- Implemented using C, eBPF, and Linux sched_ext

## Requirements

- Linux kernel with CONFIG_SCHED_CLASS_EXT=y
- BTF support
- Clang/LLVM and bpftool
- libbpf and required build dependencies
- Git and internet access for the initial build
- Root privileges to load and run the scheduler

Developed and tested on Ubuntu Server ARM64, Linux kernel 7.0.0-43-generic, with 4 vCPUs and 8 GB RAM.

## Build Instructions

Clone this repository:

    git clone https://github.com/Apoorva214/dynamic-stride-scheduler.git
    cd dynamic-stride-scheduler

Build the scheduler:

    chmod +x build.sh
    ./build.sh

The build script downloads the required upstream build environment at a pinned commit and builds the scheduler.

Executable:

    .deps/scx-c-examples/build/scheds/c/scx_stride

## Run Instructions

Start the scheduler:

    sudo ./.deps/scx-c-examples/build/scheds/c/scx_stride

In another terminal, verify activation:

    cat /sys/kernel/sched_ext/state
    cat /sys/kernel/sched_ext/root/ops

Expected output:

    enabled
    stride

Stop the scheduler using Ctrl+C.

## Dynamic Ticket Verification

Monitor kernel trace output:

    sudo cat /sys/kernel/tracing/trace_pipe

In another terminal, run a CPU-bound workload:

    yes > /dev/null &

Stop it using:

    kill %1

Observe the scheduler's ticket adjustment messages.

## Benchmark

Run:

    perf bench sched messaging -g 10 -l 1000

Average execution times from five runs:

| Scheduler | Average execution time |
|---|---:|
| EEVDF | 1.185 seconds |
| Dynamic Stride | 1.253 seconds |
| scx_simple | 1.407 seconds |

Lower execution time indicates better performance for this benchmark. These results apply only to the tested workload and VM configuration.

## Source Files

- scheds/c/scx_stride.bpf.c — BPF scheduling policy and dispatch logic
- scheds/c/scx_stride.c — Userspace scheduler loader
- Makefile — Build configuration
- scheds/c/Makefile — Scheduler build target
- build.sh — Recreates the pinned upstream build environment

## Notes

This is an experimental scheduler. Test it in a virtual machine rather than a production system.
