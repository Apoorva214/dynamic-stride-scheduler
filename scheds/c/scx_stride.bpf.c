/* SPDX-License-Identifier: GPL-2.0 */
/*
 * A stride scheduler.
 *
 * By default, it operates as a stride global weighted vtime scheduler and can
 * be switched to FIFO scheduling. It also demonstrates the following niceties.
 *
 * - Statistics tracking how many tasks are queued to local and global dsq's.
 * - Termination notification for userspace.
 *
 * While very stride, this scheduler should work reasonably well on CPUs with a
 * uniform L3 cache topology. While preemption is not implemented, the fact that
 * the scheduling queue is shared across all CPUs means that whatever is at the
 * front of the queue is likely to be executed fairly quickly given enough
 * number of CPUs. The FIFO scheduling mode may be beneficial to some workloads
 * but comes with the usual problems with FIFO scheduling where saturating
 * threads can easily drown out interactive ones.
 *
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 * Copyright (c) 2022 Tejun Heo <tj@kernel.org>
 * Copyright (c) 2022 David Vernet <dvernet@meta.com>
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#define BASE_TICKETS 100
#define MIN_TICKETS 25
#define MAX_TICKETS 400
#define STRIDE_SCALE 1000000000ULL

struct task_ctx {
    u64 pass;
    u64 tickets;
    u64 base_tickets;
    u64 runtime_ewma;
    u64 last_start;
    s32 last_cpu;
};

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct task_ctx);
} task_ctx_stor SEC(".maps");

const volatile bool fifo_sched;

#define MAX_CPUS 256

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u64));
    __uint(max_entries, MAX_CPUS);
} cpu_vtime SEC(".maps");

UEI_DEFINE(uei);

/*
 * Built-in DSQs such as SCX_DSQ_GLOBAL cannot be used as priority queues
 * (meaning, cannot be dispatched to with scx_bpf_dsq_insert_vtime()). We
 * therefore create a separate DSQ with ID 0 that we dispatch to and consume
 * from. If scx_stride only supported global FIFO scheduling, then we could just
 * use SCX_DSQ_GLOBAL.
 */

#define CPU_DSQ_BASE 0x1000

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
	__uint(max_entries, 2);			/* [local, global] */
} stats SEC(".maps");

static void stat_inc(u32 idx)
{
	u64 *cnt_p = bpf_map_lookup_elem(&stats, &idx);
	if (cnt_p)
		(*cnt_p)++;
}

s32 BPF_STRUCT_OPS(stride_select_cpu, struct task_struct *p,
                   s32 prev_cpu, u64 wake_flags)
{
    bool is_idle = false;
    s32 cpu;

    cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
    if (is_idle)
        stat_inc(0);

    return cpu;
}

void BPF_STRUCT_OPS(stride_enqueue, struct task_struct *p, u64 enq_flags)
{
    struct task_ctx *t;
    s32 cpu = scx_bpf_task_cpu(p);
    u32 key;
    u32 old_key;
    u64 *dst_vtime;
    u64 *src_vtime;
    u64 vtime;

    t = bpf_task_storage_get(&task_ctx_stor, p, 0,
                             BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!t)
        return;

    if (cpu < 0 || cpu >= scx_bpf_nr_cpu_ids())
        cpu = 0;

    key = cpu;
    dst_vtime = bpf_map_lookup_elem(&cpu_vtime, &key);
    if (!dst_vtime)
        return;

    if (!t->tickets) {
        t->tickets = BASE_TICKETS;
        t->base_tickets = BASE_TICKETS;
        t->runtime_ewma = 0;
        t->pass = *dst_vtime;
        t->last_cpu = cpu;
    } else if (t->last_cpu != cpu) {
        if (t->last_cpu >= 0 &&
            t->last_cpu < scx_bpf_nr_cpu_ids()) {
            old_key = t->last_cpu;
            src_vtime = bpf_map_lookup_elem(&cpu_vtime, &old_key);

            if (src_vtime && t->pass > *src_vtime)
                t->pass = *dst_vtime + (t->pass - *src_vtime);
            else
                t->pass = *dst_vtime;
        } else {
            t->pass = *dst_vtime;
        }

        t->last_cpu = cpu;
    }

    vtime = t->pass;

    if (time_before(vtime, *dst_vtime))
        vtime = *dst_vtime;

    stat_inc(1);

    scx_bpf_dsq_insert_vtime(p, CPU_DSQ_BASE + cpu,
                             SCX_SLICE_DFL, vtime, enq_flags);
}

void BPF_STRUCT_OPS(stride_dispatch, s32 cpu, struct task_struct *prev)
{
    s32 i;
    u32 nr_cpus = scx_bpf_nr_cpu_ids();

    /* First, dispatch from this CPU's own queue. */
    if (scx_bpf_dsq_move_to_local(CPU_DSQ_BASE + cpu))
        return;

    /* If empty, try stealing work from another CPU's queue. */
    bpf_for(i, 0, nr_cpus) {
        if (i == cpu)
            continue;

        if (scx_bpf_dsq_move_to_local(CPU_DSQ_BASE + i))
            return;
    }
}

void BPF_STRUCT_OPS(stride_running, struct task_struct *p)
{
    struct task_ctx *t;
    s32 cpu = bpf_get_smp_processor_id();
    u32 key = cpu;
    u32 old_key;
    u64 *dst_vtime;
    u64 *src_vtime;

    t = bpf_task_storage_get(&task_ctx_stor, p, 0, 0);
    if (!t)
        return;

    dst_vtime = bpf_map_lookup_elem(&cpu_vtime, &key);
    if (!dst_vtime)
        return;

    if (t->last_cpu != cpu) {
        if (t->last_cpu >= 0 &&
            t->last_cpu < scx_bpf_nr_cpu_ids()) {
            old_key = t->last_cpu;
            src_vtime = bpf_map_lookup_elem(&cpu_vtime, &old_key);

            if (src_vtime && t->pass > *src_vtime)
                t->pass = *dst_vtime + (t->pass - *src_vtime);
            else
                t->pass = *dst_vtime;
        } else {
            t->pass = *dst_vtime;
        }
    }

    if (time_before(*dst_vtime, t->pass))
        *dst_vtime = t->pass;

    t->last_cpu = cpu;
    t->last_start = bpf_ktime_get_ns();
}

void BPF_STRUCT_OPS(stride_stopping, struct task_struct *p, bool runnable)
{
    struct task_ctx *t;
    u64 runtime;
    u64 old_tickets;
    s32 cpu = bpf_get_smp_processor_id();
    u32 key = cpu;
    u64 *vtime;

    t = bpf_task_storage_get(&task_ctx_stor, p, 0, 0);
    if (!t || !t->tickets)
        return;

    old_tickets = t->tickets;

    runtime = bpf_ktime_get_ns() - t->last_start;

    t->pass += (runtime * STRIDE_SCALE) / t->tickets;

    t->runtime_ewma =
        (3 * t->runtime_ewma + runtime) / 4;

    if (t->runtime_ewma < SCX_SLICE_DFL / 4) {
        t->tickets += t->base_tickets / 8;
    } else if (t->runtime_ewma > SCX_SLICE_DFL * 3 / 4) {
        t->tickets -= t->base_tickets / 8;
    }

    if (t->tickets < MIN_TICKETS)
        t->tickets = MIN_TICKETS;

    if (t->tickets > MAX_TICKETS)
        t->tickets = MAX_TICKETS;

    if (old_tickets != t->tickets)
        bpf_printk("STRIDE pid=%d tickets=%llu",
                   p->pid, t->tickets);

    vtime = bpf_map_lookup_elem(&cpu_vtime, &key);
    if (vtime && time_before(*vtime, t->pass))
        *vtime = t->pass;
}


void BPF_STRUCT_OPS(stride_enable, struct task_struct *p)
{
    s32 cpu = scx_bpf_task_cpu(p);
    u32 key = cpu;
    u64 *vtime;

    vtime = bpf_map_lookup_elem(&cpu_vtime, &key);
    if (vtime)
        p->scx.dsq_vtime = *vtime;
    else
        p->scx.dsq_vtime = 0;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(stride_init)
{
    s32 cpu;
    u32 nr_cpus = scx_bpf_nr_cpu_ids();

    if (nr_cpus > MAX_CPUS)
        return -EINVAL;

    bpf_for(cpu, 0, nr_cpus) {
        s32 ret = scx_bpf_create_dsq(CPU_DSQ_BASE + cpu, -1);
        if (ret)
            return ret;
    }

    return 0;
}

void BPF_STRUCT_OPS(stride_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(stride_ops,
	       .select_cpu		= (void *)stride_select_cpu,
	       .enqueue			= (void *)stride_enqueue,
	       .dispatch		= (void *)stride_dispatch,
	       .running			= (void *)stride_running,
	       .stopping		= (void *)stride_stopping,
	       .enable			= (void *)stride_enable,
	       .init			= (void *)stride_init,
	       .exit			= (void *)stride_exit,
	       .name			= "stride");
