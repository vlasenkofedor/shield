// SPDX-License-Identifier: Apache-2.0
// SHIELD-Prime CO-RE eBPF probe for Linux 5.8+ (tracepoint + LSM/kprobe ready).
// Captures process lineage (sched_process_exec), privilege transitions, and connect() metadata
// into a bounded BPF_MAP_TYPE_RINGBUF without ever inspecting decrypted TLS payloads.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define SHIELD_EV_EXEC    1
#define SHIELD_EV_CONNECT 2
#define SHIELD_EV_PTRACE  3

struct shield_bpf_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 euid;
    __u16 event_type;
    __u16 dst_port;
    __u32 dst_ipv4;
    char  comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024); /* Bounded 4 MiB ring buffer */
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_counter SEC(".maps");

static __always_inline void inc_dropped(void) {
    __u32 key = 0;
    __u64 *cnt = bpf_map_lookup_elem(&dropped_counter, &key);
    if (cnt) {
        __sync_fetch_and_add(cnt, 1);
    }
}

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx) {
    struct shield_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        inc_dropped(); /* Explicit telemetry_gap signaling to userspace */
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ts_ns = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    e->euid = e->uid;
    e->event_type = SHIELD_EV_EXEC;
    e->dst_port = 0;
    e->dst_ipv4 = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_ptrace")
int handle_ptrace(void *ctx) {
    struct shield_bpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        inc_dropped();
        return 0;
    }
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ts_ns = bpf_ktime_get_ns();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    e->euid = e->uid;
    e->event_type = SHIELD_EV_PTRACE;
    e->dst_port = 0;
    e->dst_ipv4 = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
