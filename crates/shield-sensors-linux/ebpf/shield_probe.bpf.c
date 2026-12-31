// SPDX-License-Identifier: Apache-2.0
// SHIELD-Prime CO-RE probe. Captures process execution, ptrace attempts, and
// IPv4 connect syscall attempts. It does not inspect packet payloads.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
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
    __u8  dst_ipv4[4];
    char  comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_counter SEC(".maps");

static __always_inline void inc_dropped(void)
{
    __u32 key = 0;
    __u64 *count = bpf_map_lookup_elem(&dropped_counter, &key);
    if (count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline struct shield_bpf_event *new_event(__u16 event_type)
{
    struct shield_bpf_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        inc_dropped();
        return 0;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u64 uid_gid = bpf_get_current_uid_gid();
    event->ts_ns = bpf_ktime_get_ns();
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->ppid = BPF_CORE_READ(task, real_parent, tgid);
    event->uid = (__u32)uid_gid;
    event->euid = BPF_CORE_READ(task, cred, euid.val);
    event->event_type = event_type;
    event->dst_port = 0;
    __builtin_memset(event->dst_ipv4, 0, sizeof(event->dst_ipv4));
    bpf_get_current_comm(event->comm, sizeof(event->comm));
    return event;
}

SEC("tp/sched/sched_process_exec")
int handle_exec(void *ctx)
{
    (void)ctx;
    struct shield_bpf_event *event = new_event(SHIELD_EV_EXEC);
    if (!event)
        return 0;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("tp/syscalls/sys_enter_ptrace")
int handle_ptrace(void *ctx)
{
    (void)ctx;
    struct shield_bpf_event *event = new_event(SHIELD_EV_PTRACE);
    if (!event)
        return 0;
    bpf_ringbuf_submit(event, 0);
    return 0;
}

/* Raw tracepoint context shared by syscall tracepoints on supported Linux ABIs. */
struct trace_event_raw_sys_enter {
    __u16 common_type;
    __u8 common_flags;
    __u8 common_preempt_count;
    __s32 common_pid;
    long id;
    unsigned long args[6];
};

struct shield_sockaddr_in {
    __u16 family;
    __u16 port;
    __u32 addr;
    __u8 zero[8];
};

SEC("tp/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx)
{
    /* sockaddr pointer and length are args[1] and args[2] for connect(2). */
    if (ctx->args[2] < sizeof(struct shield_sockaddr_in))
        return 0;

    struct shield_sockaddr_in addr = {};
    if (bpf_probe_read_user(&addr, sizeof(addr), (void *)ctx->args[1]) != 0)
        return 0;
    if (addr.family != 2) /* AF_INET */
        return 0;

    struct shield_bpf_event *event = new_event(SHIELD_EV_CONNECT);
    if (!event)
        return 0;
    event->dst_port = __builtin_bswap16(addr.port);
    __builtin_memcpy(event->dst_ipv4, &addr.addr, sizeof(event->dst_ipv4));
    bpf_ringbuf_submit(event, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
