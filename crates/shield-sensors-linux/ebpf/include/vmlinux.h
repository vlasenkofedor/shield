#ifndef __SHIELD_MINIMAL_VMLINUX_H__
#define __SHIELD_MINIMAL_VMLINUX_H__

/*
 * Minimal CO-RE type declarations used by shield_probe.bpf.c.
 * Field offsets are relocated against the running kernel's BTF at load time.
 */
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef int __s32;
typedef long long __s64;
typedef unsigned short __be16;
typedef unsigned int __be32;
typedef __u32 __wsum;
typedef int pid_t;

enum bpf_map_type {
    BPF_MAP_TYPE_ARRAY = 2,
    BPF_MAP_TYPE_RINGBUF = 27,
};

typedef struct {
    __u32 val;
} kuid_t;

struct cred {
    kuid_t euid;
} __attribute__((preserve_access_index));

struct task_struct {
    struct task_struct *real_parent;
    struct cred *cred;
    pid_t tgid;
    char comm[16];
} __attribute__((preserve_access_index));

#endif
