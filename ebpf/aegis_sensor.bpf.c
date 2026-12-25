// SPDX-License-Identifier: MIT OR Apache-2.0
// Aegis-Guard Beta Linux eBPF Kernel Sensor (CO-RE Skeleton)
//
// Captures short-lived execve, outbound connect, and ptrace events inside
// the Linux kernel via a BPF ring buffer so fast attacks cannot hide
// between user-space /proc polling ticks.
//
// Build on Linux kernel >= 5.8 with BTF enabled:
//   make -C ebpf

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

enum aegis_event_kind {
    AEGIS_EVT_EXECVE  = 1,
    AEGIS_EVT_CONNECT = 2,
    AEGIS_EVT_PTRACE  = 3,
};

struct aegis_event {
    __u64 ts_ns;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 kind;
    char  comm[16];
    char  detail[96];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // 1 MiB ring buffer
} aegis_events SEC(".maps");

static __always_inline void emit_event(__u32 kind, const char *detail_ptr, __u32 detail_len)
{
    struct aegis_event *e = bpf_ringbuf_reserve(&aegis_events, sizeof(*e), 0);
    if (!e) {
        return;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->ts_ns = bpf_ktime_get_ns();
    e->pid   = (__u32)(pid_tgid >> 32);
    e->ppid  = 0;
    e->uid   = (__u32)bpf_get_current_uid_gid();
    e->kind  = kind;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    if (detail_ptr && detail_len > 0) {
        bpf_probe_read_user_str(&e->detail, sizeof(e->detail), detail_ptr);
    } else {
        e->detail[0] = '\0';
    }

    bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(struct trace_event_raw_sys_enter *ctx)
{
    const char *filename = (const char *)ctx->args[0];
    emit_event(AEGIS_EVT_EXECVE, filename, sizeof(((struct aegis_event *)0)->detail));
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx)
{
    emit_event(AEGIS_EVT_CONNECT, NULL, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int handle_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    emit_event(AEGIS_EVT_PTRACE, NULL, 0);
    return 0;
}
