// SPDX-License-Identifier: GPL-2.0
// 场景4：内存压力探针（用户态缺页 + 大块 mmap + OOM victim）
// 移植自 dev/yu 617582c（2026-12-06 合入 main，include 由 stage2.h 对齐为 events.h；逻辑零改动）
//
// 数据流（契约 v1.6）：缺页/大块 mmap 走 counts map 累计（PERCPU_HASH，按进程实例），
//   加载器每窗口差分输出 mem_metric 行；仅 OOM victim 走 ringbuf 事件行。
//   - tp/exceptions/page_fault_user：按进程实例（pid + leader start_boottime 防复用）累计缺页
//   - tp/syscalls/sys_enter_mmap / sys_exit_mmap：≥1MiB 大块申请按 TID 配对（字节数/失败单独统计）
//   - tp_btf/mark_victim：OOM victim 事件（ringbuf）；fentry/fexit out_of_memory 提供
//     cgroup/global 范围上下文（BTF 不可用时自动降级为 scope=unknown，不伪造）
// 全量上报（无阈值过滤）：判定逻辑在 Python 引擎层（规则外置），探针只做采集
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "events.h"
char LICENSE[] SEC("license") = "GPL";
const volatile __u32 target_pid, ignored_pid;
// .bss 与加载器 mem_health 一一对应，区分累计表不足和临时配对失败。
struct {
    __u64 totals_failed, ringbuf_dropped, mmap_failed, totals_full;
} health;

// map 布局（原 stage2.h 内联；key 显式 pad 成员恒置 0，防 hash padding 陷阱）
#define P2_ROWS 4096
struct p2_process {
    unsigned long long start_ns;
    unsigned int pid, pad;
};
struct p2_mem_stats {
    struct ev_common c;
    unsigned long long faults, mmap_calls, mmap_bytes, mmap_failures, addr;
};
struct p2_mmap {
    struct p2_process process;
    unsigned long long length;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH); __uint(max_entries, P2_ROWS);
    __type(key, struct p2_process); __type(value, struct p2_mem_stats);
} totals SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 16384);
    __type(key, __u32); __type(value, struct p2_mmap);
} mmaps SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 256 * 1024); } events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 64);
    __type(key, __u64); __type(value, __u32);
} oom_contexts SEC(".maps");

SEC("fentry/out_of_memory")
int BPF_PROG(oom_enter, struct oom_control *oc)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct mem_cgroup *memcg = NULL;
    if (BPF_CORE_READ_INTO(&memcg, oc, memcg)) return 0;
    __u32 scope = memcg ? OSMEDIC_OOM_CGROUP : OSMEDIC_OOM_GLOBAL;
    bpf_map_update_elem(&oom_contexts, &key, &scope, BPF_ANY);
    return 0;
}

SEC("fexit/out_of_memory")
int BPF_PROG(oom_exit)
{
    __u64 key = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&oom_contexts, &key);
    return 0;
}

static __always_inline struct p2_mem_stats *stats(struct p2_process *key)
{
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct p2_mem_stats zero = {}, *s;
    key->pid = bpf_get_current_pid_tgid() >> 32;
    if (key->pid == ignored_pid || (target_pid && key->pid != target_pid)) return 0;
    key->start_ns = BPF_CORE_READ(task, group_leader, start_boottime);
    s = bpf_map_lookup_elem(&totals, key);
    if (!s) {
        long rc = bpf_map_update_elem(&totals, key, &zero, BPF_NOEXIST);
        s = bpf_map_lookup_elem(&totals, key);
        if (!s) {
            __sync_fetch_and_add(&health.totals_failed, 1);
            // Linux HASH map 达到 max_entries 时返回 -E2BIG。
            if (rc == -7) __sync_fetch_and_add(&health.totals_full, 1);
            return 0;
        }
    }
    s->c.ts_ns = bpf_ktime_get_ns();
    s->c.pid = key->pid;
    s->c.uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(s->c.comm, sizeof(s->c.comm));
    return s;
}

SEC("tp/exceptions/page_fault_user")
int fault(struct trace_event_raw_x86_exceptions *ctx)
{
    struct p2_process key = {};
    struct p2_mem_stats *s = stats(&key);
    if (s) { s->faults++; s->addr = ctx->address; }
    return 0;
}

SEC("tp/syscalls/sys_enter_mmap")
int mmap_enter(struct trace_event_raw_sys_enter *ctx)
{
    struct p2_process key = {};
    struct p2_mem_stats *s;
    struct p2_mmap m = {};
    __u32 tid = bpf_get_current_pid_tgid();
    if (ctx->args[1] < (1 << 20)) return 0;
    s = stats(&key);
    if (!s) return 0;
    s->mmap_calls++;
    s->mmap_bytes += ctx->args[1];
    m.process = key; m.length = ctx->args[1];
    if (bpf_map_update_elem(&mmaps, &tid, &m, BPF_ANY))
        __sync_fetch_and_add(&health.mmap_failed, 1);
    return 0;
}

SEC("tp/syscalls/sys_exit_mmap")
int mmap_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u32 tid = bpf_get_current_pid_tgid();
    struct p2_mmap *m = bpf_map_lookup_elem(&mmaps, &tid);
    if (!m) return 0;
    if (ctx->ret < 0 && ctx->ret >= -4095) {
        struct p2_mem_stats *s = bpf_map_lookup_elem(&totals, &m->process);
        if (s) s->mmap_failures++;
    }
    bpf_map_delete_elem(&mmaps, &tid);
    return 0;
}

// 2026-12-06 移植修正（本机内核 6.6.0-145 实测）：mark_victim 的 TP_PROTO 是
// (struct task_struct *task)，tp_btf 不做参数类型核对——原实现按 int pid 绑定
// 读到的是指针低 32 位（dmesg 真实 victim=21998 vs 探针报 25107136）。
// 改为绑定 task_struct 后 BPF_CORE_READ(task, pid)；fentry/fexit oom 上下文
// 有 BTF 类型核对不受此坑影响（scope=cgroup 实测正常）。
SEC("tp_btf/mark_victim")
int BPF_PROG(oom, struct task_struct *task)
{
    int pid = BPF_CORE_READ(task, pid);
    if (target_pid && (__u32)pid != target_pid) return 0;
    struct ev_mem *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&health.ringbuf_dropped, 1);
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    e->c.ts_ns = bpf_ktime_get_ns(); e->c.pid = pid; e->kind = 1;
    __u64 key = bpf_get_current_pid_tgid();
    __u32 *scope = bpf_map_lookup_elem(&oom_contexts, &key);
    if (scope) e->oom_scope = *scope;
    /* tracepoint 只给 victim PID；禁止从 current 伪造 victim 的 uid/comm。 */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp/sched/sched_process_exit")
int cleanup(void *ctx)
{
    __u32 tid = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&mmaps, &tid);
    return 0;
}
