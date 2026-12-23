// 探针（场景6）：网络服务延迟 —— connect / sendto→recvfrom 配对计时
// 挂载点（5 个程序）：
//   syscalls/sys_enter_connect   —— 解析 sockaddr(AF_INET)，记起始时刻/目的（TCP 建连，gRPC/LDAP 类）
//   syscalls/sys_exit_connect    —— 配对算建连耗时，>= 阈值才上报
//   syscalls/sys_enter_sendto    —— 解析 sockaddr(AF_INET)，记查询发出时刻（UDP 请求-响应，DNS 类）
//   syscalls/sys_exit_recvfrom   —— 配对算请求→响应往返，>= 阈值才上报
//   sched/sched_process_exit     —— 清理孤儿记录（线程死在配对中）
// 降维声明：只做赛题"eBPF 实时监控服务性能"；加速/双端缓存/KVM 优化不在范围。
// 设计详见 docs/过程性文档/开发指南_场景6_网络服务延迟.md
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define AF_INET 2
#define OP_CONNECT 0
#define OP_QUERY   1

#include "events.h"

// 运行时配置：沿用场景5 唯一 .rodata 约定（加载器 load 前整体改写实现 CLI 调参）
struct cfg {
    unsigned long long threshold_ns;
    unsigned int target_pid;     // 0 = 不过滤
};
const volatile struct cfg cfg = {
    .threshold_ns = 100000,      // 默认 100µs：过滤环回快速往返（基线零事件）
    .target_pid = 0,
};

// ringbuf 丢弃计数（.bss 全局变量）：加载器退出前读取，输出 health 行
__u64 ringbuf_dropped;

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// 配对表：tid → 起始时刻与目的（一个线程同一时刻只有一个在途 connect / 未应答查询）
struct net_start {
    unsigned long long ts_ns;
    unsigned long long process_start_ns;
    unsigned int dport;
    unsigned int op;
    unsigned int addr_be;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);  // 表满时该次请求不计时（可接受）
    __type(key, __u32);          // tid
    __type(value, struct net_start);
} starts SEC(".maps");

// 解析用户态 sockaddr_in（16B）：family=AF_INET 才记录（IPv6 列入后续增强）
static __always_inline int parse_sockaddr(const void *user_addr,
                                          unsigned int *dport,
                                          unsigned int *addr_be)
{
    struct {
        unsigned short family;
        unsigned short port_be;
        unsigned int addr_be;
        unsigned char pad[8];
    } sa;

    if (!user_addr || bpf_probe_read_user(&sa, sizeof(sa), user_addr) < 0)
        return 0;
    if (sa.family != AF_INET)
        return 0;
    *dport = __builtin_bswap16(sa.port_be);   // 网络序 → 主机序
    *addr_be = sa.addr_be;                    // 原始网络序保留，加载器转点分十进制
    return 1;
}

// enter 公共：解析目的地址并占表（connect 用 args[1]，sendto 用 args[4]）
static __always_inline int net_enter(const void *user_addr, unsigned int op)
{
    struct net_start s = {};
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid = id;
    unsigned int pid = id >> 32;

    if (cfg.target_pid && pid != cfg.target_pid)
        return 0;                    // --pid 过滤
    if (!parse_sockaddr(user_addr, &s.dport, &s.addr_be))
        return 0;                    // 非 IPv4 / 无显式目的（send()）/ 读失败：不计时

    s.ts_ns = bpf_ktime_get_ns();
    s.op = op;
    s.process_start_ns = BPF_CORE_READ(task, group_leader, start_boottime);
    bpf_map_update_elem(&starts, &tid, &s, BPF_NOEXIST);  // 孤儿/表满：跳过本次
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_connect_enter(struct trace_event_raw_sys_enter *ctx)
{
    return net_enter((const void *)ctx->args[1], OP_CONNECT);
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int trace_sendto_enter(struct trace_event_raw_sys_enter *ctx)
{
    return net_enter((const void *)ctx->args[4], OP_QUERY);
}

// exit 公共：配对算耗时（connect 与 recvfrom 共用）
static __always_inline int net_exit(long ret)
{
    struct net_start *s;
    struct ev_net *e;
    unsigned long long start_ts, process_start_ns, delta;
    unsigned int dport, op, addr_be;
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid = id;

    s = bpf_map_lookup_elem(&starts, &tid);
    if (!s)
        return 0;                    // 无进入记录（非配对路径 / 过滤 / 表满丢弃）

    // 先拷贝再删除：delete 后槽位可能被复用，原指针不可再读
    start_ts = s->ts_ns;
    process_start_ns = s->process_start_ns;
    dport = s->dport;
    op = s->op;
    addr_be = s->addr_be;
    bpf_map_delete_elem(&starts, &tid);

    delta = bpf_ktime_get_ns() - start_ts;
    if (delta < cfg.threshold_ns)
        return 0;                    // 快速往返不上报（服务端自配对在此被天然过滤）

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&ringbuf_dropped, 1);   // ringbuf 满：显式计数，加载器报 health 行
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));   // reserve 不清零，防泄露内核残留字节

    e->c.ts_ns = bpf_ktime_get_ns();       // ts = 配对完成时刻
    e->c.pid = id >> 32;
    e->c.uid = bpf_get_current_uid_gid();
    bpf_get_current_comm(&e->c.comm, sizeof(e->c.comm));
    e->duration_ns = delta;
    e->process_start_ns = process_start_ns;
    e->tid = tid;
    e->op = op;
    e->dport = dport;
    e->addr_be = addr_be;
    e->ret = (int)ret;               // 0 / -EINPROGRESS / -ETIMEDOUT …（错误分类用）
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int trace_connect_exit(struct trace_event_raw_sys_exit *ctx)
{
    return net_exit(ctx->ret);
}

SEC("tracepoint/syscalls/sys_exit_recvfrom")
int trace_recvfrom_exit(struct trace_event_raw_sys_exit *ctx)
{
    return net_exit(ctx->ret);
}

// 兜底：线程死在配对中会留孤儿记录（tid 复用后 BPF_NOEXIST 占表失败 → 漏计时）
SEC("tracepoint/sched/sched_process_exit")
int trace_thread_exit(void *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid = id;

    (void)ctx;
    bpf_map_delete_elem(&starts, &tid);
    return 0;                        // key 不存在时无害
}
