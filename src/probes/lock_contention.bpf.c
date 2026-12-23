// 探针（场景5）：锁竞争 —— futex 进出配对计时，定位"哪把锁、哪些线程在排队、在代码哪里等"
// 挂载点（4 个程序）：
//   syscalls/sys_enter_futex  —— WAIT-only：记起始时刻/锁地址/操作码/用户栈，同锁在途计数 +1
//   raw_tracepoint/sched_switch —— 对 WAIT 中线程：记切出时刻+覆盖睡眠点栈、累计 off-CPU
//   syscalls/sys_exit_futex   —— 配对算耗时，在途计数 -1，>= 阈值才提交事件（防事件洪峰）
//   sched/sched_process_exit  —— 清理孤儿记录并回滚在途计数（防假并发）
// 增强轮（2026-11-30）：吸收 dev/yu 平行实现的可取点（并发计数/用户栈/off-CPU），
//   保留本侧阈值过滤与"探针只采集、聚合在用户态"架构。设计详见 docs/过程性文档/开发指南_场景5_锁竞争.md
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// futex 命令码（内核 ABI 固定值，vmlinux.h 不含用户可见常量，此处自行定义）
#define FUTEX_WAIT 0
#define FUTEX_WAIT_BITSET 9

#include "events.h"

// 运行时配置。struct cfg 必须保持为本探针唯一的 .rodata 变量（位于偏移 0），
// 加载器在 load 前整体改写实现 --threshold-us / --pid 运行时调参；
// 后续新增配置项一律并入本 struct，禁止出现第二个 .rodata 变量
struct cfg {
    unsigned long long threshold_ns;
    unsigned int target_pid;     // 0 = 不过滤
};
const volatile struct cfg cfg = {
    .threshold_ns = 100000,      // 默认 100µs：过滤掉快速 futex（无竞争 WAIT / WAKE）
    .target_pid = 0,
};

// ringbuf 丢弃计数（.data 全局变量）：加载器退出前读取，输出 health 行
__u64 ringbuf_dropped;

// 事件队列：BPF 环形缓冲区（内核态写、用户态读）
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

// 配对表：tid → futex 进入时刻与参数
// 一个线程同一时刻只处于一个 futex 调用中，tid 作 key 无歧义
struct futex_start {
    unsigned long long ts_ns;             // sys_enter_futex 时刻
    unsigned long uaddr;                  // 锁地址
    unsigned long op;                     // 操作码
    unsigned long long process_start_ns;  // leader start_boottime（防 pid 复用混淆）
    unsigned int waiter_count;           // 进入时刻同锁在途 WAIT 数
    int stack_id;                         // 用户等待栈（-1 = 取栈失败）
    unsigned long long offcpu_start_ns;   // 最近一次切出时刻（0 = 当前在 CPU 上）
    unsigned long long offcpu_ns;         // 等待期间 off-CPU 累计
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);  // 表满时该次调用不计时（可接受）
    __type(key, __u32);          // tid = pid_tgid 低 32 位
    __type(value, struct futex_start);
} starts SEC(".maps");

// 同锁并发计数：{进程起始时刻, 锁地址, pid} → 在途 WAIT 数
// pad 必须显式存在且恒为 0：BPF hash 按整个 key（含 padding 字节）比较，
// 位置初始化不清理 padding，栈垃圾进 key 会导致减一 lookup 失败 → 计数泄漏
// 减到零不删除：避免减一与删除、其他 CPU 加一的竞态（dev/yu 实测教训）
struct lock_key {
    unsigned long long start_ns;
    unsigned long uaddr;
    unsigned int pid;
    unsigned int pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct lock_key);
    __type(value, __u64);
} counts SEC(".maps");

// 用户等待栈表：enter 采一次，sched_switch 切出时覆盖（真实睡眠点更有诊断价值）
struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE);
    __uint(max_entries, 4096);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, 32 * sizeof(unsigned long long));
} stacks SEC(".maps");

// 在途计数减一（减到零不删）；查不到说明计数早已放弃，静默返回
static __always_inline void lock_leave(unsigned long long start_ns,
                                       unsigned long uaddr, unsigned int pid)
{
    struct lock_key k = { start_ns, uaddr, pid, 0 };
    __u64 *count = bpf_map_lookup_elem(&counts, &k);

    if (count)
        __sync_fetch_and_sub(count, 1);
}

SEC("tracepoint/syscalls/sys_enter_futex")
int trace_futex_enter(struct trace_event_raw_sys_enter *ctx)
{
    struct futex_start s = {};
    struct lock_key k = {};
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid = id;
    unsigned int pid = id >> 32;
    unsigned int cmd = (unsigned int)(ctx->args[1]) & 0x7F;  // 剥掉 PRIVATE(128)/REALTIME(256) 标志位
    __u64 zero = 0, *count;

    // 只对会睡眠的 WAIT 类操作计时：WAKE/REQUEUE 等不睡，配对计时无意义，
    // 且高频 WAKE 下 enter 的 map 写入是纯开销（量化测试实证：占吞吐损失大头）
    if (cmd != FUTEX_WAIT && cmd != FUTEX_WAIT_BITSET)
        return 0;
    if (cfg.target_pid && pid != cfg.target_pid)
        return 0;                    // --pid 过滤：非目标进程不进表、不计数

    s.ts_ns = bpf_ktime_get_ns();
    s.uaddr = (unsigned long)ctx->args[0];
    s.op = (unsigned long)ctx->args[1];
    s.process_start_ns = k.start_ns = BPF_CORE_READ(task, group_leader, start_boottime);
    k.uaddr = s.uaddr;
    k.pid = pid;
    s.stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);

    // 先计数后占表：starts 占用失败则回滚——防表满时 counts 只增不减（假并发）
    bpf_map_update_elem(&counts, &k, &zero, BPF_NOEXIST);
    count = bpf_map_lookup_elem(&counts, &k);
    if (count)
        s.waiter_count = __sync_fetch_and_add(count, 1) + 1;

    if (bpf_map_update_elem(&starts, &tid, &s, BPF_NOEXIST)) {
        if (count)
            __sync_fetch_and_sub(count, 1);   // 回滚本次计数
        return 0;                    // 表满 / 存在孤儿记录：该次调用不计时
    }
    return 0;
}

// sched_switch 原型（6.6）：TP_PROTO(bool preempt, prev, next) → args[1]=prev, args[2]=next
SEC("raw_tracepoint/sched_switch")
int trace_sched_switch(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *prev = (void *)ctx->args[1], *next = (void *)ctx->args[2];
    unsigned long long now = bpf_ktime_get_ns();
    __u32 tid;
    struct futex_start *w;

    // 被切出且正在 WAIT：记切出时刻 + 覆盖采睡眠点栈
    tid = BPF_CORE_READ(prev, pid);
    w = bpf_map_lookup_elem(&starts, &tid);
    if (w) {
        w->offcpu_start_ns = now;
        w->stack_id = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
    }
    // 切上 CPU 的等待者：结算一段 off-CPU 区间
    tid = BPF_CORE_READ(next, pid);
    w = bpf_map_lookup_elem(&starts, &tid);
    if (w && w->offcpu_start_ns) {
        w->offcpu_ns += now - w->offcpu_start_ns;
        w->offcpu_start_ns = 0;
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_futex")
int trace_futex_exit(struct trace_event_raw_sys_exit *ctx)
{
    struct futex_start *s;
    struct ev_lock *e;
    unsigned long long start_ts, delta, process_start_ns, offcpu_ns;
    unsigned long uaddr, op;
    unsigned int waiter_count;
    int stack_id;
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid = id;
    unsigned int pid = id >> 32;

    s = bpf_map_lookup_elem(&starts, &tid);
    if (!s)
        return 0;                    // 无进入记录（加载器中途启动 / 表满丢弃 / WAIT-only 过滤）

    // 先拷贝再删除：delete 后槽位可能被其他 CPU 复用，原指针不可再读
    start_ts = s->ts_ns;
    uaddr = s->uaddr;
    op = s->op;
    process_start_ns = s->process_start_ns;
    waiter_count = s->waiter_count;
    stack_id = s->stack_id;
    offcpu_ns = s->offcpu_ns;
    bpf_map_delete_elem(&starts, &tid);

    // 在途计数回滚（快速 futex 也回滚：计数必须全量，阈值只过滤事件上报）
    lock_leave(process_start_ns, uaddr, pid);

    delta = bpf_ktime_get_ns() - start_ts;
    if (delta < cfg.threshold_ns)
        return 0;                    // 快速 futex 不上报，把事件量压到"慢调用"级别

    e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&ringbuf_dropped, 1);   // ringbuf 满：显式计数，加载器报 health 行
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));   // reserve 不清零，防泄露内核残留字节

    e->c.ts_ns = bpf_ktime_get_ns();       // ts = exit 时刻；enter 时刻 = ts - duration
    e->c.pid = pid;
    e->c.uid = bpf_get_current_uid_gid();
    bpf_get_current_comm(&e->c.comm, sizeof(e->c.comm));
    e->uaddr = uaddr;
    e->op = (int)op;
    e->duration_ns = delta;
    e->tid = tid;                         // 排队者是线程，pid 区分不了
    e->process_start_ns = process_start_ns;
    e->waiter_count = waiter_count;
    e->stack_id = stack_id;
    e->offcpu_ns = offcpu_ns;
    e->ret = (int)ctx->ret;               // 0 / -ETIMEDOUT / -EINTR …（错误分类用）
    bpf_ringbuf_submit(e, 0);
    return 0;
}

// 兜底：线程在 futex 等待中被杀时，starts 里会留下孤儿记录
// 不删会双重泄漏：starts 表项 + counts 在途计数（→ 永久假并发）
SEC("tracepoint/sched/sched_process_exit")
int trace_thread_exit(void *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid = id;
    struct futex_start *s = bpf_map_lookup_elem(&starts, &tid);

    (void)ctx;
    if (s) {
        lock_leave(s->process_start_ns, s->uaddr, (unsigned int)(id >> 32));
        bpf_map_delete_elem(&starts, &tid);
    }
    return 0;                        // key 不存在时无害，正常路径不进本分支
}
