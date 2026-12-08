// 事件契约：全部场景的事件结构定义（内核态探针与用户态加载器共享）
// 约定：所有场景事件的前 4 个字段统一为 ev_common，便于 analysis 层统一处理
// 数据通路：探针填结构 → ringbuf → 加载器打印为 JSON Lines → analysis/collector.py
#ifndef EVENTS_H
#define EVENTS_H

// 通用事件头：每个场景事件都以它开头
struct ev_common {
    unsigned long long ts_ns;   // 事件时间戳，bpf_ktime_get_ns()
    unsigned int pid;           // 进程 ID
    unsigned int uid;           // 用户 ID
    char comm[16];              // 进程名
};

// 场景 0（模板，已完整实现）：进程启动 execsnoop
struct ev_exec {
    struct ev_common c;
    char filename[128];         // 被执行的程序路径
};

// 场景 1：高频/高耗时系统调用热点
struct ev_syscall {
    struct ev_common c;
    long id;                    // syscall 号
    // TODO(阶段2)：改为 map 聚合（key={pid,id}，value=次数/延迟），
    //              ringbuf 逐事件提交仅作骨架演示，事件量会很大
};

// 场景 2：CPU 异常占用 / 调度延迟
struct ev_cpu {
    struct ev_common c;
    int prev_pid;               // sched_switch：被换下的进程
    int next_pid;               // sched_switch：换上的进程
    // TODO(阶段2)：runqlat 直方图（sched_wakeup→sched_switch 配对计时）、
    //              off-cpu 等待时长统计、每进程 CPU 占比
};

// 场景 3：I/O 延迟抖动 / 阻塞等待（2026-12-04 完整实现，契约 v1.5；探针移植自 dev/yu 1648542）
#define OSMEDIC_IO_AIO_REAP 2   // operation 特殊值：native AIO 完成后到应用取回的等待事件（无设备维度）
struct ev_io {
    struct ev_common c;
    unsigned long long delta_ns;    // 下发(issue)→最终 complete 延迟；AIO_REAP 事件 = 内核完成→应用取回的等待
    unsigned long long process_start_ns; // 进程 leader start_boottime（防 pid 复用混淆聚合）
    unsigned long long bytes;       // 请求字节数
    unsigned int major, minor;      // 设备号（聚合键；AIO_REAP 事件为 0）
    unsigned int operation;         // 块层 cmd_flags 低 8 位：0=read 1=write；2=AIO_REAP
    unsigned int queue_depth;      // 下发时刻该设备在途请求深度（排队压力证据）
    unsigned int error;            // blk_status_t 非零 = 完成错误
    char disk[32];                 // 设备名（如 "sda"；AIO_REAP 事件为空）
    unsigned long long queue_ns;   // 最后一次入队(insert)→下发(issue)；0 = 未配对（合并请求等边界）
};

// 场景 4：内存抖动 / OOM 风险（2026-12-06 完整实现，契约 v1.6；探针移植自 dev/yu 617582c）
// 数据流说明：缺页/大块 mmap 走内核 counts map（PERCPU_HASH 累计，加载器按窗差分）——
// 缺页可达百万级/秒，逐事件 ringbuf 不可行；仅 OOM victim 走 ringbuf 事件。
enum oom_scope { OSMEDIC_OOM_UNKNOWN, OSMEDIC_OOM_GLOBAL, OSMEDIC_OOM_CGROUP };
struct ev_mem {
    struct ev_common c;
    unsigned long addr;         // 缺页地址（mem_metric 窗口行内为累计值；OOM 事件为 0）
    // 2026-12-06 追加（只加不改，契约 v1.6）：
    unsigned int kind;          // 1 = OOM victim 事件（mark_victim 触发）
    unsigned int oom_scope;     // OOM 范围：0=未知（无 fentry 上下文）1=全局 2=cgroup 限额
};

// 场景 5：锁竞争
struct ev_lock {
    struct ev_common c;
    unsigned long uaddr;        // futex 锁地址（用户态地址）
    int op;                     // futex 操作码
    // 2026-11-25 追加（只加不改）：enter→exit 配对计时后才有意义；ts_ns = exit 时刻
    unsigned long long duration_ns;    // 本次 futex 调用耗时（仅耗时 >= 阈值的事件才上报）
    unsigned int tid;                  // 线程 ID：锁竞争的排队者是线程，pid(tgid) 无法区分
    // 2026-11-30 增强轮追加（契约 v1.2，字段名对齐 dev/yu v1.3）：
    unsigned long long process_start_ns; // 进程 leader start_boottime，防 pid 复用混淆聚合
    unsigned int waiter_count;           // 进入时刻同锁在途 WAIT 数（并发证据）
    int stack_id;                        // 用户等待栈 ID（-1 = 取栈失败；帧见 lock_stack 行）
    unsigned long long offcpu_ns;        // 本次等待期间 off-CPU 累计（纳秒）
    int ret;                             // futex 返回值（0 / -ETIMEDOUT / -EINTR …分类用）
};

// 场景 6：网络服务延迟（2026-12-02 追加，契约 v1.4；降维自网络应用赛题，只做监控不做加速）
struct ev_net {
    struct ev_common c;
    unsigned long long duration_ns;     // 配对耗时：op=0 建连耗时；op=1 请求→响应往返
    unsigned long long process_start_ns; // 进程 leader start_boottime（防 pid 复用混淆聚合）
    unsigned int tid;                  // 配对按线程（一个线程同一时刻只有一个在途请求）
    unsigned int op;                    // 0=connect（TCP 建连，gRPC/LDAP 等长连接服务） 1=query（UDP 请求-响应，DNS）
    unsigned int dport;                // 目的端口（主机序）
    unsigned int addr_be;              // IPv4 原始网络序（加载器转点分十进制字符串）
    int ret;                           // syscall 返回值（0 / -EINPROGRESS / -ETIMEDOUT …分类用）
};

#endif /* EVENTS_H */
