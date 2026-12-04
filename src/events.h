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

// 场景 3：I/O 延迟抖动 / 阻塞等待
struct ev_io {
    struct ev_common c;
    unsigned long long delta_ns;    // issue→complete 延迟（骨架恒为 0）
    // TODO(阶段2)：block_rq_issue 在 hash map 记起始时间（key=请求标识），
    //              block_rq_complete 里取差值；按进程/设备聚合直方图与分位数
};

// 场景 4：内存抖动 / OOM 风险
struct ev_mem {
    struct ev_common c;
    unsigned long addr;         // 缺页地址
    // TODO(阶段2)：缺页速率统计（按时间窗口计数）、sys_enter_mmap 大块申请、
    //              oom/oom_mark_victim 事件（OOM 直接证据）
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
