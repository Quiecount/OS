#ifndef OSMEDIC_COMMON_H
#define OSMEDIC_COMMON_H

// 场景1/2（syscall/CPU）的 map 布局与统计结构（移植自 dev/mao 82fee6d）
// 说明：exec_event/io_start/io_hist_key 等旧结构属 biolatency/阶段1 练习产物，
//       未随本合并进入 main，已从本头文件移除；对外事件契约仍以 src/events.h 为准。
#define OSMEDIC_COMM_LEN 16
#include "latency_hist.h"
#define OSMEDIC_HIST_SLOTS OSMEDIC_FINE_SLOTS
#define OSMEDIC_RUNQ_SLOTS OSMEDIC_FINE_SLOTS

struct syscall_key {
    unsigned int pid;
    unsigned int syscall_id;
};

struct syscall_start {
    unsigned long long started_ns;
    unsigned int syscall_id;
};

struct syscall_stats {
    unsigned long long calls;
    unsigned long long total_ns;
    unsigned long long buckets[OSMEDIC_HIST_SLOTS];
    unsigned int uid;
    char comm[OSMEDIC_COMM_LEN];
    unsigned long long errors;
};

struct sched_running {
    unsigned long long started_ns;
    unsigned int pid;
};

struct sched_queued {
    unsigned long long queued_ns;
};

struct cpu_stats {
    unsigned long long runtime_ns;
    unsigned long long runq_total_ns;
    unsigned long long runq_samples;
    unsigned long long runq_over_threshold;
    unsigned long long offcpu_total_ns;
    unsigned long long offcpu_samples;
    unsigned long long runq_buckets[OSMEDIC_RUNQ_SLOTS];
    unsigned int uid;
    char comm[OSMEDIC_COMM_LEN];
    unsigned long long voluntary_switches, involuntary_switches;
    unsigned long long futex_wait_samples, futex_wait_ns;
    unsigned long long futex_wait_tid1, futex_wait_tid2;
};

#endif
