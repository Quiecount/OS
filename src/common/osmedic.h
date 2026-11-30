#ifndef OSMEDIC_COMMON_H
#define OSMEDIC_COMMON_H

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
};

#endif
