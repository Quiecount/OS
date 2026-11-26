#ifndef OSMEDIC_EXTENDED_RULES_H
#define OSMEDIC_EXTENDED_RULES_H

/* raw sys_exit may expose internal restart codes, not userspace failures. */
static inline int syscall_user_error(long result)
{
    return result < 0 && result >= -4095 && result != -512 &&
           result != -513 && result != -514 && result != -516;
}

static inline int syscall_error_storm(unsigned long long calls,
                                       unsigned long long errors)
{
    return calls >= 50 && errors <= calls && (double)errors/calls >= .30;
}

static inline int cpu_thread_contention(unsigned long long waits,
                                        unsigned long long wait_ns,
                                        unsigned long long tid1, unsigned long long tid2,
                                        double voluntary_rate,
                                        double involuntary_rate)
{
    return waits >= 20 && tid1 && tid2 && tid1 != tid2 &&
           (double)wait_ns/waits >= 50000 && voluntary_rate >= 750 &&
           involuntary_rate >= 50;
}
#endif
