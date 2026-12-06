#ifndef OSMEDIC_RUNQ_SPARSE_H
#define OSMEDIC_RUNQ_SPARSE_H

#include <string.h>
#include "osmedic.h"

/* Only for <20-sample windows. Dense windows retain the original rule.
 * Merge whole histogram counts, not percentile values. State is bounded to
 * three adjacent collection windows, one process generation, no empty gaps. */
struct runq_sparse {
    struct cpu_stats stats;
    unsigned long long generation, start_ns, end_ns;
    unsigned int windows;
    char start[48];
};

static inline int runq_sparse_add(struct runq_sparse *state,
                                  const struct cpu_stats *current,
                                  unsigned long long generation,
                                  unsigned long long start_ns,
                                  unsigned long long end_ns,
                                  const char *start)
{
    if (!generation || !start_ns || end_ns <= start_ns ||
        !current->runq_samples || current->runq_samples >= 20 ||
        current->runq_over_threshold > current->runq_samples) {
        memset(state, 0, sizeof(*state));
        return 0;
    }
    if (!state->windows || state->generation != generation ||
        state->end_ns != start_ns || state->windows >= 3) {
        memset(state, 0, sizeof(*state));
        state->generation = generation;
        state->start_ns = start_ns;
        /* Same fixed-size ISO timestamp contract as monitor_timestamp. */
        size_t length = strlen(start);
        if (length >= sizeof(state->start)) length = sizeof(state->start)-1;
        memcpy(state->start, start, length);
    }
    state->end_ns = end_ns;
    ++state->windows;
    state->stats.uid = current->uid;
    memcpy(state->stats.comm, current->comm, sizeof(state->stats.comm));
    state->stats.runq_total_ns += current->runq_total_ns;
    state->stats.runq_samples += current->runq_samples;
    state->stats.runq_over_threshold += current->runq_over_threshold;
    for (unsigned int j=0; j<OSMEDIC_RUNQ_SLOTS; ++j)
        state->stats.runq_buckets[j] += current->runq_buckets[j];
    return state->stats.runq_samples >= 20;
}
#endif
