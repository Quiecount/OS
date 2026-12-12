#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "runq_sparse.h"
#include "cpu_rules.h"

static struct cpu_stats samples(unsigned long long n, unsigned long long high)
{
    struct cpu_stats s = {0};
    s.runq_samples = n;
    s.runq_over_threshold = high;
    s.runq_buckets[1] = n-high;
    s.runq_buckets[8] = high;
    return s;
}

int main(void)
{
    struct runq_sparse s = {0};
    struct cpu_stats current = samples(11, 11);
    assert(!runq_sparse_add(&s, &current, 10, 100, 200, "start1"));
    assert(s.stats.runq_samples == 11);
    assert(runq_sparse_add(&s, &current, 10, 200, 300, "start2"));
    assert(s.windows == 2 && s.start_ns == 100 && s.end_ns == 300);
    assert(!strcmp(s.start, "start1"));
    assert(s.stats.runq_samples == 22 && s.stats.runq_buckets[8] == 22);
    assert(runq_p99_exceeds(s.stats.runq_samples, s.stats.runq_over_threshold));

    /* Never concatenate generations or non-adjacent observations. */
    assert(!runq_sparse_add(&s, &current, 11, 300, 400, "reused"));
    assert(s.windows == 1 && s.stats.runq_samples == 11 && s.start_ns == 300);
    assert(!runq_sparse_add(&s, &current, 11, 500, 600, "gap"));
    assert(s.windows == 1 && s.stats.runq_samples == 11 && s.start_ns == 500);

    /* Empty windows clear pending evidence, even with a valid identity. */
    struct cpu_stats empty = {0};
    assert(!runq_sparse_add(&s, &empty, 11, 600, 700, "empty"));
    assert(s.windows == 0);
    assert(!runq_sparse_add(&s, &current, 0, 700, 800, "unknown"));
    assert(s.windows == 0);

    /* Quiet sparse data may reach the sample threshold without alarming. */
    current = samples(10, 0);
    assert(!runq_sparse_add(&s, &current, 10, 100, 200, "quiet1"));
    assert(runq_sparse_add(&s, &current, 10, 200, 300, "quiet2"));
    assert(!runq_p99_exceeds(s.stats.runq_samples, s.stats.runq_over_threshold));

    /* Three windows are an absolute horizon, not unbounded old evidence. */
    memset(&s, 0, sizeof(s));
    current = samples(6, 6);
    for (unsigned long long i=1; i<=3; ++i)
        assert(!runq_sparse_add(&s, &current, 10, i*100, (i+1)*100, "short"));
    assert(s.windows == 3 && s.stats.runq_samples == 18);
    assert(!runq_sparse_add(&s, &current, 10, 400, 500, "expired"));
    assert(s.windows == 1 && s.stats.runq_samples == 6 && s.start_ns == 400);

    /* Dense observations belong exclusively to the original rule path. */
    current = samples(100, 1);
    assert(!runq_sparse_add(&s, &current, 10, 500, 600, "dense"));
    assert(s.windows == 0);
    assert(!runq_p99_exceeds(100, 1));
    puts("RUNQ_SPARSE_BOUNDARIES_OK");
    return 0;
}
