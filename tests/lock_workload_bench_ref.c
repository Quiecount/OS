/*
 * Lock-scene probe-overhead benchmark workload ported from the rival project
 * eBPF Diagnose (GitLink: IlAAAzZZSM/jyedxtycgcygydwgj,
 * tests/evaluation/workloads/lock_workload.c, sha256 5f75b7ff...).
 * This is the exact binary their lock-stack AUTO/OFF overhead numbers came from;
 * used to measure OUR probe overhead with the same methodology.
 * Not our original code; behavior unchanged.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define WORKERS 8
#define BINS 1280
#define HOLD_NS 2000000ULL
#define OUTSIDE_NS 1000000ULL
typedef struct {
    uint64_t units, sum_ns, wait_sum_ns, bins[BINS], wait_bins[BINS];
} worker_t;
static pthread_barrier_t barrier;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static uint64_t measure_start_ns, end_ns, committed;

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;
}
static int bin_for(uint64_t ns) {
    if (!ns) return 0;
    unsigned exponent=63U-(unsigned)__builtin_clzll(ns);
    if (exponent>=40) return BINS-1;
    uint64_t base=1ULL<<exponent;
    return (int)(exponent*32+(ns-base)*32/base);
}
static uint64_t bin_upper(int bin) {
    uint64_t base=1ULL<<((unsigned)bin/32);
    return base+(base*((unsigned)bin%32+1)+31)/32;
}
static void check(int code, const char *operation) {
    if (code) { fprintf(stderr,"%s: %s\n",operation,strerror(code)); exit(2); }
}
static void pause_ns(uint64_t ns) {
    struct timespec remaining={(time_t)(ns/1000000000ULL),(long)(ns%1000000000ULL)};
    while(nanosleep(&remaining,&remaining)) {
        if(errno!=EINTR) { perror("nanosleep"); exit(2); }
    }
}
static void *work(void *argument) {
    worker_t *w=argument;
    int code=pthread_barrier_wait(&barrier);
    if(code!=PTHREAD_BARRIER_SERIAL_THREAD)check(code,"barrier wait");
    while(1) {
        uint64_t before=now_ns();
        if(before>=end_ns)break;
        check(pthread_mutex_lock(&mutex),"mutex lock");
        uint64_t acquired=now_ns();
        if(acquired>=end_ns) {
            check(pthread_mutex_unlock(&mutex),"mutex unlock"); break;
        }
        pause_ns(HOLD_NS);
        committed++;
        check(pthread_mutex_unlock(&mutex),"mutex unlock");
        uint64_t after=now_ns();
        if(before>=measure_start_ns && after<=end_ns) {
            uint64_t latency=after-before, wait=acquired-before;
            w->units++; w->sum_ns+=latency; w->wait_sum_ns+=wait;
            w->bins[bin_for(latency)]++; w->wait_bins[bin_for(wait)]++;
        }
        /* Outside-lock pacing prevents one worker monopolizing the mutex.
         * It is excluded from transaction latency, included in throughput. */
        pause_ns(OUTSIDE_NS);
    }
    return NULL;
}
static void print_histogram(uint64_t bins[BINS]) {
    int printed=0;
    putchar('[');
    for(int i=0;i<BINS;i++)if(bins[i])
        printf("%s{\"upper_ns\":%" PRIu64 ",\"count\":%" PRIu64 "}",printed++?",":"",bin_upper(i),bins[i]);
    putchar(']');
}
int main(int argc,char **argv) {
    if(argc==2&&!strcmp(argv[1],"--help")) {
        puts("lock_workload DURATION WARMUP: 8 threads, one mutex, 2 ms held + 1 ms outside; transaction and lock-wait histograms."); return 0;
    }
    if(argc==2&&!strcmp(argv[1],"--self-test")) {
        for(uint64_t n=1;n<1000000000ULL;n=n*3+1)if(bin_upper(bin_for(n))<n)return 1;
        puts("histogram bounds OK"); return 0;
    }
    if(argc!=3)return 2;
    char *a,*b; errno=0;
    long seconds=strtol(argv[1],&a,10),warmup=strtol(argv[2],&b,10);
    if(errno||*a||*b||seconds<30||seconds>300||warmup<0||warmup>30)return 2;
    worker_t workers[WORKERS]={0}; pthread_t threads[WORKERS];
    check(pthread_barrier_init(&barrier,NULL,WORKERS+1),"barrier init");
    for(int i=0;i<WORKERS;i++)check(pthread_create(&threads[i],NULL,work,&workers[i]),"thread create");
    measure_start_ns=now_ns()+(uint64_t)warmup*1000000000ULL;
    end_ns=measure_start_ns+(uint64_t)seconds*1000000000ULL;
    int code=pthread_barrier_wait(&barrier);
    if(code!=PTHREAD_BARRIER_SERIAL_THREAD)check(code,"barrier wait");
    uint64_t units=0,sum=0,wait_sum=0,bins[BINS]={0},wait_bins[BINS]={0};
    int active_workers=0;
    for(int i=0;i<WORKERS;i++) {
        check(pthread_join(threads[i],NULL),"thread join");
        units+=workers[i].units; sum+=workers[i].sum_ns; wait_sum+=workers[i].wait_sum_ns;
        if(workers[i].units)active_workers++;
        for(int j=0;j<BINS;j++) { bins[j]+=workers[i].bins[j]; wait_bins[j]+=workers[i].wait_bins[j]; }
    }
    check(pthread_barrier_destroy(&barrier),"barrier destroy");
    check(pthread_mutex_destroy(&mutex),"mutex destroy");
    printf("{\"duration_seconds\":%ld,\"warmup_seconds\":%ld,\"measure_start_monotonic_ns\":%" PRIu64 ",\"measure_end_monotonic_ns\":%" PRIu64 ",\"workers\":%d,\"workers_with_units\":%d,\"cpu_affinity\":[],\"critical_section_sleep_ns\":%" PRIu64 ",\"outside_sleep_ns\":%" PRIu64 ",\"transactions_committed_including_warmup\":%" PRIu64 ",\"units\":%" PRIu64 ",\"latency_sum_ns\":%" PRIu64 ",\"wait_latency_sum_ns\":%" PRIu64 ",\"latency_histogram\":",seconds,warmup,measure_start_ns,end_ns,WORKERS,active_workers,(uint64_t)HOLD_NS,(uint64_t)OUTSIDE_NS,committed,units,sum,wait_sum);
    print_histogram(bins);printf(",\"wait_latency_histogram\":");print_histogram(wait_bins);puts("}");
    return units?0:2;
}
