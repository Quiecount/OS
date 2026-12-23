/*
 * Cross-validation workload ported from the rival project eBPF Diagnose
 * (GitLink: IlAAAzZZSM/jyedxtycgcygydwgj, tests/workloads/lock_workload.c).
 * Used ONLY as an external test workload to cross-check our scene-5 lock
 * contention probe. Not our original code; do not modify its behavior.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <sys/resource.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MAX_THREADS 128
#define MAX_LOCKS 64

struct options {
  const char *mode;
  const char *truth;
  int threads;
  int duration;
  int hold_us;
  int locks;
  int timeout_ms;
  int yielders;
  int burners;
  int burn_cpu;
};

struct worker_state {
  int index;
  pid_t tid;
  uint64_t operations;
  uint64_t waits;
  uint64_t waits_ge_2ms;
  uint64_t wait_ns;
  uint64_t max_wait_ns;
  uint64_t hold_ns;
  uint64_t min_hold_ns;
  uint64_t max_hold_ns;
  uint64_t voluntary_switches;
  uint64_t involuntary_switches;
};

static struct options opts = {"shared", NULL, 8, 90, 200, 64, 100, 0, 0, 1};
static pthread_mutex_t locks[MAX_LOCKS];
static pthread_mutex_t cond_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static pthread_barrier_t barrier;
static atomic_int running = 1;

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void burn_for_us(int microseconds) {
  const uint64_t end = now_ns() + (uint64_t)microseconds * 1000ULL;
  volatile uint64_t value = 1;
  while (now_ns() < end) value = value * 1664525U + 1013904223U;
  (void)value;
}

static void *worker(void *opaque) {
  struct worker_state *state = opaque;
  state->tid = (pid_t)syscall(SYS_gettid);
  if (state->index >= opts.threads + opts.yielders) {
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(opts.burn_cpu, &cpus);
    if (pthread_setaffinity_np(pthread_self(), sizeof(cpus), &cpus) != 0) {
      fprintf(stderr, "failed to pin CPU burner to CPU %d\n", opts.burn_cpu);
      exit(1);
    }
  }
  pthread_barrier_wait(&barrier);

  if (state->index >= opts.threads) {
    const struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000L};
    while (atomic_load_explicit(&running, memory_order_relaxed)) {
      if (state->index < opts.threads + opts.yielders) nanosleep(&pause, NULL);
      else burn_for_us(5000);
      state->operations++;
    }
    goto done;
  }

  if (strcmp(opts.mode, "timed-cond") == 0) {
    while (atomic_load_explicit(&running, memory_order_relaxed)) {
      struct timespec until;
      clock_gettime(CLOCK_REALTIME, &until);
      until.tv_nsec += (long)opts.timeout_ms * 1000000L;
      until.tv_sec += until.tv_nsec / 1000000000L;
      until.tv_nsec %= 1000000000L;
      pthread_mutex_lock(&cond_lock);
      (void)pthread_cond_timedwait(&cond, &cond_lock, &until);
      pthread_mutex_unlock(&cond_lock);
      state->operations++;
    }
    goto done;
  }

  while (atomic_load_explicit(&running, memory_order_relaxed)) {
    const int lock_index = strcmp(opts.mode, "sharded") == 0
                               ? state->index % opts.locks
                               : 0;
    const uint64_t before = now_ns();
    pthread_mutex_lock(&locks[lock_index]);
    const uint64_t acquired = now_ns();
    const uint64_t waited = acquired - before;
    state->wait_ns += waited;
    if (waited > state->max_wait_ns) state->max_wait_ns = waited;
    if (waited >= 1000ULL) state->waits++;
    if (waited >= 2000000ULL) state->waits_ge_2ms++;

    if (strcmp(opts.mode, "short") == 0) {
      atomic_signal_fence(memory_order_seq_cst);
    } else if (strcmp(opts.mode, "cpu-lock") == 0) {
      burn_for_us(opts.hold_us);
    } else if (opts.hold_us > 0) {
      usleep((useconds_t)opts.hold_us);
    }
    const uint64_t held = now_ns() - acquired;
    state->hold_ns += held;
    if (state->operations == 0 || held < state->min_hold_ns) state->min_hold_ns = held;
    if (held > state->max_hold_ns) state->max_hold_ns = held;
    pthread_mutex_unlock(&locks[lock_index]);
    state->operations++;
  }
done:
  struct rusage usage;
  if (getrusage(RUSAGE_THREAD, &usage) == 0) {
    state->voluntary_switches = (uint64_t)usage.ru_nvcsw;
    state->involuntary_switches = (uint64_t)usage.ru_nivcsw;
  }
  return NULL;
}

static void usage(const char *program) {
  fprintf(stderr,
          "usage: %s --mode short|shared|long|sharded|timed-cond|cpu-lock "
          "[--threads N] [--duration S] [--hold-us N] [--locks N] "
          "[--timeout-ms N] [--yielders N] [--burners N] [--burn-cpu N] "
          "[--truth FILE]\n",
          program);
}

static int positive(const char *value) {
  char *end = NULL;
  long parsed = strtol(value, &end, 10);
  if (!value[0] || !end || *end || parsed <= 0 || parsed > 1000000000L)
    return -1;
  return (int)parsed;
}

static int nonnegative(const char *value) {
  char *end = NULL;
  long parsed = strtol(value, &end, 10);
  if (!value[0] || !end || *end || parsed < 0 || parsed > MAX_THREADS)
    return -1;
  return (int)parsed;
}

static int parse(int argc, char **argv) {
  for (int i = 1; i < argc; ++i) {
    if (i + 1 >= argc) return -1;
    const char *key = argv[i++];
    const char *value = argv[i];
    if (strcmp(key, "--mode") == 0) opts.mode = value;
    else if (strcmp(key, "--truth") == 0) opts.truth = value;
    else if (strcmp(key, "--threads") == 0) opts.threads = positive(value);
    else if (strcmp(key, "--duration") == 0) opts.duration = positive(value);
    else if (strcmp(key, "--hold-us") == 0) opts.hold_us = positive(value);
    else if (strcmp(key, "--locks") == 0) opts.locks = positive(value);
    else if (strcmp(key, "--timeout-ms") == 0) opts.timeout_ms = positive(value);
    else if (strcmp(key, "--yielders") == 0) opts.yielders = nonnegative(value);
    else if (strcmp(key, "--burners") == 0) opts.burners = nonnegative(value);
    else if (strcmp(key, "--burn-cpu") == 0) opts.burn_cpu = nonnegative(value);
    else return -1;
  }
  if (!opts.truth || opts.threads < 1 || opts.threads + opts.yielders + opts.burners > MAX_THREADS ||
      opts.locks < 1 || opts.locks > MAX_LOCKS || opts.duration < 1 ||
      opts.hold_us < 0 || opts.timeout_ms < 1 ||
      opts.yielders < 0 || opts.burners < 0 || opts.burn_cpu < 0 ||
      opts.burn_cpu >= CPU_SETSIZE)
    return -1;
  const char *valid[] = {"short", "shared", "long", "sharded",
                         "timed-cond", "cpu-lock"};
  for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i)
    if (strcmp(opts.mode, valid[i]) == 0) return 0;
  return -1;
}

int main(int argc, char **argv) {
  if (parse(argc, argv) != 0) {
    usage(argv[0]);
    return 2;
  }
  for (int i = 0; i < MAX_LOCKS; ++i) pthread_mutex_init(&locks[i], NULL);
  pthread_barrier_init(&barrier, NULL, (unsigned)(opts.threads + opts.yielders + opts.burners) + 1U);
  pthread_t threads[MAX_THREADS];
  struct worker_state states[MAX_THREADS] = {{0}};
  const int total_threads = opts.threads + opts.yielders + opts.burners;
  for (int i = 0; i < total_threads; ++i) {
    states[i].index = i;
    if (pthread_create(&threads[i], NULL, worker, &states[i]) != 0) {
      perror("pthread_create");
      return 1;
    }
  }

  const uint64_t started_ns = now_ns();
  pthread_barrier_wait(&barrier);
  printf("p0 lock workload pid=%d mode=%s threads=%d duration=%d lock=%p\n",
         getpid(), opts.mode, opts.threads, opts.duration, (void *)&locks[0]);
  fflush(stdout);
  sleep((unsigned)opts.duration);
  atomic_store_explicit(&running, 0, memory_order_relaxed);
  pthread_cond_broadcast(&cond);
  for (int i = 0; i < total_threads; ++i) pthread_join(threads[i], NULL);
  const uint64_t ended_ns = now_ns();

  uint64_t operations = 0, waits = 0, wait_ns = 0, max_wait_ns = 0, waits_ge_2ms = 0;
  uint64_t hold_ns = 0, min_hold_ns = UINT64_MAX, max_hold_ns = 0;
  unsigned slow_waiter_threads = 0;
  uint64_t voluntary_switches = 0, involuntary_switches = 0;
  for (int i = 0; i < total_threads; ++i) {
    if (i < opts.threads) {
      operations += states[i].operations;
      waits += states[i].waits;
      waits_ge_2ms += states[i].waits_ge_2ms;
      if (states[i].waits_ge_2ms > 0) ++slow_waiter_threads;
      hold_ns += states[i].hold_ns;
      if (states[i].operations > 0 && states[i].min_hold_ns < min_hold_ns)
        min_hold_ns = states[i].min_hold_ns;
      if (states[i].max_hold_ns > max_hold_ns) max_hold_ns = states[i].max_hold_ns;
    }
    voluntary_switches += states[i].voluntary_switches;
    involuntary_switches += states[i].involuntary_switches;
    wait_ns += states[i].wait_ns;
    if (states[i].max_wait_ns > max_wait_ns) max_wait_ns = states[i].max_wait_ns;
  }
  FILE *output = fopen(opts.truth, "w");
  if (!output) {
    perror("fopen truth");
    return 1;
  }
  fprintf(output,
          "{\"schema_version\":1,\"workload\":\"p0-lock\","
          "\"mode\":\"%s\",\"pid\":%d,\"threads\":%d,"
          "\"lock_address\":\"%p\",\"lock_count\":%d,"
          "\"hold_us\":%d,\"timeout_ms\":%d,"
          "\"yielders\":%d,\"burners\":%d,\"burn_cpu\":%d,"
          "\"voluntary_switches\":%llu,\"involuntary_switches\":%llu,"
          "\"started_monotonic_ns\":%llu,\"ended_monotonic_ns\":%llu,"
          "\"operations\":%llu,\"waits_over_1us\":%llu,"
          "\"average_hold_ns\":%.3f,\"min_hold_ns\":%llu,\"max_hold_ns\":%llu,"
          "\"slow_waiter_threads\":%u,"
          "\"average_wait_ns\":%.3f,\"max_wait_ns\":%llu,\"waits_ge_2ms\":%llu,\"tids\":[",
          opts.mode, getpid(), opts.threads, (void *)&locks[0], opts.locks,
          opts.hold_us, opts.timeout_ms, opts.yielders, opts.burners, opts.burn_cpu,
          (unsigned long long)voluntary_switches, (unsigned long long)involuntary_switches,
          (unsigned long long)started_ns,
          (unsigned long long)ended_ns, (unsigned long long)operations,
          (unsigned long long)waits,
          operations ? (double)hold_ns / (double)operations : 0.0,
          (unsigned long long)(hold_ns ? min_hold_ns : 0),
          (unsigned long long)max_hold_ns, slow_waiter_threads,
          operations ? (double)wait_ns / (double)operations : 0.0,
          (unsigned long long)max_wait_ns, (unsigned long long)waits_ge_2ms);
  for (int i = 0; i < total_threads; ++i)
    fprintf(output, "%s%d", i ? "," : "", states[i].tid);
  fprintf(output, "]}\n");
  fclose(output);
  return 0;
}
