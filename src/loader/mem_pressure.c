// 场景4 mem_pressure 的用户态加载器
// 职责：装探针（缺页/大块 mmap counts map + OOM ringbuf）→ 每秒窗口差分输出 mem_metric 行 →
//       OOM victim 事件行 + OOM_KILL/MEM_PRESSURE diagnosis 行（C 检测器，默认 1s 窗快速告警）→
//       退出前输出 health 行（ringbuf 丢弃 + 配对失败 + 聚合丢弃）
// 移植自 dev/yu 617582c 的 stage2.c mem 分支（2026-12-06，对齐我方加载器模板；判定逻辑零改动）
// CLI：--duration N        采集 N 秒自动退出（默认无限，Ctrl+C 退出）
//      --pid P            只采集目标进程（0 = 不过滤，写探针 .rodata 偏移 0）
//      --pretty           人类可读输出（默认 JSONL）
//      --baseline-faults R  缺页基线速率（告警阈值 = 基线×5，默认 1000 → 5000 次/s）
//      --sustain-windows N  MEM_PRESSURE 需连续超阈的 窗数（默认 1）
// 数据流说明：缺页走内核 counts map 累计（可达百万级/s，逐事件 ringbuf 不可行），
// 加载器按窗差分；统一裁决在 Python 引擎层（10s 窗 + 置信度 + 严重度，见 docs/过程性文档/接口契约.md）
// fentry/fexit out_of_memory（OOM 范围上下文）依赖 BTF，不可用时自动降级为 scope=unknown
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "events.h"

#define P2_ROWS 4096

// 与探针一致的 map 布局（src/probes/mem_pressure.bpf.c 内联结构）
struct p2_process {
    unsigned long long start_ns;
    unsigned int pid, pad;
};
struct p2_mem_stats {
    struct ev_common c;
    unsigned long long faults, mmap_calls, mmap_bytes, mmap_failures, addr;
};
struct p2_mmap {
    struct p2_process process;
    unsigned long long length;
};
// 上一窗口快照（差分 + 缺页连续窗计数；RSS 只在仍是同一进程实例时读取）
struct mem_previous {
    bool used, rss_valid;
    struct p2_process key;
    struct p2_mem_stats value;
    unsigned long long rss, sampled_ns;
    unsigned int fault_streak;
};

static volatile sig_atomic_t exiting = 0;
static int pretty = 0;
static double baseline_faults = 1000;
static unsigned int sustain_windows = 1;
static unsigned int pid_filter = 0;
static unsigned long long aggregation_dropped = 0;
static struct mem_previous previous[P2_ROWS];
static unsigned long long reclaimed;
struct mem_health {
    __u64 totals_failed, ringbuf_dropped, mmap_failed, totals_full;
};
static char win_start[48], win_end[48];   // 当前窗口起止（墙钟 ISO，仅信息性）
static unsigned long long now_ns;         // 当前窗口结束时刻（单调钟）

static void on_sigint(int sig) { exiting = 1; }

static uint64_t mono_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static void iso_timestamp(char *out, size_t size)
{
    struct timespec ts;
    struct tm tm;
    char base[32];
    clock_gettime(CLOCK_REALTIME, &ts);
    gmtime_r(&ts.tv_sec, &tm);
    strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", &tm);
    snprintf(out, size, "%s.%03ldZ", base, ts.tv_nsec / 1000000);
}

// JSON 字符串转义：comm 来自内核，可能含引号/反斜杠/控制字符
static void json_escape(const char *in, char *out, size_t out_sz)
{
    size_t i, o = 0;
    for (i = 0; in[i] != '\0' && o + 7 < out_sz; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            out[o++] = '\\';
            out[o++] = (char)c;
        } else if (c < 0x20) {
            o += (size_t)snprintf(out + o, out_sz - o, "\\u%04x", c);
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

// 行前缀：scene/ts_ns/pid/uid/comm/process_start_ns/event/window（对齐 dev/yu 行格式）
static void prefix(const struct ev_common *c, unsigned long long generation,
                   const char *event)
{
    char comm[16 * 6 + 8];
    json_escape(c->comm, comm, sizeof(comm));
    printf("{\"scene\":\"mem\",\"ts_ns\":%llu,\"pid\":%u,\"uid\":%u,"
           "\"comm\":\"%s\",\"process_start_ns\":%llu,\"event\":\"%s\","
           "\"window\":{\"start\":\"%s\",\"end\":\"%s\"}",
           now_ns, c->pid, c->uid, comm, generation, event, win_start, win_end);
}

// C 检测器告警行（契约 §四 七字段内嵌；统一裁决在 Python 引擎层）
static void diagnosis(const struct ev_common *c, unsigned long long generation,
                      const char *type, const char *metrics,
                      const char *cause, const char *evidence, const char *advice)
{
    prefix(c, generation, "diagnosis");
    printf(",\"type\":\"%s\",\"key_metrics\":{%s},"
           "\"related_objects\":[{\"kind\":\"process\",\"pid\":%u}],"
           "\"suspected_root_cause\":\"%s\",\"evidence_chain\":[\"%s\"],"
           "\"recommendation\":[\"%s\"]}\n",
           type, metrics, c->pid, cause, evidence, advice);
}

// RSS 只在仍是同一进程实例时读取。start_boottime 与 /proc starttime 同源，后者按 tick 截断。
static bool read_rss(const struct p2_process *key, unsigned long long *rss, bool *gone)
{
    char path[64], line[4096];
    unsigned long long ticks = 0, resident, size;
    snprintf(path, sizeof(path), "/proc/%u", key->pid);
    int dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) {
        // procfs 拒绝访问、瞬时读取失败均不能视为进程退出。
        if (errno == ENOENT && kill(key->pid, 0) < 0 && errno == ESRCH)
            *gone = true;
        return false;
    }
    int stat_fd = openat(dir, "stat", O_RDONLY | O_CLOEXEC);
    if (stat_fd < 0) { close(dir); return false; }
    FILE *f = fdopen(stat_fd, "r");
    if (!f) { close(stat_fd); close(dir); return false; }
    bool ok = fgets(line, sizeof(line), f) != NULL; fclose(f);
    char *p = ok ? strrchr(line, ')') : NULL;
    if (!p) { close(dir); return false; }
    p += 2;
    for (int field = 3; field <= 22; field++) {
        char *next = strchr(p, ' ');
        if (field == 22) { ticks = strtoull(p, NULL, 10); break; }
        if (!next) { close(dir); return false; }
        p = next + 1;
    }
    long hz = sysconf(_SC_CLK_TCK), page_size = sysconf(_SC_PAGESIZE);
    if (hz <= 0 || page_size <= 0 || !ticks || !key->start_ns) { close(dir); return false; }
    if (ticks != key->start_ns / (1000000000ULL / hz)) {
        // 只回收已被更晚的进程实例复用的 PID，留出一个 tick 的取整误差。
        *gone = ticks > key->start_ns / (1000000000ULL / hz) + 1;
        close(dir);
        return false;
    }
    int rss_fd = openat(dir, "statm", O_RDONLY | O_CLOEXEC);
    close(dir);
    if (rss_fd < 0) return false;
    f = fdopen(rss_fd, "r");
    if (!f) { close(rss_fd); return false; }
    ok = fscanf(f, "%llu %llu", &size, &resident) == 2; fclose(f);
    if (ok) *rss = resident * page_size;
    return ok;
}

// 每窗口：drain counts map（累计值差分，遍历结束再回收退出实例）→ mem_metric 行 + MEM_PRESSURE 告警
static int emit_window(struct bpf_object *obj, double seconds, bool incomplete)
{
    struct p2_process key = {}, next;
    bool have_key = false;
    struct bpf_map *map = bpf_object__find_map_by_name(obj, "totals");
    if (!map) return -1;
    int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0) return -1;
    struct p2_mem_stats *values = calloc((size_t)cpus, sizeof(*values));
    if (!values) return -1;
    int fd = bpf_map__fd(map), result = -1;
    unsigned int visited = 0, expired_count = 0;
    unsigned int expired[P2_ROWS];
    while (bpf_map_get_next_key(fd, have_key ? &key : NULL, &next) == 0) {
        key = next; have_key = true;
        if (++visited > P2_ROWS) { errno = EOVERFLOW; goto done; }
        if (bpf_map_lookup_elem(fd, &key, values)) { if (errno == ENOENT) continue; goto done; }
        struct p2_mem_stats total = {};
        for (int cpu = 0; cpu < cpus; cpu++) {
            total.faults += values[cpu].faults; total.mmap_calls += values[cpu].mmap_calls;
            total.mmap_bytes += values[cpu].mmap_bytes; total.mmap_failures += values[cpu].mmap_failures;
            if (values[cpu].c.ts_ns >= total.c.ts_ns) { total.c = values[cpu].c; total.addr = values[cpu].addr; }
        }
        struct mem_previous *prev = NULL;
        for (unsigned int i = 0; i < P2_ROWS; i++) {
            // 回收后可能出现空洞。先找已有实例，不能遇到空槽就重置差分。
            if (!previous[i].used) {
                if (!prev) prev = &previous[i];
            } else if (!memcmp(&previous[i].key, &key, sizeof(key))) {
                prev = &previous[i];
                break;
            }
        }
        if (!prev) { aggregation_dropped++; continue; }
        unsigned long long faults = total.faults - prev->value.faults;
        unsigned long long calls = total.mmap_calls - prev->value.mmap_calls;
        unsigned long long bytes = total.mmap_bytes - prev->value.mmap_bytes;
        unsigned long long failures = total.mmap_failures - prev->value.mmap_failures;
        unsigned long long rss = 0;
        bool gone = false;
        bool rss_valid = read_rss(&key, &rss, &gone);
        // 至少保留末次有增量的窗口。确认进程消失且下一次差分为零后再删。
        if (gone && prev->used && !faults && !calls && !failures && !bytes)
            expired[expired_count++] = (unsigned int)(prev - previous);
        bool growth_valid = rss_valid && prev->rss_valid && now_ns > prev->sampled_ns;
        double growth = growth_valid ? ((long long)rss - (long long)prev->rss) / ((now_ns - prev->sampled_ns) / 1e9) : 0;
        unsigned int streak = 0;
        if (!incomplete && !aggregation_dropped && faults / seconds > baseline_faults * 5)
            streak = prev->fault_streak < UINT_MAX ? prev->fault_streak + 1 : UINT_MAX;
        *prev = (struct mem_previous){true, rss_valid, key, total, rss, now_ns, streak};
        if (!faults && !calls && !failures && !rss_valid) continue;
        if (pretty) {
            printf("MEM  pid=%u faults/s=%.2f mmap=%llu failures=%llu RSS=%s%llu\n",
                   key.pid, faults / seconds, calls, failures, rss_valid ? "" : "unknown:", rss);
        } else {
            prefix(&total.c, key.start_ns, "mem_metric");
            printf(",\"addr\":\"0x%llx\",\"faults\":%llu,\"faults_per_sec\":%.3f,"
                   "\"large_mmap_calls\":%llu,\"large_mmap_bytes\":%llu,"
                   "\"large_mmap_failures\":%llu,\"rss_valid\":%s,\"rss_bytes\":",
                   total.addr, faults, faults / seconds, calls, bytes, failures,
                   rss_valid ? "true" : "false");
            if (rss_valid) printf("%llu", rss); else fputs("null", stdout);
            printf(",\"rss_growth_valid\":%s,\"rss_growth_bytes_per_sec\":",
                   growth_valid ? "true" : "false");
            if (growth_valid) printf("%.3f", growth); else fputs("null", stdout);
            printf(",\"fault_streak_windows\":%u,\"fault_sustain_windows\":%u,"
                   "\"window_incomplete\":%s}\n",
                   streak, sustain_windows, incomplete ? "true" : "false");
        }
        if (streak >= sustain_windows) {
            char metrics[256];
            snprintf(metrics, sizeof(metrics),
                     "\"faults_per_sec\":%.3f,\"baseline_faults_per_sec\":%.3f,"
                     "\"top_pid\":%u,\"fault_streak_windows\":%u,\"fault_sustain_windows\":%u",
                     faults / seconds, baseline_faults, key.pid, streak, sustain_windows);
            diagnosis(&total.c, key.start_ns, "MEM_PRESSURE", metrics,
                      "同一进程的用户态缺页率达到持续异常条件",
                      "连续窗口缺页率超过阈值；大块 mmap 和 RSS 见同窗 mem_metric",
                      "检查工作集变化、mmap 行为和 cgroup 内存限额");
        }
    }
    if (errno != ENOENT) goto done;
    // 不能边遍历边删当前 key，否则 get_next_key 可能从头重扫。
    for (unsigned int i = 0; i < expired_count; ++i) {
        struct mem_previous *old = &previous[expired[i]];
        if (bpf_map_delete_elem(fd, &old->key) && errno != ENOENT)
            goto done;
        *old = (struct mem_previous){0};
        ++reclaimed;
    }
    result = 0;
done:
    free(values); return result;
}

// ringbuf 回调：OOM victim 事件行 + OOM_KILL 告警行（victim 身份不伪造——tracepoint 只给 PID）
static int handle_oom(void *ctx, void *data, size_t data_sz)
{
    const struct ev_mem *e = data;
    char metrics[160];
    const char *scope = e->oom_scope == OSMEDIC_OOM_CGROUP ? "cgroup" :
                        e->oom_scope == OSMEDIC_OOM_GLOBAL ? "global" : "unknown";

    (void)ctx;
    if (data_sz < sizeof(*e))
        return 0;
    now_ns = e->c.ts_ns;
    iso_timestamp(win_end, sizeof(win_end));
    snprintf(metrics, sizeof(metrics),
             "\"victim_pid\":%u,\"identity_known\":false,\"oom_scope\":\"%s\"",
             e->c.pid, scope);
    if (!pretty) {
        prefix(&e->c, 0, "oom");
        printf(",\"addr\":\"0x0\",\"identity_known\":false,"
               "\"oom_ts_ns\":%llu,\"oom_scope\":\"%s\"}\n", e->c.ts_ns, scope);
    }
    diagnosis(&e->c, 0, "OOM_KILL", metrics,
              "内核选中了 OOM 受害进程",
              e->oom_scope ? "已关联 mark_victim 与同线程 out_of_memory 上下文"
                           : "mark_victim 提供受害 PID，缺少对应的 OOM 上下文",
              "按 OOM 范围核查 cgroup 限额、内存回收和分配约束");
    return ferror(stdout) ? -EIO : 0;
}

// load 前改写探针 .rodata：const volatile __u32 target_pid(偏移0), ignored_pid(偏移4)
static int set_rodata(struct bpf_object *obj, unsigned int target_pid,
                      unsigned int ignored_pid)
{
    struct bpf_map *ro = bpf_object__find_map_by_name(obj, ".rodata");
    const void *init;
    void *copy;
    size_t sz = 0;

    if (!ro) {
        fprintf(stderr, "[警告] 探针无 .rodata 段，沿用编译期默认配置\n");
        return -1;
    }
    init = bpf_map__initial_value(ro, &sz);
    if (!init || sz < 8) {
        fprintf(stderr, "[警告] .rodata 尺寸异常，沿用编译期默认配置\n");
        return -1;
    }
    copy = malloc(sz);
    if (!copy)
        return -1;
    memcpy(copy, init, sz);
    memcpy(copy, &target_pid, sizeof(target_pid));     // 偏移 0
    memcpy((char *)copy + 4, &ignored_pid, sizeof(ignored_pid)); // 偏移 4
    if (bpf_map__set_initial_value(ro, copy, sz)) {
        fprintf(stderr, "[警告] 配置写入失败，沿用编译期默认配置\n");
        free(copy);
        return -1;
    }
    free(copy);
    return 0;
}

// 退出前收尾：读 .bss 计数器，输出 health 行（契约 v1.2 附属行；.bss = 声明顺序连排）
static void emit_health(struct bpf_object *obj)
{
    struct bpf_map *data = bpf_object__find_map_by_name(obj, ".bss");
    __u32 zero = 0;
    struct mem_health counters = {};


    if (!data)
        return;                    // 两个段都没有（不应发生）：不输出，不编造 0
    if (bpf_map_lookup_elem(bpf_map__fd(data), &zero, &counters))
        return;
    printf("{\"scene\":\"mem\",\"type\":\"health\","
           "\"ringbuf_dropped\":%llu,\"tracking_failures\":%llu,"
           "\"aggregation_dropped\":%llu,\"totals_failures\":%llu,"
           "\"totals_full\":%llu,\"mmap_tracking_failures\":%llu,"
           "\"reclaimed_instances\":%llu}\n",
           counters.ringbuf_dropped, counters.totals_failed + counters.mmap_failed,
           aggregation_dropped, counters.totals_failed, counters.totals_full,
           counters.mmap_failed, reclaimed);
}

int main(int argc, char **argv)
{
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_link *links[7] = { NULL };
    struct bpf_map *map = NULL;
    struct ring_buffer *rb = NULL;
    // 缺页/mmap/OOM/cleanup 5 程序（硬失败）+ fentry/fexit out_of_memory 2 程序（BTF 降级）
    const char *prog_names[7] = { "fault", "mmap_enter", "mmap_exit",
                                  "oom", "cleanup", "oom_enter", "oom_exit" };
    long duration_sec = 0;
    uint64_t begin_ns, interval_ns = 1000000000ULL;
    uint64_t window_start_ns = 0;
    int i, err = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pretty")) {
            pretty = 1;
        } else if (!strcmp(argv[i], "--duration") && i + 1 < argc) {
            duration_sec = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--interval-ms") && i + 1 < argc) {
            const char *ms = argv[++i];
            if (strcmp(ms, "500") && strcmp(ms, "1000")) return 2;
            interval_ns = strtoull(ms, NULL, 10) * 1000000ULL;
        } else if (!strcmp(argv[i], "--pid") && i + 1 < argc) {
            pid_filter = (unsigned int)atol(argv[++i]);
        } else if (!strcmp(argv[i], "--baseline-faults") && i + 1 < argc) {
            baseline_faults = atof(argv[++i]);
        } else if (!strcmp(argv[i], "--sustain-windows") && i + 1 < argc) {
            sustain_windows = (unsigned int)atol(argv[++i]);
        } else {
            fprintf(stderr, "[用法] %s [--duration N] [--interval-ms 500|1000] [--pretty] [--pid P] "
                    "[--baseline-faults R] [--sustain-windows N]\n", argv[0]);
            return 1;
        }
    }
    if (baseline_faults <= 0 || sustain_windows == 0) {
        fprintf(stderr, "[错误] --baseline-faults/--sustain-windows 取值非法\n");
        return 1;
    }

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    // ① open：读取 BPF 目标（相对路径，必须在仓库根目录运行）
    obj = bpf_object__open_file("build/mem_pressure.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "[错误] 打不开 build/mem_pressure.bpf.o —— 先在仓库根目录 make\n");
        return 1;
    }

    map = bpf_object__find_map_by_name(obj, ".bss");
    if (!map || bpf_map__value_size(map) != sizeof(struct mem_health)) {
        fprintf(stderr, "[错误] mem_pressure.bpf.o 健康计数布局不匹配，请重新构建\n");
        err = 1;
        goto cleanup;
    }
    set_rodata(obj, pid_filter, (unsigned int)getpid());

    // fentry/fexit out_of_memory 依赖 BTF 跟踪点：内核不支持时降级（OOM scope=unknown，不伪造）
    if (libbpf_find_vmlinux_btf_id("out_of_memory", BPF_TRACE_FENTRY) <= 0) {
        fprintf(stderr, "[警告] 无 out_of_memory BTF，OOM 范围上下文不可观测（降级为 unknown）\n");
        bpf_program__set_autoload(bpf_object__find_program_by_name(obj, "oom_enter"), false);
        bpf_program__set_autoload(bpf_object__find_program_by_name(obj, "oom_exit"), false);
    }

    // ② load：Verifier 安检 + JIT
    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "[错误] 加载失败（errno=%d）——检查是否 root；上方 verifier 日志会写明拒绝原因\n", err);
        goto cleanup;
    }

    for (i = 0; i < 7; i++) {
        prog = bpf_object__find_program_by_name(obj, prog_names[i]);
        if (!prog) {
            if (i >= 5)
                continue;       // 降级关闭的程序（防御分支：正常仍可找到）
            fprintf(stderr, "[错误] BPF 目标里找不到 %s\n", prog_names[i]);
            err = 1;
            goto cleanup;
        }
        if (!bpf_program__autoload(prog))
            continue;           // 已降级关闭（无 BTF）
        links[i] = bpf_program__attach(prog);
        if (!links[i]) {
            if (i >= 5) {
                fprintf(stderr, "[警告] %s 挂载失败（无 BTF 跟踪点？），OOM 范围上下文不可观测\n",
                        prog_names[i]);
                continue;
            }
            fprintf(stderr, "[错误] 挂载 %s 失败\n", prog_names[i]);
            err = 1;
            goto cleanup;
        }
    }

    map = bpf_object__find_map_by_name(obj, "events");
    if (!map) {
        fprintf(stderr, "[错误] 找不到 events map\n");
        err = 1;
        goto cleanup;
    }
    rb = ring_buffer__new(bpf_map__fd(map), handle_oom, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "[错误] 创建 ring buffer 失败\n");
        err = 1;
        goto cleanup;
    }

    fprintf(stderr, "[提示] mem_pressure 采集缺页/大块 mmap/OOM");
    if (pid_filter)
        fprintf(stderr, "，目标 pid=%u", pid_filter);
    fprintf(stderr, "，缺页基线 %.0f 次/s（告警阈值 = 基线×5）", baseline_faults);
    if (duration_sec > 0) {
        fprintf(stderr, "，%ld 秒后自动退出\n", duration_sec);
    } else {
        fprintf(stderr, "，按 Ctrl+C 退出\n");
    }

    // ③ poll：按单调时钟等待下一窗口，避免整秒截断和轮询累积漂移
    begin_ns = window_start_ns = mono_ns();
    iso_timestamp(win_start, sizeof(win_start));
    bool failed = false;
    while (!exiting) {
        uint64_t now;
        uint64_t elapsed = mono_ns() - window_start_ns;
        int wait_ms = elapsed >= interval_ns ? 0 : (interval_ns - elapsed + 999999) / 1000000;
        err = ring_buffer__poll(rb, wait_ms > 100 ? 100 : wait_ms);
        if (err == -EINTR) { err = 0; break; }
        if (err < 0) {
            fprintf(stderr, "[错误] ringbuf poll 失败: %d\n", err);
            break;
        }
        now = mono_ns();
        if (now - window_start_ns >= interval_ns) {
            double seconds = (now - window_start_ns) / 1e9;
            // 任何历史丢失都可能污染未完成配对：保守抑制本次运行余下的阈值告警
            struct bpf_map *bss = bpf_object__find_map_by_name(obj, ".bss");
            __u32 zero = 0;
            struct mem_health counters = {};
            bool incomplete = true;
            if (bss && !bpf_map_lookup_elem(bpf_map__fd(bss), &zero, &counters))
                incomplete = counters.totals_failed || counters.mmap_failed || counters.ringbuf_dropped || aggregation_dropped;
            now_ns = now;
            iso_timestamp(win_end, sizeof(win_end));
            if (emit_window(obj, seconds, incomplete)) {
                fprintf(stderr, "[错误] 读取 mem counts map 失败: %s\n", strerror(errno));
                failed = true;
                break;
            }
            if (duration_sec > 0 && (now - begin_ns) / 1000000000ULL >= (uint64_t)duration_sec)
                break;
            window_start_ns = now;
            memcpy(win_start, win_end, sizeof(win_start));
        }
    }

    // ④ 退出前收尾：health 行（契约 v1.2 附属行）
    emit_health(obj);
    if (!failed && err >= 0) err = 0;
    else err = -1;

cleanup:
    ring_buffer__free(rb);
    for (i = 0; i < 7; i++)
        bpf_link__destroy(links[i]);
    bpf_object__close(obj);
    /* ring_buffer__poll 返回"消费事件数"（≥0）或负错误码；只有负值才是失败 */
    return err != 0;
}
