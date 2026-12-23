// 场景3 io_latency 的用户态加载器
// 职责：装探针（块层 4 程序 + native AIO 2 程序）→ 从 ringbuf 收 I/O 延迟事件 →
//       按接口契约 B 输出 JSON Lines（stdout 纯 JSONL，提示走 stderr）→
//       退出前输出 health 行（ringbuf 丢弃 + 配对失败 + AIO 配对计数）
// CLI：--duration N   采集 N 秒自动退出（默认无限，Ctrl+C 退出）
//      --pretty      人类表格输出到 stdout（默认 JSONL）
//      --pid P       只采集目标进程（0 = 不过滤，改写探针 .rodata）
// 全量上报无阈值过滤：判定在 Python 引擎层（规则外置，见 docs/过程性文档/开发指南_场景3_IO延迟.md）
// AIO 两程序（fentry/fexit）依赖 BTF 跟踪点，挂载失败仅告警降级（块层四程序不受影响）
// 设计详见 docs/过程性文档/开发指南_场景3_IO延迟.md §四
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "events.h"

static volatile sig_atomic_t exiting = 0;
static int pretty = 0;

static void on_sigint(int sig) { exiting = 1; }

// JSON 字符串转义：comm/disk 来自内核，可能含引号/反斜杠/控制字符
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

// ringbuf 回调：每收到一个 I/O 事件，按契约打印一行 JSON
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct ev_io *e = data;
    char comm[16 * 6 + 8];
    char disk[32 * 6 + 8];

    (void)ctx;
    if (data_sz < sizeof(*e))
        return 0;
    json_escape(e->c.comm, comm, sizeof(comm));
    json_escape(e->disk, disk, sizeof(disk));

    if (pretty) {
        printf("%-8u %-16.15s %-6s %u:%u %-10s %8u %12llu %12llu\n",
               e->c.pid, comm,
               e->operation == OSMEDIC_IO_AIO_REAP ? "AIO" :
               (e->operation == 1 ? "write" : "read"),
               e->major, e->minor, disk, e->bytes,
               e->queue_ns / 1000, e->delta_ns / 1000);
    } else {
        printf("{\"scene\":\"io\",\"ts_ns\":%llu,\"pid\":%u,\"uid\":%u,"
               "\"comm\":\"%s\",\"delta_ns\":%llu,\"process_start_ns\":%llu,"
               "\"bytes\":%llu,\"major\":%u,\"minor\":%u,\"operation\":%u,"
               "\"queue_depth\":%u,\"error\":%u,\"disk\":\"%s\",\"queue_ns\":%llu}\n",
               e->c.ts_ns, e->c.pid, e->c.uid, comm,
               e->delta_ns, e->process_start_ns, e->bytes,
               e->major, e->minor, e->operation,
               e->queue_depth, e->error, disk, e->queue_ns);
    }
    return 0;
}

// load 前改写探针 .rodata：const volatile __u32 target_pid 位于偏移 0
static int set_target_pid(struct bpf_object *obj, unsigned int target_pid)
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
    if (!init || sz < 4) {
        fprintf(stderr, "[警告] .rodata 尺寸异常，沿用编译期默认配置\n");
        return -1;
    }
    copy = malloc(sz);
    if (!copy)
        return -1;
    memcpy(copy, init, sz);
    memcpy(copy, &target_pid, sizeof(target_pid));   // 偏移 0
    if (bpf_map__set_initial_value(ro, copy, sz)) {
        fprintf(stderr, "[警告] 配置写入失败，沿用编译期默认配置\n");
        free(copy);
        return -1;
    }
    free(copy);
    return 0;
}

// 退出前收尾：读 .bss 全部计数器，输出 health 行（契约 v1.5 附属行）
// .bss 布局 = 探针全局变量按声明顺序连排（8 个 __u64，8 字节对齐）
static void emit_health(struct bpf_object *obj)
{
    struct bpf_map *data = bpf_object__find_map_by_name(obj, ".bss");
    __u32 zero = 0;
    __u64 counters[8];

    if (!data)
        data = bpf_object__find_map_by_name(obj, ".data");
    if (!data)
        return;                    // 两个段都没有（不应发生）：不输出，不编造 0
    if (bpf_map_lookup_elem(bpf_map__fd(data), &zero, counters) || sizeof(counters) > 4096)
        return;
    printf("{\"scene\":\"io\",\"type\":\"health\","
           "\"ringbuf_dropped\":%llu,\"tracking_failures\":%llu,"
           "\"partial_completions\":%llu,\"requeues\":%llu,"
           "\"active_requests\":%llu,"
           "\"aio_unmatched\":%llu,\"aio_unreadable\":%llu,\"aio_oversize_batches\":%llu}\n",
           counters[1], counters[0], counters[2], counters[3], counters[4],
           counters[5], counters[6], counters[7]);
}

int main(int argc, char **argv)
{
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_link   *links[6] = { NULL };
    struct bpf_map    *map  = NULL;
    struct ring_buffer *rb  = NULL;
    // 块层 4 程序（硬失败）+ AIO 2 程序（BTF 不可用时降级）
    const char *prog_names[6] = { "record_insert", "record_issue",
                                  "record_complete", "record_requeue",
                                  "record_aio_complete", "record_aio_reap" };
    unsigned int target_pid = 0;
    long duration_sec = 0;
    time_t deadline = 0;
    int i, err = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pretty")) {
            pretty = 1;
        } else if (!strcmp(argv[i], "--duration") && i + 1 < argc) {
            duration_sec = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--pid") && i + 1 < argc) {
            target_pid = (unsigned int)atol(argv[++i]);
        } else {
            fprintf(stderr, "[用法] %s [--duration N] [--pretty] [--pid P]\n", argv[0]);
            return 1;
        }
    }

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    // ① open：读取 BPF 目标（相对路径，必须在仓库根目录运行）
    obj = bpf_object__open_file("build/io_latency.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "[错误] 打不开 build/io_latency.bpf.o —— 先在仓库根目录 make\n");
        return 1;
    }

    set_target_pid(obj, target_pid);

    // ② load：Verifier 安检 + JIT
    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "[错误] 加载失败（errno=%d）——检查是否 root；上方 verifier 日志会写明拒绝原因\n", err);
        goto cleanup;
    }

    for (i = 0; i < 6; i++) {
        prog = bpf_object__find_program_by_name(obj, prog_names[i]);
        if (!prog) {
            fprintf(stderr, "[错误] BPF 目标里找不到 %s\n", prog_names[i]);
            err = 1;
            goto cleanup;
        }
        links[i] = bpf_program__attach(prog);
        if (!links[i]) {
            if (i >= 4) {
                // AIO 程序依赖 BTF 跟踪点（fentry/fexit）：内核不支持时降级，只跑块层
                fprintf(stderr, "[警告] %s 挂载失败（无 BTF 跟踪点？），AIO 取回等待不可观测\n",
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
    rb = ring_buffer__new(bpf_map__fd(map), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "[错误] 创建 ring buffer 失败\n");
        err = 1;
        goto cleanup;
    }

    if (pretty)
        printf("%-8s %-16s %-6s %-8s %-10s %8s %12s %12s\n",
               "PID", "COMM", "OP", "DEV", "DISK", "BYTES", "Q(us)", "D(us)");
    fprintf(stderr, "[提示] io_latency 采集块层延迟 + AIO 取回等待事件");
    if (target_pid)
        fprintf(stderr, "，目标 pid=%u", target_pid);
    if (duration_sec > 0) {
        deadline = time(NULL) + duration_sec;
        fprintf(stderr, "，%ld 秒后自动退出\n", duration_sec);
    } else {
        fprintf(stderr, "，按 Ctrl+C 退出\n");
    }

    // ③ poll：每 100ms 轮询
    while (!exiting) {
        if (deadline && time(NULL) >= deadline)
            break;
        err = ring_buffer__poll(rb, 100);
        if (err == -EINTR) { err = 0; break; }
        if (err < 0) {
            fprintf(stderr, "[错误] ringbuf poll 失败: %d\n", err);
            break;
        }
    }

    // ④ 退出前收尾：health 行（契约 v1.5 附属行）
    emit_health(obj);
    err = 0;

cleanup:
    ring_buffer__free(rb);
    for (i = 0; i < 6; i++)
        bpf_link__destroy(links[i]);
    bpf_object__close(obj);
    /* ring_buffer__poll 返回"消费事件数"（≥0）或负错误码；只有负值才是失败 */
    return err < 0 ? 1 : 0;
}
