// 场景6 net_latency 的用户态加载器
// 职责：装探针（connect 进/出、sendto、recvfrom、线程退出清理 共 5 个程序）→ 从 ringbuf
//       收慢网络事件 → 按接口契约 B 输出 JSON Lines（stdout 纯 JSONL，提示走 stderr）
//       → 退出前输出 health 行（ringbuf 丢弃计数）
// CLI：--duration N      采集 N 秒自动退出（默认无限，Ctrl+C 退出）
//      --pretty         人类表格输出到 stdout（默认 JSONL）
//      --threshold-us U 只上报耗时 >= U 微秒的事件（默认 100，改写探针 .rodata）
//      --pid P          只采集目标进程（0 = 不过滤，改写探针 .rodata）
// 设计详见 docs/过程性文档/开发指南_场景6_网络服务延迟.md §四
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

// JSON 字符串转义：comm 来自内核（最多 15 字符），可能含引号/反斜杠/控制字符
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

// IPv4 网络序 → 点分十进制字符串（无 JSON 精度问题，且比 hex 可读；契约 v1.4）
static void addr_to_str(unsigned int addr_be, char *out, size_t sz)
{
    const unsigned char *b = (const unsigned char *)&addr_be;

    snprintf(out, sz, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

// ringbuf 回调：每收到一个慢网络事件，按契约打印一行 JSON
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct ev_net *e = data;
    char comm[16 * 6 + 8];
    char daddr[16];

    (void)ctx;
    if (data_sz < sizeof(*e))
        return 0;
    json_escape(e->c.comm, comm, sizeof(comm));
    addr_to_str(e->addr_be, daddr, sizeof(daddr));

    if (pretty) {
        printf("%-8u %-16.15s %-4u %-16s %6u %12llu\n",
               e->c.pid, comm, e->op, daddr, e->dport,
               e->duration_ns / 1000);
    } else {
        printf("{\"scene\":\"net\",\"ts_ns\":%llu,\"pid\":%u,\"uid\":%u,"
               "\"comm\":\"%s\",\"tid\":%u,\"op\":%u,\"dport\":%u,"
               "\"daddr\":\"%s\",\"duration_ns\":%llu,"
               "\"process_start_ns\":%llu,\"ret\":%d}\n",
               e->c.ts_ns, e->c.pid, e->c.uid, comm, e->tid, e->op,
               e->dport, daddr, e->duration_ns, e->process_start_ns, e->ret);
    }
    return 0;
}

// load 前改写探针 .rodata（struct cfg 偏移 0）实现 --threshold-us / --pid 运行时调参
static int set_cfg(struct bpf_object *obj, unsigned long long threshold_ns,
                   unsigned int target_pid)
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
    if (!init || sz < 12) {   // struct cfg { u64 threshold_ns; u32 target_pid; } 有效区 12B
        fprintf(stderr, "[警告] .rodata 尺寸异常，沿用编译期默认配置\n");
        return -1;
    }
    copy = malloc(sz);
    if (!copy)
        return -1;
    memcpy(copy, init, sz);
    memcpy(copy, &threshold_ns, sizeof(threshold_ns));          // 偏移 0
    memcpy((char *)copy + 8, &target_pid, sizeof(target_pid)); // 偏移 8
    if (bpf_map__set_initial_value(ro, copy, sz)) {
        fprintf(stderr, "[警告] 配置写入失败，沿用编译期默认配置\n");
        return -1;
    }
    return 0;
}

// 退出前收尾：读 ringbuf_dropped（无初始化值的全局变量 → .bss 段 map）输出 health 行
static void emit_health(struct bpf_object *obj)
{
    struct bpf_map *data = bpf_object__find_map_by_name(obj, ".bss");
    __u32 zero = 0;
    unsigned long long dropped = 0;

    if (!data)
        data = bpf_object__find_map_by_name(obj, ".data");  // 若日后给初值则落 .data
    if (!data)
        return;                    // 两个段都没有（不应发生）：不输出，不编造 0
    if (bpf_map_lookup_elem(bpf_map__fd(data), &zero, &dropped))
        return;
    printf("{\"scene\":\"net\",\"type\":\"health\",\"ringbuf_dropped\":%llu}\n",
           dropped);
}

int main(int argc, char **argv)
{
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_link   *links[5] = { NULL };
    struct bpf_map    *map  = NULL;
    struct ring_buffer *rb  = NULL;
    const char *prog_names[5] = { "trace_connect_enter", "trace_sendto_enter",
                                  "trace_connect_exit", "trace_recvfrom_exit",
                                  "trace_thread_exit" };
    unsigned long long threshold_ns = 100000;   // 默认 100µs
    unsigned int target_pid = 0;
    long duration_sec = 0;
    time_t deadline = 0;
    int i, err = 0;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pretty")) {
            pretty = 1;
        } else if (!strcmp(argv[i], "--duration") && i + 1 < argc) {
            duration_sec = atol(argv[++i]);
        } else if (!strcmp(argv[i], "--threshold-us") && i + 1 < argc) {
            threshold_ns = (unsigned long long)atol(argv[++i]) * 1000;
        } else if (!strcmp(argv[i], "--pid") && i + 1 < argc) {
            target_pid = (unsigned int)atol(argv[++i]);
        } else {
            fprintf(stderr, "[用法] %s [--duration N] [--pretty] [--threshold-us U] [--pid P]\n", argv[0]);
            return 1;
        }
    }

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);

    // ① open：读取 BPF 目标（相对路径，必须在仓库根目录运行）
    obj = bpf_object__open_file("build/net_latency.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "[错误] 打不开 build/net_latency.bpf.o —— 先在仓库根目录 make\n");
        return 1;
    }

    set_cfg(obj, threshold_ns, target_pid);

    // ② load：Verifier 安检 + JIT
    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "[错误] 加载失败（errno=%d）——检查是否 root；上方 verifier 日志会写明拒绝原因\n", err);
        goto cleanup;
    }

    for (i = 0; i < 5; i++) {
        prog = bpf_object__find_program_by_name(obj, prog_names[i]);
        if (!prog) {
            fprintf(stderr, "[错误] BPF 目标里找不到 %s\n", prog_names[i]);
            err = 1;
            goto cleanup;
        }
        links[i] = bpf_program__attach(prog);
        if (!links[i]) {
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
        printf("%-8s %-16s %-4s %-16s %6s %12s\n", "PID", "COMM", "OP", "DADDR", "DPORT", "LAT(us)");
    fprintf(stderr, "[提示] net_latency 采集慢网络事件（>= %llu µs）", threshold_ns / 1000);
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

    // ④ 退出前收尾：health 行（契约 v1.4 附属行）
    emit_health(obj);
    err = 0;

cleanup:
    ring_buffer__free(rb);
    for (i = 0; i < 5; i++)
        bpf_link__destroy(links[i]);
    bpf_object__close(obj);
    /* ring_buffer__poll 返回"消费事件数"（≥0）或负错误码；只有负值才是失败 */
    return err < 0 ? 1 : 0;
}
