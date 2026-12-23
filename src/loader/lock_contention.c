// 场景5 lock_contention 的用户态加载器
// 职责：装探针（enter/sched_switch/exit/线程退出清理 共 4 个程序）→ 从 ringbuf 收慢 futex 事件
//       → 按接口契约 B 输出 JSON Lines（stdout 纯 JSONL，提示走 stderr）
//       → 退出前输出 health 行（ringbuf 丢弃计数）与 lock_stack 行（等待栈帧）
// CLI：--duration N      采集 N 秒自动退出（默认无限，Ctrl+C 退出）
//      --pretty         人类表格输出到 stdout（默认 JSONL）
//      --threshold-us U 只上报耗时 >= U 微秒的 futex（默认 100，改写探针 .rodata）
//      --pid P          只采集目标进程（0 = 不过滤，改写探针 .rodata）
// 设计详见 docs/过程性文档/开发指南_场景5_锁竞争.md §四
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "events.h"

#define STACK_DEPTH 32
#define MAX_STACK_REFS (1 << 16)     // 事件里出现过的 stack_id 上限（退出时排序去重）

static volatile sig_atomic_t exiting = 0;   // Ctrl+C / --duration 到时 退出标志
static int pretty = 0;

// 事件里出现过的 stack_id 收集表：退出时排序去重后逐个 dump 栈表
static int stack_refs[MAX_STACK_REFS];
static int stack_ref_n = 0;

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

static int cmp_int(const void *a, const void *b)
{
    return *(const int *)a - *(const int *)b;
}

// ringbuf 回调：每收到一个慢 futex 事件，按契约打印一行 JSON；顺带收集 stack_id
static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct ev_lock *e = data;
    char comm[16 * 6 + 8];   // 转义后最坏 6 倍 + 余量

    (void)ctx;
    if (data_sz < sizeof(*e))
        return 0;
    json_escape(e->c.comm, comm, sizeof(comm));

    if (e->stack_id != -1 && stack_ref_n < MAX_STACK_REFS)
        stack_refs[stack_ref_n++] = e->stack_id;

    if (pretty) {
        printf("%-8u %-16.15s %-4d %-20s %12llu %6u\n",
               e->c.pid, comm, e->op, "lock",
               e->duration_ns / 1000, e->waiter_count);
    } else {
        // uaddr 必须 hex 字符串：64 位地址超 JSON number 安全整数范围（契约 §2.3）
        printf("{\"scene\":\"lock\",\"ts_ns\":%llu,\"pid\":%u,\"uid\":%u,"
               "\"comm\":\"%s\",\"uaddr\":\"0x%llx\",\"op\":%d,"
               "\"duration_ns\":%llu,\"tid\":%u,"
               "\"process_start_ns\":%llu,\"waiter_count\":%u,"
               "\"stack_id\":%d,\"offcpu_ns\":%llu,\"ret\":%d}\n",
               e->c.ts_ns, e->c.pid, e->c.uid, comm,
               (unsigned long long)e->uaddr, e->op, e->duration_ns, e->tid,
               e->process_start_ns, e->waiter_count,
               e->stack_id, e->offcpu_ns, e->ret);
    }
    return 0;
}

// load 前改写探针 .rodata（struct cfg 偏移 0）实现 --threshold-us / --pid 运行时调参
// 注意：set_initial_value 后缓冲区需保持有效到 load 完成，故不 free（进程短命，可接受）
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
    memcpy(copy, &threshold_ns, sizeof(threshold_ns));        // 偏移 0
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
    printf("{\"scene\":\"lock\",\"type\":\"health\",\"ringbuf_dropped\":%llu}\n",
           dropped);
}

// 退出前收尾：按事件引用过的 stack_id 逐个 dump 栈表，输出 lock_stack 行
static void emit_stacks(struct bpf_object *obj)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, "stacks");
    unsigned long long frames[STACK_DEPTH];
    int i, j, fd, unique_n;

    if (!map || stack_ref_n == 0)
        return;
    fd = bpf_map__fd(map);

    qsort(stack_refs, (size_t)stack_ref_n, sizeof(int), cmp_int);
    unique_n = 0;
    for (i = 0; i < stack_ref_n; i++)
        if (unique_n == 0 || stack_refs[i] != stack_refs[unique_n - 1])
            stack_refs[unique_n++] = stack_refs[i];

    for (i = 0; i < unique_n; i++) {
        if (bpf_map_lookup_elem(fd, &stack_refs[i], frames)) {
            fprintf(stderr, "[提示] 栈 %d 已被逐出栈表，跳过\n", stack_refs[i]);
            continue;
        }
        printf("{\"scene\":\"lock_stack\",\"stack_id\":%d,\"frames\":[", stack_refs[i]);
        for (j = 0; j < STACK_DEPTH && frames[j]; j++)
            printf("%s\"0x%llx\"", j ? "," : "", frames[j]);
        printf("]}\n");
    }
}

int main(int argc, char **argv)
{
    struct bpf_object *obj = NULL;
    struct bpf_program *prog = NULL;
    struct bpf_link   *links[4] = { NULL, NULL, NULL, NULL };
    struct bpf_map    *map  = NULL;
    struct ring_buffer *rb  = NULL;
    const char *prog_names[4] = { "trace_futex_enter", "trace_sched_switch",
                                  "trace_futex_exit", "trace_thread_exit" };
    unsigned long long threshold_ns = 100000;   // 默认 100µs
    unsigned int target_pid = 0;                // 默认不过滤
    long duration_sec = 0;
    time_t deadline = 0;
    int i, err = 0;

    // CLI 解析（保持与骨架同风格，不引 getopt）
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
    obj = bpf_object__open_file("build/lock_contention.bpf.o", NULL);
    if (!obj) {
        fprintf(stderr, "[错误] 打不开 build/lock_contention.bpf.o —— 先在仓库根目录 make\n");
        return 1;
    }

    // load 前注入配置（.rodata 初始值改写：threshold_ns @0 + target_pid @8）
    set_cfg(obj, threshold_ns, target_pid);

    // ② load：Verifier 安检 + JIT
    err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "[错误] 加载失败（errno=%d）——检查是否 root；上方 verifier 日志会写明拒绝原因\n", err);
        goto cleanup;
    }

    // 挂载 4 个程序到各自声明的 tracepoint
    for (i = 0; i < 4; i++) {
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

    // events map 绑定到回调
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

    // 人类提示一律走 stderr，保证 stdout 管道纯净（契约 §2.1）
    if (pretty)
        printf("%-8s %-16s %-4s %-20s %12s %6s\n", "PID", "COMM", "OP", "SCENE", "WAIT(us)", "WAITER");
    fprintf(stderr, "[提示] lock_contention 采集慢 futex（>= %llu µs）", threshold_ns / 1000);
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
        /* libbpf returns a positive event count after a successful poll. */
        err = 0;
    }

    // ④ 退出前收尾（map 仍打开时）：health 行 + 等待栈 dump（契约 v1.2 附属行）
    emit_health(obj);
    emit_stacks(obj);

cleanup:
    ring_buffer__free(rb);
    for (i = 0; i < 4; i++)
        bpf_link__destroy(links[i]);
    bpf_object__close(obj);
    /* ring_buffer__poll 返回"消费事件数"（≥0）或负错误码；只有负值才是失败
       （12-09 实测：最后一次 poll 恰好有事件时被误判退出码 1） */
    return err < 0 ? 1 : 0;
}
