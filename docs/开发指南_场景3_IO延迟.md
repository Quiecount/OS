# 开发指南 · 场景3：I/O 延迟抖动（块层配对 + native AIO 取回等待）

> 状态：2026-12-04 完整实现并合入 main（契约 v1.5）。
> **来源声明**：探针与 AIO 设计移植自 dev/yu 分支 1648542（"场景三定位 AIO 取回等待并附实测对照"），
> 加载器按 main 独立加载器模板重写，分析层接入阶段 3 规则引擎（本文档即融合记录）。

## 一、为什么场景3要"块层 + AIO"两层

块层探针测的是"请求下发→块层完成"（service time），但用 native AIO 的应用
（fio/libaio、数据库）真正等的时间是三段：

```
io_submit 提交 → [入队→下发 queue_ns] → [下发→完成 delta_ns] → 内核 aio_complete
              → ★应用还没来取★ → 应用 io_getevents 取回（operation=2 事件）
```

dev/yu 实测（2026-12-03，72 轮交叉复测）：限速高队列写负载下 fio 感知完成延迟
P99 超 5ms（20 次里 18 次），但块层窗口 P99 仅 2.62ms——**大头耗在"内核做完了→
应用来取"这段**，块层探针完全看不见，导致异常检出 0/10。补上 AIO 取回等待探针后
检出 0/6→6/6、误报 0/6（46,230/46,230 请求配对成功）。

这是"症状≠因果"的活案例：应用说慢，块层说我不慢——慢在取回环节。

## 二、探针（src/probes/io_latency.bpf.c，移植自 dev/yu，逻辑零改动）

| 程序 | 挂载点 | 职责 |
|---|---|---|
| record_insert | tp_btf/block_rq_insert | 记入队时刻（LRU 表；请求指针可能复用，以 start_time_ns 防配错） |
| record_issue | tp_btf/block_rq_issue | 记下发时刻 + 设备/字节/队列深度，入 starts 表 |
| record_complete | tp_btf/block_rq_complete | 取差值 delta_ns（部分完成不提前结束计时）→ ringbuf |
| record_requeue | tp_btf/block_rq_requeue | 清理（设备在途深度 --） |
| record_aio_complete | fentry/aio_complete | 内核 AIO 完成时刻入 aio_completed 表（key=上下文+请求标识） |
| record_aio_reap | fexit/aio_read_events_ring | 应用取回时 bpf_loop 配对，输出"完成→取回"等待事件 |

- **全量上报无阈值过滤**：判定在 Python 引擎层（规则外置），探针只做采集——与
  "复杂逻辑放用户态"的仓库约束一致
- **AIO 依赖 BTF 跟踪点**：加载器对 fentry/fexit 挂载失败仅告警降级（纯块层照常）
- 计数器（.bss，health 行自证）：ringbuf_dropped / tracking_failures /
  partial_completions / requeues / aio_unmatched / aio_unreadable / aio_oversize_batches

## 三、加载器（src/loader/io_latency.c，按 net_latency.c 模板新写）

- CLI：`--duration N` / `--pretty` / `--pid P`（改写 .rodata 的 target_pid）
- 事件行：契约 §2.3 io 全字段 JSONL
- health 行：契约 v1.5——8 个计数器，aio_unmatched>0 时引擎降置信度（取回事件可能漏配对）

## 四、分析层（接入阶段 3 引擎，零引擎改动 + 一个新入口）

数据流与场景 5/6 同构：`windowing（(pid, major, minor, operation) 窗口聚合）→
engine.evaluate_io（rules/io.conf）→ report`。AIO_REAP 事件 major/minor=0，
天然独立聚合。

### 4.1 规则（rules/io.conf，双口径）

| 键 | 默认 | 说明 |
|---|---|---|
| io_min_samples | 20 | 触发窗内最小完成样本数（小样本不判定） |
| service_avg_ms | 5.0 | 下发→完成 平均延迟阈值 |
| queue_avg_ms | 5.0 | 入队→下发 平均排队阈值（独立触发维度） |
| queue_min_samples | 10 | 排队判定的最小配对样本数 |
| aio_min_samples | 20 | AIO 取回等待判定最小样本数 |
| aio_reap_avg_ms | 3.0 | AIO 完成→取回 平均等待阈值（对齐 dev/yu 实测 3ms） |
| over_ratio | 0.01 | 超阈样本占比阈值（P99 语义） |

**双口径触发（2026-12-04 实测教训）**：I/O 延迟是重尾分布——99% 样本 µs 级、
1% 样本 ms 级，**平均值抓不住尾延迟异常**（实测 avg 0.82ms 但 max 10.6ms/占比
0.37%）。触发条件 = 平均量 ≥ 阈值 **或** 超阈占比 > over_ratio（后者是 dev/yu
实测 6/6 检出用的口径）。windowing 按 report.py 下传的阈值做超阈计数。

### 4.2 分段归因 latency_component（吸收 dev/yu io_candidate 设计）

IO_JITTER 触发后按两段表现输出 `latency_component`——症状之下直接回答"慢在哪一段"：

| component | 条件 | 根因方向 |
|---|---|---|
| queue | 入队→下发超阈值（下发后不超） | 排队压力：设备共享饱和/限流 |
| service | 下发→完成超阈值（排队段不超） | 设备服务能力：缓存/介质/慢设备 |
| both | 两段都超 | 设备过载 |

排队段配对样本不足（合并请求等边界 queue_ns=0）时 component 只能判 service，
并写入 `missing_evidence` 声明"排队贡献无法定量排除"——诚实边界。

### 4.3 AIO_COMPLETION_WAIT

独立异常类型（契约 v1.4→v1.5 新增枚举）：operation=2 事件按 (pid) 聚合判定。
与 IO_JITTER 分开上报的意义：块层不慢而取回慢 → 问题在应用侧取回策略（批次/
频率/线程调度），不是设备——两类异常同时出现时报告可交叉印证。

## 五、基线校准 baseline.py（吸收 dev/yu make_baseline 设计）

机器相关阈值不再只靠手工标定 conf：

```bash
# 1. 跑一次正常负载（≥60s，凑满 6 个 10s 窗）
sudo ./build/io_latency --duration 70 > normal.jsonl
# 2. 生成基线：各场景窗口指标 P95（每窗取最繁忙对象，再取 P95——保守上界）
python3 analysis/baseline.py --input normal.jsonl > baseline.json
# 3. 报告时消费：P95 × multiplier(默认5) 覆盖 conf 阈值（取 max，防基线过低）
python3 analysis/report.py --input events.jsonl --baseline baseline.json
```

换机重标定 = 跑一次正常负载，不改码不改 conf。五倍判定口径对齐 dev/yu 实测
（"校准取稳态窗口指标的 P95，然后沿用代码中的五倍判定"）。

## 六、引擎融合取舍记录（本次合入的架构决策）

骨架 = main 的 engine.py（合取触发+排除器+加分制置信度+severity 分离+conf 外置，
已接入 test.sh 全链路）。吸收 dev/yu 三优点 / 不搬两点：

| 决策 | 内容 | 理由 |
|---|---|---|
| ✅ 吸收 | 基线自动校准（baseline.py） | 阈值从"手工标定"升级为"正常负载自动校准" |
| ✅ 吸收 | 分段归因（latency_component） | 症状之下直接回答"慢在哪一段" |
| ✅ 吸收 | missing_evidence 字段 | 诚实边界：声明还缺什么证据才能定论 |
| ❌ 不搬 | 她的 C 加载器内规则判定（stage2.c 硬编码阈值） | 改阈值要重编译，与 conf 外置冲突 |
| ❌ 不搬 | 她的 monitor() 编排层 + findings schema | test.sh 已承担编排；findings 与契约 §四不同构 |

## 七、实测结果（2026-12-04，openEuler 24.03 VM / 6.6.0-145 / 4 vCPU）

| 测试 | 结果 |
|---|---|
| Verifier（6 程序 loadall） | PASS |
| 基线负例（iodepth=1 温和写 25s） | PASS 零告警 |
| 块层正例（scsi_debug delay=100ms + fio qd32 直写） | PASS：IO_JITTER **severity=high / confidence=0.98** / latency_component=service / avg 100.2ms / 超阈占比 100% / 462 样本连续 3 窗 |
| test.sh [03_io] 全链路 | PASS |
| test.sh [05_lock] / [06_net] 回归 | PASS / PASS（无损） |
| baseline.py 校准流程 | PASS：正常负载 P95 0.95ms → ×5 覆盖 conf（取 max）；校准后负例零告警 + 正例检出 |
| AIO 正例（fio libaio 限速高队列） | **本 VM 不触发**：虚拟盘取回太快（max 1.04ms < 3ms）。dev/yu 的 VM 实测 6/6 检出——机器差异，规则保留（AIO_COMPLETION_WAIT 在取回密集负载/更慢机器上生效） |

### 7.1 三个实测发现（注入方案演进，重要教训）

1. **none 调度器下 block_rq_insert 不触发**：本 VM 的 sda 用 [none] 调度器
   （请求跳过调度队列直接 dispatch），insert tracepoint 零计数 → queue_ns 恒 0、
   排队段盲区。scsi_debug 设备默认 mq-deadline，insert→issue 配对正常（实测
   queue_ns 有数据）。**换机器先查 `cat /sys/block/<dev>/queue/scheduler`**。
2. **dm-delay 是 bio-based 设备**：100ms 延迟发生在 bio 层，request 层探针
   （block_rq_issue→complete）只能看到间接的 kworker flush 效应——样本少且
   波动大（时过时不过）。**注入必须用 request-based 设备**（scsi_debug 的
   delay 直接体现在 issue→complete，实测 avg 100.2ms 稳定）。
3. **I/O 延迟是重尾分布**：纯平均量口径在深队列直写负载下检不出（avg 0.82ms
   但 max 10.6ms、超阈占比 0.37%<1%）。融合 dev/yu 的超阈占比口径后双口径触发，
   100ms 慢设备负载 avg 与占比双超、稳定检出。

### 7.2 注入方案演进记录

| 轮次 | 方案 | 结果 |
|---|---|---|
| ① | fio iodepth=32 直写本盘 | 虚拟盘太快（avg 0.8ms），检不出 |
| ② | dm-delay on loop | bio-based 延迟探针看不到，间接效应波动，时过时不过 |
| ③ | **scsi_debug delay=100ms（当前）** | request-based，avg 100.2ms/占比 100%，稳定检出 |
