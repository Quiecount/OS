# 旧项目 IO 与内存样本接入核验

核验日期：2026-12-01。来源为用户提供的 `jyedxtycgcygydwgj-master.zip`，
包内项目名 eBPF Diagnose，README 声明目标环境为 openKylin 2.0 SP2、Linux 6.6+。
本文件只记录对归档材料的读取、结构核验和适用范围；不把旧项目成绩写成 osmedic 的实测结果。

## 已完成的接入准备

新增 `tests/audit_legacy_samples.py`，直接按 ZIP 成员读取，不全量解压、不运行归档中的代码。
压缩包约2.21GB、完整解压约13.63GB；当前只读取 IO/内存审核记录、独立真值、
`cli-query/dataset/` 原始 JSONL 和少量基线元数据。重复的 `runtime/live/` 副本不重复计数。
当前工作区已有其他整理改动，本轮仅新增核验器、核验器测试和本文件。

```bash
python3 tests/audit_legacy_samples.py jyedxtycgcygydwgj-master.zip \
  --output output/legacy-samples/audit.json
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests \
  -p 'test_audit_legacy_samples.py' -v
```

核验清单逐实验记录审核路径、原始路径、真值路径和各成员完整字节的 SHA-256。
`archive_index_sha256` 只标识文件名/大小/ZIP CRC 组成的目录索引，**不是整个2.21GB压缩包的字节哈希**。
原始时间戳保持原值，未改写成当前主机的 CLOCK_MONOTONIC；PID 也未改写成本机进程。
格式核验失败使工具返回非零；旧项目实验本身被判为 failed 不会被过滤或伪装成新工具错误。

## 实际核验结果

覆盖 `tests/results/evaluation/<批次>/<用例>/run-*/` 下59次实验，
共30892条原始 JSONL 记录：IO 29次/30292条，内存30次/600条。
记录包括健康计数、设备快照、累计直方图和事件，不等于30892个独立 IO 请求。
读取所选成员的 ZIP CRC 和 JSON 格式校验完成；缺失真值、重复事件ID等检查未发现错误。
核验器6项单测通过。原始审核结论是历史事实，未重新确认其根因正确性。

| 旧用例 | 内容 | 实验数 | 旧项目历史 passed / failed |
|---|---|---:|---:|
| I-02 | 正常 IO 对照 | 10 | 10 / 0 |
| I-03 | IO 延迟抖动 | 3 | 3 / 0 |
| I-04 | 热点文件 | 10 | 7 / 3 |
| I-05 | 热点进程 | 3 | 3 / 0 |
| I-06 | 队列拥塞 | 3 | 3 / 0 |
| M-01 | 内存压力 | 12 | 10 / 2 |
| M-03 | 内存回收抖动 | 3 | 3 / 0 |
| M-04 | OOM | 3 | 3 / 0 |
| M-08 | 正常内存对照 | 12 | 8 / 4 |

合计旧项目50次 passed、9次 failed。M-08 的4次失败包含正常对照产生正式诊断；
M-01 的失败包含归因目标未匹配独立真值。它们应保留为后续误报、归因回归案例，
不能只筛通过批次。上述范围未覆盖全部 validation-lab、校准和性能实验，不代表归档全量准确率。

## 能用于哪些验证

| 材料 | 当前可用方式 | 需要保持的边界 |
|---|---|---|
| 原始 IO JSONL、fio 真值 | 核对单位、设备、负载类型与历史异常；为离线适配准备用例 | 不能直接套用本机写 IO 规则 |
| IO 队列样本 | 对比拥塞案例及队列指标来源 | `in_flight` 与 `sysfs_weighted_io_time` 口径不同，后者可为小数；均不等同本探针的在途峰值 |
| RSS、MemAvailable、cgroup 真值 | 准备工作集增长、内存压力及归因正负例 | 无法据此恢复逐进程用户态缺页次数 |
| OOM 原始事件 | 核对 victim PID 字段及 OOM 事件适配；当前所选实验含3条 OOM 记录 | 属于旧环境事件，不代表本机刚发生 OOM |
| I-02/M-08 正常对照 | 为后续误报回归提供外部案例 | 历史负载与标签不自动成为本机正常基线 |

### IO 口径差异

归档 `io_latency_histogram` 是设备级累计慢请求直方图，6桶上界为
30/50/100/200/400ms/溢出。包内 `src/bpf/scenarios/io/iolatency_tracing.c`
在分桶前排除 `<20ms` 请求。因此桶计数之和不应强行等于 `total_completed`。
它不能无损转换为本项目 `log2_8_ns` 的384桶，也缺少按进程实例和读写分别聚合所需的信息。
不能在一个粗桶内部均匀分配请求来制造精细 P99。

I-03 的独立真值明确是 `fio-direct-physical-read-latency`，而当前 osmedic 的
IO_JITTER 只对写请求判定；其旧项目通过结果不能作为当前写规则已检出的证据。
热点文件、队列拥塞等旧类型也不能直接改名成 IO_JITTER。

### 内存口径差异

所选内存原始记录包含588条 snapshot、9条 slow_reclaim、3条 oom。
快照含 MemAvailable、MemTotal、进程 RSS/匿名内存等；与当前缺页探针按 PID 累计的
`page_fault_user` 不同。RSS 增长、页分配和 major fault 等概念不能冒充同一指标。
旧 MEMORY_PRESSURE/MEMORY_RECLAIM_JITTER 也不能只改名称就当作当前 MEM_PRESSURE 命中。

## 后续使用顺序

1. 现阶段将本清单用于样本来源核查与阶段2回归用例准备，保留成功、失败、正常对照和不完整证据。
2. 阶段3按真实字段与指标定义做离线输入适配；可对齐的字段转换，缺失指标标记不可评估，不能补0或制造样本。
3. 在当前 openEuler 机器重新采集正常态，再校准缺页率和写 IO P99 基线。
   归档中5份 `tests/results/baseline/*.json` 只作为原环境参数与检查记录保留。
4. 外部离线回放、原项目历史判定、本机真实注入测试分别报告；未运行当前检测器前不给出当前准确率。

本轮没有改变探针阈值、事件契约、collector 或已有工作区文件；没有将大型压缩包/原始材料导入版本管理。
生成清单位于被忽略的 `output/legacy-samples/audit.json`，可使用上面的命令重新生成。
