# README 图表数据

从仓库根目录执行 `python3 docs/过程性文档/figures/render_readme.py` 可重新生成图 6 至图 10 和流程图基础版。README 图 3 使用[带反馈虚线的流程图](../../figures/workflow-feedback.png)，重绘时不会覆盖。绘图使用 Matplotlib，需安装微软雅黑、思源黑体或 Noto Sans CJK SC 等中文字体。重绘只读取本地记录，不重新注入故障。

| 图 | 数据与计算 |
| --- | --- |
| 图 6　告警 | 逐行统计 [trials.ndjson](../local-20261222/trials.ndjson)，按场景和轮次检查重复，与[汇总](../local-20261222/six-scenes.json)核对。各场景检出率为 TP / (TP + FN)，误报率为 FP / (FP + TN)。末行分别对六个场景的比率取算术平均，最后保留两位小数，得到 92.17% 和 0.92%。剔除 157 条缺测，未将[单独补测](../probe-retest-20261223/memory-retest.json)并入原试验。 |
| 图 7　整机开销 | [vm-20261220.csv](vm-20261220.csv) 取自 12 月 20 日虚拟机实测归档中的 measured.csv，排除预热后保留 16 行。每种模式各 4 轮，圆点为单轮测量，重叠表示读数接近。横条为各轮指标的算术平均值。 |
| 图 8　探针优化 | 左图取自[系统调用复测](../probe-retest-20261223/syscall-results.json)，每轮吞吐损失为 1 减去启用与关闭探针的速率之比。右图取自[短进程回收实验](../probe-retest-20261223/memory-turnover.json)，比较 4,608 个子进程中出现统计记录的数量。 |
| 图 9　连续运行 | [loaders-20261224.csv](loaders-20261224.csv) 保留 962 个采样点。[audit-20261224.json](audit-20261224.json) 记录测试提交、采集时段、退出码、健康计数和逐文件解析结果。 |
| 图 10　同类项目 | OSMedic 从[单探针测试](../local-20261222/performance-6.json)读取三轮配对结果。eBPF Diagnose 的五个百分比取自设计文档表 4-20，对应[参考项目](https://gitlink.org.cn/IlAAAzZZSM/jyedxtycgcygydwgj)的 `tests/FINAL_TEST_SUMMARY.md` 第 4 节。不同机器与采集模式的结果仅作对照。 |

## 虚拟机开销

`off`、`idle`、`cpu`、`all` 分别表示关闭服务、面板待机、仅采集 CPU、六场景同时采集。每轮执行 200 次操作，P95 为升序第 190 项。单核占用与全机忙碌率的分母分别为一个逻辑核和全部 vCPU。差值在取整前计算。

## 8 小时采集

在 openEuler 虚拟机上使用 `58bfebc` 构建的六个加载器。2026 年 12 月 23 日 22:22 至次日 06:22，无额外故障注入，未启动网页或模型。加载器按 28,810 秒启动，预留约 10 秒让最终采样先于退出完成。

- `scheduled_s` 为计划时刻，`elapsed_s` 为单调时钟实测秒数。启动时、第 5 秒、此后每 30 秒记录一次，至第 28,800 秒。
- `running` 为存活的加载器数，`rss_kib` 为六个进程 RSS 之和，共享页可重复计入。
- `log_bytes` 为各程序标准输出和错误日志的逻辑长度之和减去起点值。图中用 1,048,576 字节换算为 1 MiB。最终 JSONL 行数另含退出时追加的健康记录。
- 探针未提供的计数保留为空。不能将没有计数解释为丢弃数为零。

## 页面截图

图 1 与图 4 使用同一次实机采集。图 4 由当前面板载入 JSONL 后逐项切换场景截取，数据包含 93,997 条事件和 16 条规则告警。图 5 来自另一轮 GLM-5.3 实测录屏的原始截图，界面保留当时的标识。对话中的判断仅用于展示排查过程。

## 原始文件校验

下列 SHA-256 对应保留在实验归档中的原文件。仓库只收录绘图所需列与统计结果，不包含原始会话、模型密钥或个人路径。

```text
fbbf7e96571c1582c62d6393a61db735de31ca611d1ae6b30d3c1fb8ed97948d  measured.csv
1a31dd06a93afefef6bb02560faf0b7c17ccee14d565a49063837f770392dcfa  samples.csv
581b718655688292ae1c4d711f6223bc6ec0a87919127b312b8e7477b99ef493  log-audit.json
eec4193f917fd6d5d73423439b1d226c7345ca12fca5e85da72f6f6f24aad2f9  lab-record.jsonl
```
