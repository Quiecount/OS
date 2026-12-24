<p align="center">
  <img src="docs/过程性文档/figures/osmedic.svg" alt="OSMedic——面向 openEuler 的 eBPF 智能观测与故障诊断系统" width="100%">
</p>

<p align="center">
  <strong>2026 全国大学生计算机系统能力大赛</strong><br>
  操作系统设计赛华东区域赛 · OS 应用开发赛道<br>
  系统工具方向 · 杭州电子科技大学 · 太卡了先生
</p>

<p align="center">
  <a href="dashboard/packaging/OSMedic运行安装包.zip"><strong>下载运行安装包</strong></a> ·
  设计文档<!-- 设计文档链接 --> ·
  <a href="https://pan.baidu.com/s/1X7f1mZr8sRpGsBDALqdaNw?pwd=1111">演示视频</a>（提取码 1111） ·
  答辩 PPT<!-- 答辩PPT链接 -->
</p>

<p align="center">
  <a href="#01-项目介绍">项目介绍</a> ·
  <a href="#02-系统架构与运行流程">架构流程</a> ·
  <a href="#03-六类场景的实现">六类场景</a> ·
  <a href="#04-ai-分析与诊断-agent">AI 与 Agent</a><br>
  <a href="#05-功能测试">功能测试</a> ·
  <a href="#06-系统测试与优化">系统测试</a> ·
  <a href="#07-与-ebpf-diagnose-对比">同类对比</a> ·
  <a href="#08-部署与复现">部署</a> ·
  <a href="#09-源码与开发记录">源码</a> ·
  <a href="#10-演示视频">演示视频</a>
</p>

## 01 项目介绍

**OSMedic 是面向 openEuler 的 eBPF 智能观测与故障诊断系统。** 开发者和运维人员可以在一个面板上监测多台主机，实时查看告警，回放卡顿时的内核事件，再用规则报告和 AI 分析相互核对。

一次异步读写慢了，时间花在排队、设备处理，还是应用取回结果上？OSMedic 把三段耗时分开显示。即使负载已经恢复，点开告警仍能查到当时的进程、曲线和原始记录。

<table width="100%">
  <tr>
    <th width="320" align="center">多机采集</th>
    <th width="320" align="center">有效试验</th>
    <th width="320" align="center">P95 增量</th>
  </tr>
  <tr>
    <td align="center"><strong>6 类场景</strong></td>
    <td align="center"><strong>1,643</strong> / 1,800</td>
    <td align="center"><strong>+0.76 ms</strong></td>
  </tr>
</table>

混合负载试验有 157 次内存缺测。P95 增量来自另一组 4 vCPU 虚拟机测试，比较六场景同时采集与关闭观测时的操作耗时。

<p align="center">
  <a href="docs/过程性文档/figures/dashboard-overview.png"><img src="docs/过程性文档/figures/focus/dashboard-overview.svg" alt="OSMedic 系统诊断总览，本次回放共 93,997 条事件、16 条告警" width="100%"></a><br>
  <strong>图 1</strong>　系统诊断总览，六个场景共记录 93,997 条事件、16 条告警
</p>

## 02 系统架构与运行流程

### 从内核事件到网页面板

<p align="center">
  <img src="docs/过程性文档/figures/architecture-flow.png" alt="OSMedic 系统架构与数据流。六类 eBPF 探针经 C 加载器输出 JSONL，Python 诊断中心按设备和会话保存记录，网页面板提供规则诊断、AI 独立分析和 Agent 授权问答。" width="100%"><br>
  <strong>图 2</strong>　OSMedic 系统架构与数据流
</p>

1. **采集端**　eBPF 探针用内核映射表计数、配对事件，用环形缓冲区逐条上报事件。C 加载器通过 libbpf 读取数据，将测量值、告警和采集状态逐行写入 JSONL。
2. **诊断中心**　Python 服务直接读取本机记录。远端设备通过 HTTPS 领取任务，分批上传数据。中心按设备和会话保存记录，逐批核对上传位置。
3. **网页面板**　规则告警列出触发条件、时间窗口、相关进程和实测值。配置模型后，可以对照 AI 的独立分析，也可以让 Agent 在已授权的记录中查找证据。

**本地规则可以独立运行。** 采集、实时告警、历史回放和规则报告均无需配置模型。

### 从一条告警到修复验证

选中一台或多台设备开始采集。发现异常时，先核对进程、时间和原始测量，再决定是否补采证据或调整测试负载。采集结束后，仍可按设备和会话回放。

<p align="center">
  <img src="docs/过程性文档/figures/workflow-feedback.png" alt="实线表示操作顺序，蓝色虚线表示结果反馈。用户确认后可调整本机指定测试进程的优先级，自动复测后可直接复核，也可按需回滚再复核。" width="100%"><br>
  <strong>图 3</strong>　采集、排查与复测流程
</p>

- **采样与告警**　系统调用、CPU、内存按 500 ms 汇总。I/O、锁和网络逐事件记录，曲线显示每半秒的峰值。原始折线支持缩放，便于观察短时尖峰。
- **规则判定**　中心约每 2 秒检查最近 30 秒收到的记录，按事件时间划分 10 秒窗口。满足样本量和持续条件后显示暂定告警。采集结束后，用完整的已保存记录重新判定。
- **多机权限**　中心端可批量启停采集、管理设备授权。接入端只能查看本机记录，获授权后用自己配置的模型问答。断线后从已确认的位置续传，超时未传完的记录标为不完整。

<details>
<summary>进程身份、跨机计时与接入权限</summary>

同一 PID 可能出现在不同设备上，也可能被系统重复分配。中心用设备、会话、PID 和进程启动标识核对目标。规则置信分表示现有证据的支持程度，不能用作诊断正确率。

计算一次 I/O 排队多久，可以直接将同一台虚拟机上配对的内核时间戳相减。不同虚拟机的单调时钟起点不同。要查一次远程采集慢在哪一步，需要分别查看中心发出任务、设备接到任务和中心收到首条事件的时间。

- **中心端**（启动器中的「主机端」）可以批量启停采集、对比诊断结果，并为每台设备分别设置问答、查看历史对话和导出 Agent 报告的权限。
- **接入端**只能查看本机记录和诊断结果。问答默认关闭，获得授权后使用自己的模型。接入端和历史回放页面都不能调整进程优先级。

[如何开通问答](docs/过程性文档/使用指南_多虚拟机采集.md#接入端问答) · [优先级调整记录](docs/过程性文档/evidence/agent-loop-2026-12-12.json)

[数据接口](docs/过程性文档/接口契约.md) · [多机接入](docs/过程性文档/使用指南_多虚拟机采集.md)

</details>

## 03 六类场景的实现

六个场景分别实现了内核探针、C 加载器和诊断规则。下图与图 1 均取自 2026 年 12 月 20 日同一次实机采集，共 **93,997 条事件、16 条告警**。曲线展示各时间窗口的读数，点开告警可查触发条件和原始测量。

### 1　系统调用

探针在 `sys_enter` 和 `sys_exit` 记录调用号、时间和返回值。加载器按进程和调用号统计频率、错误比例与延迟分布，分别检查调用热点、重复失败和慢调用。

`syscall_bomb`（PID 8081）的 262 号调用峰值达到 **53,295 次/秒**，约为基线的 53.3 倍。定位到调用号后，可以针对这条调用路径检查循环与重试。

<p align="center">
  <a href="docs/过程性文档/figures/scene-syscall.png"><img src="docs/过程性文档/figures/focus/scene-syscall.svg" alt="系统调用热点与调用号" width="100%"></a><br>
  <strong>图 4a</strong>　系统调用热点与调用号
</p>

### 2　CPU 与调度

探针配对线程唤醒和调度切换，计算任务从就绪到真正运行的等待。加载器用进程 CPU 时间差计算单核占用率，区分持续占用 CPU 和排队等 CPU。

图 4b 中，`stress-ng-vm`（PID 8085）的就绪等待 P99 峰值为 **13.63 ms**。同一会话的另一条告警显示，`syscall_bomb`（PID 8081）的单核占用率峰值达 **90.4%**，连续约 24 秒高于 80%。两条告警是否相关，还需核对运行核心和时间段。

<p align="center">
  <a href="docs/过程性文档/figures/scene-cpu.png"><img src="docs/过程性文档/figures/focus/scene-cpu.svg" alt="就绪队列等待与调度延迟告警" width="100%"></a><br>
  <strong>图 4b</strong>　就绪队列等待与调度延迟告警
</p>

[查看 PID 8081 的高占用告警与进程身份核验](docs/过程性文档/figures/focus/dashboard-cpu-evidence.svg)

### 3　块 I/O 与异步 I/O

块层探针配对入队、下发和完成事件，分别计算排队与设备服务时间。原生 AIO 探针按上下文和请求标识匹配完成与取回事件，测出结果在完成队列停留的时间。

`aio_demo`（PID 8067）有 27,664 次 AIO 取回记录。内核完成请求后，应用平均又等了 **24.0 ms** 才取回结果。仅看块层服务耗时会漏掉这段等待。

<p align="center">
  <a href="docs/过程性文档/figures/scene-io.png"><img src="docs/过程性文档/figures/focus/scene-io.svg" alt="块层排队、设备服务与 AIO 取回等待" width="100%"></a><br>
  <strong>图 4c</strong>　块层排队、设备服务与 AIO 取回等待
</p>

<details>
<summary>核对 10 个告警窗口与 46,230 次请求的分段实验</summary>

这次回放中，连续 10 个时间窗口都触发了告警。应用可能在等一批结果一起取回，也可能是取结果的线程迟迟没排上 CPU。要区分两种情况，还要查每次取回的请求数和线程就绪时间。排查本机正在发生的 I/O 或内存异常时，可以点击「继续排查」。系统核对进程身份后，会再用约 2 秒读取相关指标。

[查看完整曲线](docs/过程性文档/figures/focus/dashboard-io-latency.svg) · [查看规则报告](docs/过程性文档/figures/focus/dashboard-io-evidence.svg)

另一次实验根据 AIO 上下文和请求标识，把 46,230 个请求各自的提交、完成和取回时间一一对应起来。不限速饱和写入时，提交至内核完成的 P99 为 3.59 ms，完成至取回的 P99 为 18.39 ms。两个分位数可能来自不同请求。为比较同一批慢请求，团队按总耗时筛出最慢的 1%，再分别取各段中位数。

| 负载 | 提交至完成 | 完成至取回 |
| --- | ---: | ---: |
| 稳态 | 2.72 ms | 0.045 ms |
| 限速高队列写入 | 1.75 ms | 6.86 ms |
| 不限速饱和写入 | 2.40 ms | 25.07 ms |

这组异步写入实验与第 5 节的块设备只读测试使用不同负载，分别考察分段计时和规则检出情况。[分段原始数据](docs/过程性文档/evidence/io-aio-layer-evidence-2026-12-03.json) · [改动前后逐轮记录](docs/过程性文档/evidence/io-aio-before-after-2026-12-03.json) · [探针实现](docs/过程性文档/开发指南_场景3_IO延迟.md)

</details>

### 4　内存压力与 OOM

探针记录用户态缺页、大块 `mmap` 和 OOM 受害进程，加载器将缺页速率与常驻内存（RSS）变化放在同一时间窗。持续高缺页按窗口判定，内核选定 OOM 受害进程时单独报告。

`stress-ng-vm`（PID 8085）缺页速率峰值为 **32,767 次/秒**，触发持续高缺页告警。仅凭这个峰值，不能认定进程已经被 OOM 终止。

<p align="center">
  <a href="docs/过程性文档/figures/scene-mem.png"><img src="docs/过程性文档/figures/focus/scene-mem.svg" alt="缺页速率与内存压力告警" width="100%"></a><br>
  <strong>图 4d</strong>　缺页速率与内存压力告警
</p>

### 5　锁竞争

探针配对 `futex` 进入与返回，结合调度切换统计线程离开 CPU 的时间。规则按进程和锁地址汇总等待线程数、累计等待和超时比例，结合可用的调用栈定位等待点。

`lock_bomb`（PID 8083）有 **8 个线程**等待同一把锁。报告中的 **473.4 秒**是各线程等待时间之和，多个线程可以同时等待。

<p align="center">
  <a href="docs/过程性文档/figures/scene-lock.png"><img src="docs/过程性文档/figures/focus/scene-lock.svg" alt="同一锁地址上的等待线程与累计耗时" width="100%"></a><br>
  <strong>图 4e</strong>　同一锁地址上的等待线程与累计耗时
</p>

### 6　网络服务延迟

TCP 按 `connect` 进入与返回计时，UDP 将查询发出和接收响应配对。规则按进程和目标端点汇总请求数与平均耗时，检查连续窗口中的延迟。

本机 UDP 测试服务的 **882 次查询平均耗时 410.7 ms**，连续 5 个窗口触发告警。客户端测到的是往返时间，仍需服务端记录才能进一步区分处理和传输耗时。

<p align="center">
  <a href="docs/过程性文档/figures/scene-net.png"><img src="docs/过程性文档/figures/focus/scene-net.svg" alt="UDP 查询往返与 TCP 建连耗时" width="100%"></a><br>
  <strong>图 4f</strong>　UDP 查询往返与 TCP 建连耗时
</p>

<details>
<summary>六类场景的探针、加载器和判定参数</summary>

| 场景 | 内核探针 | 用户态加载器 | 规则配置 |
| --- | --- | --- |
| 系统调用 | [syscall_hotspot.bpf.c](src/probes/syscall_hotspot.bpf.c) | [syscall_hotspot.c](src/loader/syscall_hotspot.c) | [syscall.conf](analysis/rules/syscall.conf) |
| CPU | [cpu_hog.bpf.c](src/probes/cpu_hog.bpf.c) | [cpu_hog.c](src/loader/cpu_hog.c) | [cpu.conf](analysis/rules/cpu.conf) |
| I/O | [io_latency.bpf.c](src/probes/io_latency.bpf.c) | [io_latency.c](src/loader/io_latency.c) | [io.conf](analysis/rules/io.conf) |
| 内存 | [mem_pressure.bpf.c](src/probes/mem_pressure.bpf.c) | [mem_pressure.c](src/loader/mem_pressure.c) | [mem.conf](analysis/rules/mem.conf) |
| 锁竞争 | [lock_contention.bpf.c](src/probes/lock_contention.bpf.c) | [lock_contention.c](src/loader/lock_contention.c) | [lock.conf](analysis/rules/lock.conf) |
| 网络 | [net_latency.bpf.c](src/probes/net_latency.bpf.c) | [net_latency.c](src/loader/net_latency.c) | [net.conf](analysis/rules/net.conf) |

</details>

## 04 AI 分析与诊断 Agent

规则报告、AI 独立分析和 Agent 问答都能回到原始采集记录。用户可以并排核对结论，模型不会改写原来的规则判定。下图来自 12 月 20 日另一轮 GLM-5.3 实机联调，保留录制时的界面。

### 独立分析与报告复核

| 功能 | 模型可以看到什么 | 用户能核对什么 |
| --- | --- | --- |
| [AI 根因分析](report/independent_analysis.py) | 仅提供筛选后的测量摘要，不提供规则结论 | 每项候选原因、对应场景的证据编号与建议检查项 |
| [报告复核](report/llm_review.py) | 规则结论和相关测量证据 | 模型赞同、补充或质疑了哪条判断 |
| [Agent 问答](report/agent_chat.py) | 用户问题、对话上下文和授权范围内的查询结果 | 每轮工具记录、引用行号和验证建议 |

独立分析先从各场景选取测量字段并分配证据编号，再检查模型引用的编号是否存在、是否属于对应场景。引用不合格的候选项不会出现在报告中。图 5a 中，模型指出两项峰值分别来自 PID 6092 和 PID 4865。用户可以点开红框中的证据编号，核对每项测量对应的进程，再判断两者是否相关。

<p align="center">
  <a href="docs/过程性文档/figures/dashboard-independent.png"><img src="docs/过程性文档/figures/focus/dashboard-independent.svg" alt="独立分析中的候选原因与证据编号" width="100%"></a><br>
  <strong>图 5a</strong>　独立分析中的候选原因与证据编号
</p>

### 围绕同一条告警追问

> 检查六个场景，找出最值得关注的异常。
>
> 继续查 I/O。结合原始记录区分块设备耗时与 AIO 取回等待，给出证据、一个可逆建议和复测指标，不执行任何操作。

Agent 保留对话上下文，追问时按场景、PID 和时间范围重新查证。它通过[查询工具](report/agent_tools.py)读取脱敏字段，返回原始行号和测量值。本例第二轮查询了两次原始测量，依据 E12 和 E26 将约 24 ms 的等待定位到 AIO 取回阶段。

<p align="center">
  <a href="docs/过程性文档/figures/dashboard-agent.png"><img src="docs/过程性文档/figures/focus/dashboard-agent.svg" alt="Agent 追问、工具记录与测量证据" width="100%"></a><br>
  <strong>图 5b</strong>　Agent 追问、工具记录与测量证据
</p>

<details>
<summary>对话记忆与跨轮证据核对</summary>

历史回答用于理解追问，上一轮的证据编号不能直接当作本轮依据。用户可以在「记忆管理」中添加或移除记忆。接入端的对话、记忆和模型配置按登记身份保存在接入端。

> 哪个进程的系统调用最频繁？
>
> 它有多少次调用失败？请列出原始行号。

展开每轮答复，即可查看 Agent 读取的记录和引用的行号。设计文档表 4-12 记录了三轮对话，GLM-5.3 读取了 26,567 条测量。前两轮的引用 E1 均指向第 449 行的 PID 6358、调用号 262，追问时仍能找到同一进程的同一种调用。

</details>

### 从建议到复测

本机实时采集时，可对 I/O 和内存告警补采约 2 秒的现场指标。对于已采集的 `stress-ng`、`fio` 或项目测试进程，系统先核对进程身份、采集调整前的基线，再展示调整方案。

用户确认后，系统才会通过 `nice` 或 `ionice` 调整优先级，自动对比目标与对照任务的读数。恢复原设置前再次核对进程身份和当前配置。接入端与历史回放只提供排查建议。

另一组实验让两个任务共用一个 CPU 核心。将后台任务的 `nice` 从 0 调到 5 后，**对照任务每秒少等了约 253 ms**，后台任务的等待时间相应增加。实验未测总吞吐量。

<details>
<summary>调整优先级前后及回滚后的等待时间</summary>

下表列出两个任务每秒在就绪队列中等待的时间。

| 阶段 | 对照任务 | 后台任务 |
| --- | ---: | ---: |
| 调整前 | 499.42 ms | 500.75 ms |
| 调整后 | **246.85 ms** | **753.86 ms** |
| 回滚后 | 501.31 ms | 500.54 ms |

[三阶段记录](docs/过程性文档/evidence/agent-loop-2026-12-12.json) · [另一次接入端 CPU 实测](docs/过程性文档/evidence/viewer-2026-12-16.md) · [接入端原图](docs/过程性文档/evidence/viewer-a-2026-12-16.png)

</details>

## 05 功能测试

### 六场景混合负载

在 openEuler 24.03 LTS 虚拟机（4 vCPU、8 GiB 内存）中，六类负载并行运行。每类随机安排 100 次异常试验和 200 次正常对照，每次启动新进程，运行约 25 秒。

1,800 次试验中，1,643 次取得有效测量，157 次内存缺测。按有效试验汇总，异常组检出 **494 / 541（91.31%）**，正常组误报 **11 / 1,102（1.00%）**。这两项衡量规则告警，不代表根因判断准确率。图 6 红框中的 I/O 场景检出率为 **53%**，误报率为 **5.5%**。

<p align="center">
  <a href="docs/过程性文档/figures/mixed-trials.png"><img src="docs/过程性文档/figures/focus/mixed-trials.svg" alt="I/O 检出率 53%、误报率 5.5%。其余五类场景在有效试验中全部检出，未观察到误报。" width="100%"></a><br>
  <strong>图 6</strong>　六场景检出率与误报率（仅计有效试验）
</p>

<details>
<summary>各场景的检出、漏报、误报和缺测次数</summary>

| 场景 | 检出 | 漏报 | 误报 | 正常未报 | 缺测 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 系统调用 | 100 | 0 | 0 | 200 | 0 |
| CPU 调度 | 100 | 0 | 0 | 200 | 0 |
| I/O 延迟 | 53 | 47 | 11 | 189 | 0 |
| 内存缺页 | 41 | 0 | 0 | 102 | 157 |
| 锁竞争 | 100 | 0 | 0 | 200 | 0 |
| 网络服务 | 100 | 0 | 0 | 200 | 0 |

[逐次判分](docs/过程性文档/evidence/local-20261222/trials.ndjson) · [汇总记录](docs/过程性文档/evidence/local-20261222/six-scenes.json)

</details>

**I/O 延迟漏报 47 次、误报 11 次。** 模拟盘增加 25 ms 读取延迟，100 次异常检出 53 次。慢请求分散在多个进程上，单个 PID 未连续达到样本数要求。普通文件对照中，少量慢请求就可能使慢请求占比超限。

<details>
<summary>查看 I/O 漏报和误报的触发条件</summary>

- **漏报**　规则要求同一 PID 连续两个时间窗口各有至少 20 条请求。47 次漏报中，慢请求分散在 3 至 4 个发出请求的进程上，没有一个进程连续两次达到要求。
- **误报**　规则还检查慢请求占比。例如，相邻两个窗口分别有 82 条和 83 条请求，每个窗口只有 1 条超过延迟阈值，占比却都超过了 1%，因此触发告警。[逐次判分](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/local-20261222/trials.ndjson) · [I/O 窗口](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/local-20261222/io-windows.ndjson)

</details>

**内存缺页单独补测。** 原统计表用满后，新进程无法登记。启用回收后，59 次异常均检出，98 次正常对照均未告警。补测试验只触发缺页，没有触发 OOM，也未同时运行其余五类负载，结果未并入图 6。

### 规则与模型对照

2026 年 12 月 12 日，我们在两台采集机上做了 12 次故障注入和 4 次空载对照。同一轮中，同一个场景下的同一个目标最多计一次。规则找出了全部 12 个目标，4 次空载均未告警。模型独立分析提到了 9 个目标，但在 4 次空载时也都列出了可疑项。[逐轮记录](docs/过程性文档/evidence/multivm-2026-12-12.json)

在另一组 60 个异常负载和 60 个正常对照的复核中，修订后的 Agent 答复有 60/60 条引用指向预期异常对象，52/60 条在正文写明了对象。该结果来自同一批材料的复核。

<details>
<summary>查看 Agent 引用测试与判分方法</summary>

**Agent 引用了正确的记录吗？** 我们从 30 次采集中选出 60 个异常负载和 60 个正常对照，逐项检查答复正文和引用。下表是用同一批材料复核、修订答复后的结果。

| 检查内容 | 结果 |
| --- | ---: |
| 引用的记录指向预期对象 | 60/60 |
| 答复正文直接写明对象标识 | 52/60 |
| 将正常对照列为异常候选 | 0/60 |
| 对正常对照提示需要进一步核实 | 8/60 |

60 个异常负载中，有 8 个需要展开引用才能确认模型说的是哪个对象。这项检查只能说明引用是否对应原始记录。要评估模型判断根因的准确率，还需要用未参与修订的新样本独立测试。[引用记录](docs/过程性文档/evidence/ai-reference-2026-12-12.json) · [判分方法](docs/过程性文档/成果总结.md)

</details>

### 六场景回归与多机接入

- **[故障注入](docs/过程性文档/使用指南_多虚拟机采集.md#功能回归)**　每个场景采集 28 秒，其中 25 秒运行故障负载，六类预期告警均触发。147 项 Python 测试、5 组 C 检查、18 项启动器检查通过。防火墙测试使用模拟规则。
- **[双机采集](docs/过程性文档/使用指南_多虚拟机采集.md)**　同一 Windows 宿主机上，一台中心连接两台独立采集虚拟机。分别测试批量手动停止和到时自动结束。4 次采集均未发生读取错误。
- **[断连补传](docs/过程性文档/evidence/multivm-2026-12-12.json)**　一台断连 9 秒后补传，中心保留 198 条 CPU 事件。另一台断连 101 秒后超时，中心标记记录不完整，已收到的事件仍可导出。
- **[跨设备访问](docs/过程性文档/使用指南_多虚拟机采集.md#接入端问答)**　一台虚拟机上登记两个身份，分别尝试查看对方的数据，中心均拒绝访问（403）。撤回一方的问答授权后，另一方仍可使用。
- **[移除重连](docs/过程性文档/使用指南_多虚拟机采集.md#功能回归)**　设备有任务运行时，中心拒绝移除（409）。移除后用原凭据访问，中心拒绝连接（401）。重新接入获得新身份，原报告仍由中心保留。

## 06 系统测试与优化

### 虚拟机整机开销

在配有 4 个 vCPU 的 VMware 虚拟机上运行 openEuler 24.03 LTS，交替测试关闭服务、面板待机、仅采集 CPU 和六场景同时采集四种情况，每种测 4 轮。

与关闭服务相比，六场景同时采集时，整机 CPU 忙碌率从 1.63% 升至 **7.39%**，增加 5.77 个百分点。操作耗时 P95 从 5.55 ms 升至 **6.31 ms**，增加 0.76 ms。各进程合计的内存占用峰值（PSS）平均为 **57.98 MiB**。差值按未取整数据计算。

<p align="center">
  <a href="docs/过程性文档/figures/vm-cost.png"><img src="docs/过程性文档/figures/focus/vm-cost.svg" alt="对比关闭服务、面板待机、仅采集 CPU 和六场景并行时的整机 CPU 忙碌率与操作耗时 P95" width="100%"></a><br>
  <strong>图 7</strong>　四种配置的整机开销，圆点为单轮读数，横条为均值
</p>

<details>
<summary>每轮负载、P95 算法与各进程资源占用</summary>

| 运行配置 | 软件占单核比例 | 峰值 PSS 均值 |
| --- | ---: | ---: |
| 面板待机 | 0.125% | 17.72 MiB |
| 仅采集 CPU | 3.81% | 37.49 MiB |
| 六场景同时采集 | 20.87% | 57.98 MiB |

每轮按 50 ms 间隔发起 200 次操作，每次包含 2,000 次 `getpid`、512 KiB 逐页触碰和一次本地连接，每五次另写入 64 KiB 并调用 `fsync`。每轮耗时升序第 190 项作为 P95。一次预热不计入结果。

表中软件的 CPU 占用率以一个核心为 100%，图 7 中整机的 CPU 忙碌率以全部 vCPU 为 100%。PSS 将共享内存按比例分给使用它的进程，未计入全部内核映射。测试包含本地状态查询，未测浏览器渲染、跨机传输和外部模型请求的开销。

整机开销数据见设计文档第 4.3.3 节表 4-18。[16 轮测量](docs/过程性文档/evidence/readme/vm-20261220.csv)不含预热。解压配套实测归档后，执行 `python3 summarize.py measured.jsonl` 可复算。

</details>

### 系统调用计时与内存统计回收

**系统调用**　同一调度时间片内复用线程标识，简化延迟直方图分桶。`getpid` 吞吐量较常规计时提高 **4.35%**。与各自关闭探针的基准相比，吞吐损失从 51.68% 降至 49.58%，高频调用仍有明显开销。

**内存探针**　加载器遍历统计表后统一回收已退出进程的记录，避免遍历时删除当前项导致重复扫描。4,608 个短进程中，能采到数据的进程从 **4,028 个增至 4,608 个**。

<p align="center">
  <a href="docs/过程性文档/figures/probe-changes.png"><img src="docs/过程性文档/figures/focus/probe-changes.svg" alt="左侧为 getpid 吞吐损失，越小越好。右侧为短进程统计覆盖量，越大越好。" width="100%"></a><br>
  <strong>图 8</strong>　系统调用计时优化与内存回收实验
</p>

<details>
<summary>优化前后对照与补测记录</summary>

四核虚拟机轮换测试关闭探针、常规计时和优化计时，每种测 3 轮。图 8 左右为两项独立试验。

[九段测量](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/probe-retest-20261223/syscall-runs.ndjson) · [计数与时延校验](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/probe-retest-20261223/syscall-checks.json)

进程退出后，探针没有及时清掉它的统计项。表中 4,096 个位置用完后，新进程就无法登记。以 4,608 个短进程做对照，启用回收后，能采到数据的进程从 4,028 个增至 4,608 个。

[回收对照](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/probe-retest-20261223/memory-turnover.json) · [157 次补测](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/probe-retest-20261223/memory-windows.ndjson)

</details>

<details>
<summary>六类探针分别开关时的吞吐量与 P99</summary>

为了单独测出探针给应用增加了多少开销，每类负载都在关闭和开启对应探针时各测 3 轮，共 18 组对照。测试只启动对应的加载器，将输出写入 `/dev/null`，不写入磁盘，也不运行中心服务和面板。每次预热 2 秒、测量 30 秒。表中先按同一轮关闭探针时的读数计算变化百分比，再取 3 轮平均值。

| 负载 | 吞吐量变化 | P99 变化 |
| --- | ---: | ---: |
| 高频系统调用 | −52.33% | +126.98% |
| CPU 计算 | −0.06% | 0.00% |
| 直接读取 | −26.23% | +22.66% |
| 内存触页 | −24.82% | +26.99% |
| 四线程争锁 | −0.75% | +7.84% |
| 回环 UDP | −7.28% | +3.10% |

P99 取直方图桶上界。CPU 计算测试的三轮结果有升有降，平均变化接近零。高频调用组的 52.33% 与上文探针优化实验来自不同批次，各自使用同轮关闭组作为基准。[逐对测量](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/local-20261222/performance-6.ndjson) · [早期对照](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/97b738b0d5f04fe8dfad833c7efdb34b97caf304/docs/S03-C05_三对性能复测.md) · [I/O 分层计时开销](docs/过程性文档/evidence/io-aio-before-after-2026-12-03.json)

</details>

### 采集响应与日志存储

- **[双机响应](docs/过程性文档/evidence/multivm-2026-12-12.json)**　2026 年 12 月 12 日测试中，从中心发出任务到看到首条事件，中位耗时 2.281 秒。从设备接到任务算起，中位耗时 1.008 秒。
- **首次告警**　从启动测试负载到接口首次返回告警，中位耗时 29.527 秒，含启动 SSH 和等待报告的时间。
- **采样间隔**　从 1 秒缩短到 500 ms，单次采集文件从 1.34 MiB 增至 2.13 MiB，进程 CPU 时间增加约 10.1%。
- **[日志存储](docs/过程性文档/使用指南_多虚拟机采集.md#采样与存储)**　本机只保存分场景文件，导出时再合并。按同轮数据估算，文件总大小减少约 49.95%，导出内容逐字节一致。

### 修复后连续采集 8 小时

在本机 openEuler 虚拟机上单独运行六个加载器，未启动网页或模型，也未额外注入故障。**962 个采样点均观察到六个进程运行，最终退出码均为 0**。第 8 小时，六个加载器的 RSS 合计为 **43.37 MiB**（44,408 KiB），比第 2 小时多 8 KiB。8 小时内日志累计净增 **1,650.58 MiB**。

<p align="center">
  <a href="docs/过程性文档/figures/loaders-8h.png"><img src="docs/过程性文档/figures/focus/loaders-8h.svg" alt="连续采集 8 小时的常驻内存与日志增长" width="100%"></a><br>
  <strong>图 9</strong>　连续采集 8 小时的常驻内存与日志增长
</p>

内存探针回收 4,761 个进程实例，跟踪失败为 0。退出后检查 4,197,890 行 JSONL，全部解析成功。I/O 探针退出时仍有 1 个在途请求。RSS 合计可能重复计算共享页，与整机开销测试中的 PSS 计算方法不同。

<details>
<summary>对照早期长测与复查原始统计</summary>

日志增长 932.87 MiB，六个加载器均正常退出。从第 3 小时到第 8 小时，每小时整点测得的六个加载器常驻内存（RSS）合计均为 45,784 KiB。

这轮测试未启用进程统计项回收，内存探针报告了 21,344,962 次跟踪失败，同一进程可能被重复计数。这组数据只能反映回收修复前的情况。[长测原始统计](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/local-20261222/stability-8h.json)

早期长测与故障注入部分重叠，修复后这轮没有安排额外故障注入。两次负载不同，日志增长差异不能单独归因于修复。

[修复后采样点](docs/过程性文档/evidence/readme/loaders-20261224.csv) · [退出与解析统计](docs/过程性文档/evidence/readme/audit-20261224.json)

</details>

> 测试环境为 x86_64 虚拟机、openEuler 24.03 LTS 和 Linux 6.6 系列内核。尚未验证跨物理主机长期运行、ARM64 或其他 Linux 发行版。根因判断还没有经过独立盲评。

## 07 与 eBPF Diagnose 对比

**锁竞争的 4 个用例，两套工具的判断一致。** 我们在 openEuler 上运行研究生团队的测试程序，再与 eBPF Diagnose 在 openKylin 上的记录逐项核对。3 个异常用例都找到了正确的锁地址，等待线程数分别为 8、8、96。分片锁对照未触发告警。

<details>
<summary>锁地址、等待线程数与 11 项功能复验</summary>

| 测试程序做了什么 | eBPF Diagnose 记录 | OSMedic 实测 |
| --- | --- | --- |
| 8 个线程争用同一把锁（L-01） | 告警，8 个线程等待 | 告警，8 个线程等待 |
| 8 个线程延长持锁时间（L-03） | 告警，8 个线程等待 | 告警，8 个线程等待 |
| 96 个线程争用同一把锁（C-05） | 告警，96 个线程等待 | 告警，96 个线程等待 |
| 8 个线程分散使用 64 把锁（L-02） | 未告警 | 未告警 |

**怎样确认找对了卡顿原因？** 测试程序会记录自己使用的锁地址。3 次异常中，OSMedic 报出的地址都与当次程序记录的地址一致，等待线程数也全部吻合。以 L-01 为例，8 个线程中只有 1 个能持锁。OSMedic 在 82 秒内记录到各线程累计等待 570.5 秒，相当于平均约 **7 个线程同时在等这把锁**，与 eBPF Diagnose 的记录一致。[锁地址、线程数与等待时间](docs/过程性文档/测试报告_场景5_锁竞争.md)

我们还用 eBPF Diagnose 的 10 个系统调用和 CPU 用例，加上 1 个分片锁对照，检查 OSMedic 能否找对进程、识别异常调用并排除正常等待。**11 项均通过**，每项运行 1 轮、30 秒。例如，高频调用 `getpid` 时，告警同时命中了进程号和调用号 `39`，限速到每秒 1,000 次后没有触发热点告警。上下文切换风暴（C-07）尚不支持，也未配置专用测试盘，未计入这 11 项。[用例与判定方法](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/97b738b0d5f04fe8dfad833c7efdb34b97caf304/docs/参考项目功能用例测试.md) · [逐项实测](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/97b738b0d5f04fe8dfad833c7efdb34b97caf304/docs/S03-C05_参考功能复验.md)

</details>

**应用吞吐量**　两份测试都以各自关闭观测时为基准，取 3 轮均值。OSMedic 仅开启对应探针，eBPF Diagnose 使用自动采集模式。机器、负载和采集内容均不同，图中展示各自的变化幅度。

<p align="center">
  <a href="docs/过程性文档/figures/compare-throughput.png"><img src="docs/过程性文档/figures/focus/compare-throughput.svg" alt="两份测试记录中开启观测前后的吞吐量变化" width="100%"></a><br>
  <strong>图 10</strong>　两份测试记录中开启观测前后的吞吐量变化
</p>

高频系统调用测试中，OSMedic 和 eBPF Diagnose 记录的吞吐量分别下降 **52.33%** 和 **56.31%**。CPU 计算一项，OSMedic 记录的吞吐损失也较小。I/O 和内存两项，OSMedic 的吞吐降幅更大。正值只表示该批试验的吞吐量比关闭观测时高。

<details>
<summary>查看设计文档表 4-20 中的数值与来源</summary>

高频系统调用测试中，OSMedic 的吞吐量下降 52.33%，eBPF Diagnose 报告下降 56.31%，两者相差 3.98 个百分点。 两份报告中，系统调用的 P99 耗时分别增加 126.98% 和 233.33%。OSMedic 测得的增幅较小，但高频调用仍损失了约一半吞吐量。

| 场景 | eBPF Diagnose 吞吐量变化 | OSMedic 吞吐量变化 |
| --- | ---: | ---: |
| CPU 计算 | −0.69% | **−0.06%** |
| 高频系统调用 | −56.31% | **−52.33%** |
| I/O | +18.56% | −26.23% |
| 内存 | −3.40% | −24.82% |
| 锁竞争 | +7.62% | −0.75% |

参考报告未列出网络服务数据。OSMedic 的网络测试见[单探针开销](#06-系统测试与优化)。

[OSMedic 逐轮数据](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/local-20261222/performance-6.ndjson) · [eBPF Diagnose 项目](https://gitlink.org.cn/IlAAAzZZSM/jyedxtycgcygydwgj) 的 `tests/FINAL_TEST_SUMMARY.md` 第 4 节

</details>

## 08 部署与复现

Windows 用来启动系统和打开网页，eBPF 探针运行在 openEuler 虚拟机中。虚拟机需要 Python 3.11 和 OpenSSL。要采集内核事件，还需要内核支持 BTF、安装 libbpf，并为运行探针的账号授予相应权限。

### Windows 安装包

主机端和接入端共用同一份安装包，解压后在启动器中选择角色。SHA-256 为 `ff1fdce4…670ff4e6`（节选）。[查看完整校验值与校验方法](docs/过程性文档/使用指南_多虚拟机采集.md#安装包校验)

1. Windows 安装 OpenSSH，主机端使用管理员权限，虚拟机账号需具备 sudo 权限。
2. 下载 [OSMedic运行安装包](dashboard/packaging/OSMedic运行安装包.zip)，完整解压后双击 `启动 OSMedic.cmd`。
3. 选择「主机端」，填写本机虚拟机的 SSH 别名或 `用户名@虚拟机IP`，再填 Windows 的局域网 IPv4。
4. 单机试用时队友 IP 留空，新建中心时原 `stateDir` 留空。点击「保存并启动」，保留启动窗口。

<details>
<summary>团队模式 · 让其他虚拟机接入中心</summary>

队友使用[同一份安装包](dashboard/packaging/OSMedic运行安装包.zip)，各自连接自己的 openEuler 虚拟机。

1. **准备主机**　选择「主机端」，先填好 SSH 和 Windows IPv4。迁移已有中心前按[安装说明](dashboard/unified/使用说明.txt)备份原状态目录，启动时填写原路径。
2. **允许队友连接**　在队友 IP 栏填允许接入的来源 IPv4，多个用逗号分隔。常见 VMware NAT 网络填队友 Windows 地址，桥接网络填其虚拟机地址。点击「保存并启动」。
3. **接入队友**　主机从 `%LOCALAPPDATA%\OSMedic\Launcher` 取出公钥证书 `team-ca.crt`，在设备列表为每台新设备单独生成一次性接入码。队友把证书放到启动器同目录，选择「接入端」，填写自己的虚拟机 SSH 和主机 Windows IPv4，按提示输入接入码。
4. **验证采集**　保持启动窗口运行。主机选中在线设备，选择场景和时长，批量开始采集。检查每台设备的记录数及完整性。接入端打开本机诊断报告，核对设备名与采集时间。

主机管理页使用本机端口 `18765`，接入端查看页使用本机端口 `18767`，设备通过 `18766` 向中心传输数据。只向指定队友提供公钥证书和各自的接入码，勿分享私钥、模型密钥或带访问凭据的面板链接。[多虚拟机接入指南](docs/过程性文档/使用指南_多虚拟机采集.md)

</details>

### openEuler 源码启动

在虚拟机的仓库根目录执行。首次部署会通过 `dnf` 安装依赖并编译，后续修改源码后可直接运行 `make`。

```bash
bash deploy.sh
make check
sudo python3 -m dashboard --port 8765
```

使用 VS Code Remote-SSH 时，在「端口」面板转发 `8765`，打开 [本机诊断面板](http://127.0.0.1:8765/)。也可在 Windows PowerShell 运行以下命令，将 `openEuler` 换成自己的 SSH 别名。

```powershell
ssh -N -L 127.0.0.1:8765:127.0.0.1:8765 openEuler
```

<details>
<summary>离线回放、基线与模型配置</summary>

源码面板将本地会话保存在 `output/dashboard/`。可下载采集记录和 JSON 规则报告，或导入不超过 **512 MiB** 的 JSONL。用以下命令离线分析已导出的文件。

```bash
python3 analysis/report.py --input events.jsonl --no-llm
```

如已有 [baseline.py](analysis/baseline.py) 生成的正常基线，可为面板或报告命令追加 `--baseline baseline.json`。

需要 AI 功能时，在「智能诊断 Agent → 配置模型」中填写兼容 OpenAI Chat Completions 的服务地址、模型名和密钥，测试连接后保存。服务地址填到 `/chat/completions` 之前。使用外部模型会将所需测量摘要或证据发送到指定服务，对话还会发送问题和上下文。

命令行复核使用环境变量，建议在终端隐藏输入密钥。将下面的地址和模型名替换为实际配置。

```bash
read -rsp '模型 API Key ' OSMEDIC_LLM_API_KEY
echo
export OSMEDIC_LLM_API_KEY
export OSMEDIC_LLM_BASE_URL='https://example.com/v1'
export OSMEDIC_LLM_MODEL='你的模型名'
python3 analysis/report.py --input events.jsonl --llm --llm-review review.json
unset OSMEDIC_LLM_API_KEY
```

</details>

## 09 源码与开发记录

### 仓库结构

```text
OSMedic/
├── src/
│   ├── probes/       eBPF 探针
│   ├── common/       共享定义
│   └── loader/       C 加载器
├── analysis/
│   ├── rules/        阈值配置
│   ├── windowing.py  窗口聚合
│   └── engine.py     规则判定
├── dashboard/
│   ├── static/       网页面板
│   ├── unified/      双端启动器
│   └── packaging/    打包工具
├── report/           AI 与复测
├── faults/           故障注入
├── tests/            测试脚本
├── docs/过程性文档/   文档与数据
├── Makefile          编译与检查
├── deploy.sh         部署依赖
└── test.sh           测试入口
```

六个场景分别配有探针和加载器，仓库中还有 [6 份规则配置](analysis/rules/)、[6 套故障注入脚本](faults/)和 [21 个 Python 测试文件](tests/)。

以 I/O 为例，可以沿着 [内核计时](src/probes/io_latency.bpf.c) → [用户态读取](src/loader/io_latency.c) → [判定参数](analysis/rules/io.conf) → [规则实现](analysis/engine.py) → [故障复现](faults/03_io.sh) 查看完整实现。

| 模块与源码入口 | 说明与测试记录 |
| --- | --- |
| **编译与测试**<br>[部署脚本](deploy.sh) · [Makefile](Makefile) · [测试](tests/) | [环境搭建](docs/过程性文档/团队开发环境搭建指南.md) · [性能评测](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/97b738b0d5f04fe8dfad833c7efdb34b97caf304/docs/性能评测.md) |
| **事件采集**<br>[eBPF 探针](src/probes/) · [C 加载器](src/loader/) | [记录格式和字段](docs/过程性文档/接口契约.md) · [网络场景](docs/过程性文档/开发指南_场景6_网络服务延迟.md) |
| **规则诊断**<br>[汇总事件](analysis/windowing.py) · [执行规则](analysis/engine.py) · [规则](analysis/rules/) · [查找原因](analysis/root_cause.py) | [规则引擎设计](docs/过程性文档/开发指南_阶段3_规则诊断引擎.md) |
| **设备与面板**<br>[采集](dashboard/capture.py) · [设备管理](dashboard/devices.py) · [接入端](dashboard/viewer.py) · [前端](dashboard/static/) | [面板指南](docs/过程性文档/使用指南_dashboard诊断面板.md) · [团队模式](docs/过程性文档/使用指南_多虚拟机采集.md) |
| **诊断与复测**<br>[独立分析](report/independent_analysis.py) · [报告复核](report/llm_review.py) · [调整优先级](report/agent_repair.py) · [复测](report/agent_verify.py) | [规则与 AI 对照](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/blob/97b738b0d5f04fe8dfad833c7efdb34b97caf304/docs/根因分析与AI对照.md) · [诊断过程展示](docs/过程性文档/使用指南_多虚拟机采集.md#模型与证据) |

### 测试图表复现

在装有 Matplotlib 和中文字体的环境中，从仓库根目录运行以下命令，即可重绘图 6 至图 10 和图 3 的基础版。脚本读取仓库内的测试记录，无需连接虚拟机或调用模型。

```bash
python3 docs/过程性文档/figures/render_readme.py
```

图中的红框标出正文讨论的读数或诊断依据，点击图片可查看未标注的原图。更新原图后，可在仓库根目录运行 `node docs/过程性文档/figures/focus.cjs` 刷新标注。

[绘图脚本](docs/过程性文档/figures/render_readme.py) · [数据来源与计算方法](docs/过程性文档/evidence/readme/README.md)

### 开发记录

早期工具链验证和执行事件探针参考了 libbpf-bootstrap 示例。团队使用 OpenAI Codex 辅助开发、测试和文档整理，具体分工与核验记录见设计文档附录 A。

[开发计划](docs/过程性文档/开发计划_eBPF异常观测与根因定位工具.md) · [阶段成果与实验记录](docs/过程性文档/成果总结.md) · [阶段代码存档](https://github.com/Quiecount/OS/tree/3caba1d59ab6bbfa6c9cd147bbcf00bf41ca7914) · [AI 工具使用说明](docs/过程性文档/AI工具使用说明.md) · [第三方示例与许可](docs/过程性文档/licenses/libbpf-bootstrap.md)

<details>
<summary>开发历程与测试归档</summary>

| 实现阶段 | 提交 | 解决的问题 |
| --- | --- | --- |
| 探针与环境 | `1ddf8ff` | 在 openEuler 上挂载探针，检查能否读到内核事件 |
| 规则判定 | `a6b0212` | 用时间窗口和排除条件区分瞬时峰值与持续异常 |
| 诊断面板 | `33144f3` | 将六类记录、趋势和证据放入同一会话 |
| 优先级实验 | `ca41c8d` | 记录调整前、调整后与回滚后的运行状态 |
| 存储优化 | `e348378` | 按场景保存原始记录，导出时再合并 |
| 设备权限 | `667ae90`、`1a0ae98` | 按设备授权，撤销旧身份并保留历史报告 |

设计文档表 4-2 的历史回放来自 12 月 8 日，683,353 条事件产生 19 条规则告警，与图 1 的 12 月 20 日会话分开统计。[回放报告](docs/过程性文档/evidence/six-scene-dashboard-2026-12-08.json) · [次日模型复核](docs/过程性文档/evidence/bailian-six-scene-diagnosis-2026-12-09.txt)

混合负载、单探针开销、早期长测和回收实验的记录保存在比赛 GitLab 的 `dev/mao` 分支。修复后的 8 小时采样点另见[长测记录](docs/过程性文档/evidence/readme/loaders-20261224.csv)。下列链接固定到归档提交 `58bfebc`，各项测试的环境和方法见原始记录。[混合负载与长测](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/tree/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/local-20261222) · [内存补测与系统调用优化](https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741/-/tree/58bfebce671caea710a566e11604861331f3f9d6/docs/evidence/probe-retest-20261223)

</details>

<details>
<summary>参赛与报名信息</summary>

| 项 | 内容 |
| --- | --- |
| GitLab 项目名称（选题方向-自定义名称） | **系统工具-太卡了先生** |
| 参赛赛事 | 2026 全国大学生计算机系统能力大赛 · 操作系统设计赛华东区域赛 · OS 应用开发赛道 |
| 高校名称 | 杭州电子科技大学 |
| 队伍ID | T2026103369913109 |
| 队伍名称 | 太卡了先生 |
| 作品名称 | OSMedic——面向 openEuler 的 eBPF 智能观测与故障诊断系统 |

</details>

<details>
<summary>教学实验 · CPU 调度与进程优先级</summary>

两个 `stress-ng` 工作进程绑定在同一个核心上。先预测把后台进程的 `nice` 从 0 调到 5 会怎样改变双方的就绪等待，再对照[三阶段逐窗记录](docs/过程性文档/evidence/agent-loop-2026-12-12.json)。每个阶段取三个 1 秒窗口的中位数。

**两个任务每秒在就绪队列中等待的时间**

| 阶段 | 对照任务 | 后台任务 |
| --- | ---: | ---: |
| 调整前 | 499.42 ms | 500.75 ms |
| 调整后 | **246.85 ms** | **753.86 ms** |
| 回滚后 | 501.31 ms | 500.54 ms |

对照任务少等了约 253 ms，后台任务几乎多等了同样长的时间。两者重新分配了 CPU 时间，总吞吐是否提高还要另测。再看同一文件中的限速读取实验，调整 I/O 优先级前后，对照任务都只有 11.991 MiB/s。为什么这次调整没有带来收益？

**在空闲测试虚拟机上动手观察，或用历史记录离线复查**

1. 按[快速开始](#08-部署与复现)中的步骤启动面板。选择「CPU 与调度」，设定 60 秒，开始采集。
2. 在同一台已安装 `stress-ng` 的测试机上另开终端，执行 `stress-ng --cpu 1 --timeout 32s`。这一步会占用一个核心，演示单进程高占用。
3. 对照负载启动与结束时刻，放大时间轴，进入「告警总表」核对进程、持续时间和峰值。单进程高占用能否证明有其他进程在排队？
4. 离线复查上表时，在 JSON 的 `trials` 中找到 `kind=nice`，比较 `measurement.before`、`measurement.after`、`undo.after` 中的 `runq_ms_s` 和 `peer_runq_ms_s`。

</details>

## 10 演示视频

《OS应用开发赛道OSMedic-演示视频》通过百度网盘分享，打开链接并输入提取码后可在线播放或下载。

[演示视频 · 百度网盘](https://pan.baidu.com/s/1X7f1mZr8sRpGsBDALqdaNw?pwd=1111)　提取码：**1111**
