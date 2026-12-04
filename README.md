# 太卡了先生：基于 eBPF 的 openEuler 系统异常观测与根因定位工具

> 全国大学生计算机系统能力大赛 · 操作系统设计赛（华东区域赛）· 操作系统应用开发赛道
> 运行环境：openEuler 24.03 LTS（内核 6.6） · 代码工作代号：osmedic

---

## 报名信息

> 按大赛提交要求注明

| 项 | 内容 |
|---|---|
| GitLab 项目名称（选题方向-自定义名称） | **系统工具-太卡了先生** |
| 高校名称 | 杭州电子科技大学 |
| 队伍ID | T2026103369913109 |
| 队伍名称 | 太卡了先生 |

---


## 系统做什么

osmedic 在 openEuler 上观测系统调用热点、CPU 和调度延迟、块设备 I/O 延迟、
内存压力与 OOM、futex 锁竞争。报告列出关联对象、指标、疑似根因和证据。

```text
eBPF 探针采数据 → C 加载器按窗口汇总并判定规则 → JSONL → Python 汇总诊断报告
```

阶段 2 的五场景功能回归已在 openEuler 24.03 LTS / 6.6 / x86_64 完成。
阶段 3 提供统一监控、正常负载基线与离线报告，细化 I/O 延迟时段和 OOM 范围。

[阶段成果总结](docs/成果总结.md)汇总场景三、四的实机准确性、性能开销和逐轮证据。

## 安装、运行与验收

在 openEuler 虚拟机的仓库根目录执行：

```bash
bash deploy.sh                  # 首次安装依赖和构建，已有依赖时直接 make
make check                      # 五场景构建与用户态单元测试
sudo bash test.sh               # 五场景注入与自动判定
```

在同一台机器上保持已知正常的负载，先采集 10 分钟。之后可复用基线监控待诊断负载。

```bash
sudo ./osmedic monitor --duration 600 --output normal.jsonl
sudo ./osmedic baseline --input normal.jsonl --output baseline.json
sudo ./osmedic monitor --duration 60 --baseline baseline.json --output events.jsonl
sudo ./osmedic report --input events.jsonl --output diagnosis.json
```

`monitor` 默认采集全部五个场景，使用 `--scene io` 或 `--scene mem` 可单独采集。默认窗口为 1 秒，复用基线时窗口长度须一致。
省略 `--duration` 可持续采集，按 Ctrl+C 结束。省略 `--output` 可实时看到 JSONL，指定文件时在正常退出后发布。
基线按指标统计正常窗口的 P95，从启动日志可看到覆盖的指标。有效窗口不足的指标沿用采集器默认阈值。

需要手动演示 I/O 规则时，可直接启动原采集器：

```bash
sudo ./build/io_latency --duration 20 --baseline-p99-us 125 --histogram > /tmp/osmedic-io.jsonl
```

在另一个终端运行下面的注入命令。采集结束后生成报告：

```bash
bash faults/03_io.sh 5
./osmedic report --input /tmp/osmedic-io.jsonl
```

演示值 `125 μs` 用于观察规则通路。判断日常负载时，需在同一台机器上采集正常基线。
JSONL 中 `io_metric` 是测量值，`diagnosis` 是规则命中的诊断，`telemetry` 是采集健康状态。
需要终端表格时使用 `--pretty`。各场景命令、输出字段和告警条件见下方链接。

## 网页诊断面板

在 openEuler 的仓库根目录构建采集器并启动面板。实机采集需要 eBPF 权限。

~~~bash
make
sudo python3 -m dashboard --port 8765
~~~

在 Windows 的 VS Code Remote-SSH 窗口中打开「端口」→「转发端口」，输入 `8765`，
再用浏览器打开转发后的本机地址。也可以从 Windows 终端建立 SSH 转发。

~~~powershell
ssh -N -L 127.0.0.1:8765:127.0.0.1:8765 openEuler
~~~

打开 `http://127.0.0.1:8765` 后，可以选择单场景或五场景采集、查看趋势和告警证据、导入已有 JSONL 或下载采集记录。
服务监听虚拟机回环地址。指定 `--baseline baseline.json` 可复用已有正常负载基线。
记录保存在 `output/dashboard/` 下，每次采集或回放有独立目录。

## 从哪里读代码

| 路径 | 要解决的问题 |
|---|---|
| `src/probes/` | 内核发生了什么，如何记录和配对事件 |
| `src/loader/` | 怎么把事件变成窗口指标，何时产生诊断 |
| `analysis/diagnostic_engine.py` | 怎么启动各场景、保存和复用基线、生成报告 |
| `analysis/collector.py`、`analysis/io_memory_rca.py` | 怎么汇总诊断、关联 I/O 与内存证据 |
| `faults/`、`tests/` | 怎么制造可控负载和核对观测结果 |

- [五场景代码导读](docs/系统设计_五场景总体框架.md)、[参数与验收证据](docs/阶段2_五场景实现与验收.md)、[接口契约](docs/接口契约.md)
- [环境搭建](docs/团队开发环境搭建指南.md)、[开发计划](docs/开发计划_eBPF异常观测与根因定位工具.md)
- [性能评测](docs/性能评测.md)、[阶段 1 学习与验收](docs/阶段1验收与独立复现指南.md)、[AI 工具使用说明](docs/AI工具使用说明.md)

## 演示视频

提交前补充链接。
