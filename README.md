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

osmedic 在 openEuler 监测系统调用、CPU 与调度、I/O、内存与 OOM、futex 锁竞争和网络服务延迟。报告展示关联对象、指标、疑似根因和证据。

```text
eBPF 探针 → C 加载器输出 JSONL → Python 规则引擎 → 网页面板和诊断报告
```

## 安装、运行与验收

在 openEuler 虚拟机的仓库根目录执行。

```bash
bash deploy.sh                  # 首次安装依赖并构建
make check                      # 六场景构建和用户态单元检查
```

使用命令行查看已有事件的规则诊断。

```bash
python3 analysis/report.py --input events.jsonl --no-llm
```

## 六场景网页诊断

面板在 openEuler 仓库根目录运行，需要本机可用的 eBPF 权限。

~~~bash
make
sudo python3 -m dashboard --port 8765
~~~

Windows 的 VS Code Remote-SSH 窗口中打开「端口」→「转发端口」并输入 `8765`。
也可以在 Windows 终端单独建立 SSH 转发。

~~~powershell
ssh -N -L 127.0.0.1:8765:127.0.0.1:8765 openEuler
~~~

打开 `http://127.0.0.1:8765/`。采集期间查看指标趋势，采集结束后按场景查看规则告警、根因证据和建议。
网络页可查看 UDP 查询响应和 TCP 建连耗时。诊断使用本地 `analysis/report.py` 的规则输出。
面板支持导入最多 256 MiB 的 JSONL，以及下载采集记录和 JSON 诊断报告。
用 `--baseline <文件>` 可指定新版 `analysis/baseline.py` 生成的基线。
日志与报告保存在 `output/dashboard/` 下的会话目录。

### 2026-12-08 虚拟机实测

在 openEuler 24.03 x86_64（内核 `6.6.0-28.0.0.34.oe2403.x86_64`）采集 **683,353 条事件**，
经新版规则引擎回放生成 **19 条告警**。Windows 浏览器通过 SSH 转发验证启动、停止、场景切换和报告下载。

| 场景 | 事件数 | 告警数 | 代表性发现 |
|---|---:|---:|---|
| 系统调用 | 2,024 | 7 | syscall 262 峰值约 413,080 次/秒 |
| CPU 与调度 | 2,135 | 6 | 持续单核占用和调度延迟 |
| I/O | 640,830 | 1 | 原生 AIO 完成后等待应用取回，平均 0.282 ms，关联 299,317 次 |
| 内存与 OOM | 2,141 | 1 | 内存负载触发缺页，峰值约 16,367 次/秒 |
| 锁竞争 | 35,030 | 3 | 同一把锁有 8 个等待线程，累计等待约 188.3 秒 |
| 网络 | 1,193 | 1 | 环回 UDP 查询平均 401.85 ms，关联 641 次，持续 4 个规则窗口 |

I/O 使用专用临时文件运行 fio（4 KiB 随机直写、深度 64、限速 10,000 IOPS）。网络负载用 8 个并发客户端访问环回 UDP 服务，服务端每次请求注入 50 ms 处理延迟，观测值包含排队。此次内存注入覆盖缺页压力，六场景告警数用于验证面板链路。锁加载器退出状态修复后另行通过实时停止采集复验。

[六场景完整诊断报告](docs/evidence/six-scene-dashboard-2026-12-08.json)

## 从哪里读代码

| 路径 | 内容 |
|---|---|
| `src/probes/`、`src/loader/` | eBPF 事件、采集参数和 JSONL 输出 |
| `analysis/windowing.py`、`analysis/engine.py`、`analysis/rules/` | 窗口聚合、规则判定与外置阈值 |
| `analysis/report.py`、`analysis/baseline.py` | 结构化报告与正常基线 |
| `dashboard/capture.py`、`dashboard/static/` | 采集与回放、趋势和根因详情 |

- [接口契约](docs/接口契约.md) · [规则引擎](docs/开发指南_阶段3_规则诊断引擎.md) · [网络场景](docs/开发指南_场景6_网络服务延迟.md)
- [阶段成果总结](docs/成果总结.md) · [历史五场景版本和复现实验命令](https://github.com/Quiecount/OS/tree/3caba1d59ab6bbfa6c9cd147bbcf00bf41ca7914)

## 演示视频

提交前补充链接。
