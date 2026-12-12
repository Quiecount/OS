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

### 实时继续排查

选择本机设备实时采集 I/O 或内存时，面板约每 5 秒更新最近 30 秒的暂定告警。选中告警并点击
**继续排查**，会补采约 2 秒的只读内核计数。I/O 补采关联进程的读写量、主线程排队和
可用的系统或设备指标。内存补采关联进程的缺页、RSS 和全机回收计数。

进程补采会核对 PID 和进程启动时间。历史回放不使用记录中的 PID 补采当前系统。
补采结果保留实际采样时间和统计范围，自动附到可下载的诊断报告，原规则判定仍可单独查看。
本机补采无需模型调用，采集结束后可按需生成百炼复核报告。

### 大模型辅助诊断

采集结束或回放载入后，点击 **生成诊断报告**。面板会汇总本次会话的规则根因、证据、
缺失证据和排查建议，支持下载文本报告。原始规则报告可单独下载为 JSON。

如需启用大模型复核，在 openEuler 上启动面板前设置服务端环境变量。
使用兼容 OpenAI Chat Completions 的服务，Base URL 填 `/chat/completions` 之前的部分。

~~~bash
read -rsp '模型 API Key: ' OSMEDIC_LLM_API_KEY
echo
export OSMEDIC_LLM_API_KEY
export OSMEDIC_LLM_BASE_URL='https://你的服务地址/v1'
export OSMEDIC_LLM_MODEL='你的模型名'
sudo --preserve-env=OSMEDIC_LLM_API_KEY,OSMEDIC_LLM_BASE_URL,OSMEDIC_LLM_MODEL python3 -m dashboard --port 8765
~~~

模型仅在点击生成时收到规则引擎输出的结构化指标和证据，每次最多复核 24 条告警。
模型意见标记为认同、补充或有分歧，有分歧的结果保留规则结论和人工复核提示。
未配置模型或调用失败时，面板仍提供规则报告。回放中原有的历史诊断和采集原始 JSONL 留在本机。

2026-12-09 使用阿里云百炼 `deepseek-v4.1-flash` 回放下文的 683,353 条实测事件。
默认请求的模型输出有 16 条未通过格式校验。启用 JSON Schema 输出并关闭思考模式后，
模型复核覆盖由 3/19 提升至 19/19，复测报告耗时约 26 秒，结果为 13 条认同、6 条补充。
[百炼实测诊断报告](docs/evidence/bailian-six-scene-diagnosis-2026-12-09.txt)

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
| `report/session_diagnosis.py`、`report/llm_review.py` | 会话报告和模型复核 |
| `dashboard/capture.py`、`dashboard/static/` | 采集与回放、趋势和根因详情 |

- [接口契约](docs/接口契约.md) · [规则引擎](docs/开发指南_阶段3_规则诊断引擎.md) · [网络场景](docs/开发指南_场景6_网络服务延迟.md)
- [阶段成果总结](docs/成果总结.md) · [历史五场景版本和复现实验命令](https://github.com/Quiecount/OS/tree/3caba1d59ab6bbfa6c9cd147bbcf00bf41ca7914)

[整合面板使用指南](docs/使用指南_dashboard诊断面板.md) · [多虚拟机采集](docs/使用指南_多虚拟机采集.md) · [系统调用与 CPU 根因对照实验](docs/根因分析与AI对照.md)

## 演示视频

提交前补充链接。
