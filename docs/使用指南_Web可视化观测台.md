# 使用指南：Web 可视化观测台（osmedic-web）

> **已退役（2026-12-09）**：按 owner「单前端」决策，本观测台已由 **dashboard 交互诊断面板**
> （`dashboard/`，端口 8765，SSH 隧道访问）整体取代并从仓库移除（git 历史可找回）。
> 总览三件套（环状图/最新告警）、场景页判定规则/历史诊断、告警总表、根因分析、诊断报告
> 均已并入 dashboard；本文档留档备查。
> 新前端使用：`python3 -m dashboard --port 8765`（VM 上）+ 浏览器控制采集开始/停止、
> 导入 JSONL 回放、历史会话一键回放、生成会话级 LLM 诊断报告。
> **新机器部署与演示流程详见 `docs/使用指南_dashboard诊断面板.md`**（含 SSH 隧道、
> AllowTcpForwarding、CRLF 坑、连环注入脚本等完整步骤）。

> 展示层实现，对应设计文档见 `docs/开发指南_阶段4_LLM报告与可视化.md` §3。
> 设计原则：**前端 = 接口契约的纯消费者**——核心管线（eBPF/Python）不为前端改一行。

## 0. 一分钟快速开始

```bash
# 任何有 python3 的机器（Windows / Linux 均可）
python3 web/server.py            # 仓库自带 9 份样例报告，开箱即有内容
# 浏览器打开 http://localhost:8080
```

实时监测（仅 openEuler，需要 root + 已 make）：

```bash
python3 web/server.py &                 # ① 服务常驻
sudo ./web/monitor.sh                    # ② 实时驱动（默认锁探针，可跟多个加载器）
# 浏览器打开 http://<机器IP>:8080，左侧「实时监测」保持开启
```

## 1. 环境要求

| 模式 | 要求 |
|---|---|
| 快照模式（看历史报告） | python3 即可，无任何第三方依赖（标准库实现） |
| 实时模式（持续监测） | openEuler 24.03（内核 6.6）；仓库根目录 `make` 完成；root 权限（eBPF） |

## 2. 目录结构

```
web/
  server.py     # 零依赖 HTTP 服务：静态页 + 3 个只读 API
  index.html    # 单文件前端（左侧导航 + hash 路由，零框架零构建）
  monitor.sh    # 实时监测驱动（VM 上运行，见 §4）
  reports/      # 报告数据目录：report.py 的输出（*.report.json）
```

`web/reports/` 自带 9 份样例报告——2026-12-06 六场景回归 + 故障注入的**真实产出**
（非模拟数据），开箱即可演示；可随意删除，换成自己的报告。

## 3. 快照模式

1. 把 `report.py` 输出的 `*.report.json` 放入 `web/reports/`
2. 启动：`python3 web/server.py [--port 8080] [--data-dir DIR]`
3. 浏览器访问 `http://localhost:8080`

远程机器上的服务，三种访问方式任选：

| 方式 | 命令/地址 | 备注 |
|---|---|---|
| 机器本机 | `http://localhost:8080` | — |
| 远程直连 | `http://<机器IP>:8080` | 需开防火墙：`firewall-cmd --add-port=8080/tcp --permanent && firewall-cmd --reload` |
| SSH 隧道 | `ssh -L 8080:localhost:8080 <主机>` 后开 `localhost:8080` | 不动防火墙 |

## 4. 实时模式（openEuler）

数据流：

```
加载器持续采集 → /tmp/osmedic-live.jsonl
  → monitor.sh 每 5s 截取最近 30s 事件（按 ts_ns 切片）
  → analysis/report.py（纯规则，10s 窗判定）
  → web/reports/live.report.json
  → 前端每 3s 轮询自动跟进 + 趋势图滚动
```

步骤：

```bash
make                                        # 前置：构建 build/ 下加载器
python3 web/server.py &                     # ① 服务
sudo ./web/monitor.sh                        # ② 默认 build/lock_contention
sudo ./web/monitor.sh build/cpu_hog build/lock_contention   # ③ 或指定多个加载器
```

要点：

- **SLICE=30s ≥ 3 个引擎窗口**：保证 `consecutive_windows`（连续 2 窗）持续性判定可触发；
- **实时模式不走 LLM**（每窗口调用既慢又费配额）；快照报告可单独 `--llm`，见 §6；
- 事件文件 `/tmp/osmedic-live.jsonl` 不做轮转，长跑请 Ctrl+C 后重启（演示级设计）；
- 想让趋势线"跳起来"：另开终端注入故障，如 `bash faults/05_lock.sh 60`（或 01/02/03/04/06）。

## 5. 页面功能

| 页面 | 内容 |
|---|---|
| 总览 | 统计条 + 六场景健康卡片 + **实时趋势**（每点=一份新报告，总数+六场景共 7 线）+ 严重度/场景环状图 + 最新告警 |
| 场景 01-06 | 异常卡片 / 同场景对比表（多异常时）+ **判定规则**（实时读 `analysis/rules/*.conf`）+ **历史诊断**（扫数据目录全部报告中该场景的记录，点击载入） |
| 告警 | 全部异常按严重度排序的指标总表，点击行进诊断报告 |
| 根因分析 | 根因 / 证据链 / 已排除项 / 诚实边界 / LLM 结论 |
| 诊断报告 | 契约 §四 七字段完整呈现 + LLM 全文 + 数据质量 |
| 测试报告 | 数据目录全部报告的卡片墙，点击载入（当前报告高亮） |

**「实时监测」开关语义**：开 = 自动跟进最新报告（趋势滚动）；在测试报告页手动选择某份
报告会**自动暂停**跟进（防止正在读的报告被新窗口抢走），左侧开关随时恢复。

## 6. LLM 复核配置（key 只进环境变量，禁止写进任何文件）

LLM 复核是**只解释不裁决**的附加层：三态 agreement / complementary / conflict 附在
`anomalies[].llm_review`，规则引擎结论永不被覆盖（契约 v1.7）。

```bash
# 环境变量方式配置（二选一组别名；key 绝不写入仓库/脚本/文档）
export OSMEDIC_LLM_API_KEY="<你的key>"     # 或 GLM_API_KEY
export OSMEDIC_LLM_MODEL="glm-4-flash"     # 或 GLM_MODEL
export OSMEDIC_LLM_BASE_URL="https://open.bigmodel.cn/api/paas/v4"  # 可选，默认即此

python3 analysis/report.py --input events.jsonl --llm > my.report.json
```

行为保证（六道防线见开发指南 §2.2）：

- **无 key / 网络异常 / 超预算 → 自动降级**：`llm_review.status=unavailable`，报告其余
  字段字节级不变——另一台机器没有 key 也照常出报告，只是没有 LLM 解读；
- 强制 `--no-llm` 可做降级对照验收；
- `--llm-review FILE` 可把 LLM 复核结果另存留档。

## 7. 配置项速查

| 位置 | 参数 | 默认 | 说明 |
|---|---|---|---|
| server.py | `--port` | 8080 | 监听端口 |
| server.py | `--data-dir` | `web/reports/` | 报告目录（页面全部数据来源） |
| monitor.sh | `WINDOW` | 10 | 引擎判定窗口秒数（与 rules/*.conf 一致） |
| monitor.sh | `SLICE` | 30 | 每轮回看事件跨度（≥3 窗，别低于 30） |
| monitor.sh | `INTERVAL` | 5 | 出报告节奏秒数 |
| monitor.sh | 位置参数 | `build/lock_contention` | 加载器列表，可多个 |
| rules/*.conf | 各阈值 | — | 判定阈值，换机重标定 conf 文件不改代码；场景页「判定规则」面板实时反映 |

## 8. 常见问题

| 症状 | 处理 |
|---|---|
| 页面提示"暂无报告数据" | `web/reports/` 里没有 `*.report.json`：跑管线生成，或用自带样例 |
| 趋势图不动 | ①左侧「实时监测」是否开启 ②monitor.sh 是否在跑（`ps aux \| grep monitor`）③浏览器缓存旧页面 → **Ctrl+F5 强刷** |
| 远程浏览器打不开 | 机器防火墙没开 8080（见 §3 表格） |
| 实时报告里没有 LLM 解读 | 设计如此（§4 要点）；要 LLM 用快照模式单独 `--llm` |
| Hyper-V 虚拟机 IP 变了 | 重扫网段找 22 端口，见 `docs/团队开发环境搭建指南.md` |

## 9. 前端消费的全部接口

| 接口 | 返回 | 备注 |
|---|---|---|
| `GET /` | index.html | 单文件前端 |
| `GET /api/reports` | `[{name, mtime, mtime_epoch}]` | 按修改时间倒序；**mtime_epoch 为秒级**——实时模式报告每 5s 重写，分钟级时间戳会漏掉同分钟内的更新（趋势不滚动的坑，已修） |
| `GET /api/report?name=NAME` | 单份报告 JSON | 只允许数据目录内纯文件名（防路径穿越） |
| `GET /api/rules` | `{场景: {参数: 值}}` | 实时解析 `analysis/rules/*.conf`（key=value，# 注释） |
