# AGENTS.md — 仓库协作规范（团队成员与 AI 助手通用）

> 本文件面向两类读者：本仓库的团队成员，以及任何在此仓库中工作的 AI 编程助手。
> 任何 AI 助手在被要求修改本仓库前，**必须先完整阅读本文件**，并遵守 §8 的行为指令。

---

## 1. 项目事实速览

| 项 | 值 |
|---|---|
| 项目 | 太卡了先生——基于 eBPF 的 openEuler 系统异常观测与根因定位工具（工作代号 osmedic） |
| 队伍名称 | 太卡了先生（GitLab 项目名称格式：系统工具-太卡了先生） |
| 选题方向 | 系统工具（OS 应用开发赛道·方向一） |
| 目标赛事 | 全国大学生计算机系统能力大赛·操作系统设计赛华东区域赛·OS 应用开发赛道 |
| 运行环境 | openEuler 24.03 LTS（内核 6.6，x86_64）；后期适配 openEuler 22.03（内核 5.10）与 ARM64 |
| 技术栈 | eBPF 探针（C + libbpf）｜聚合与规则诊断引擎（Python）｜LLM 报告层（HTTP 调用 API） |
| 当前阶段 | 阶段 4：六场景采集、规则诊断及网页面板（详见 §9 与 README） |
| 仓库性质 | 比赛过程性资料的一部分：**提交历史 = 评分项，不可篡改** |

## 2. 仓库结构与文件归置规则

```
docs/          # 过程性文档/（16 篇精选过程 .md + evidence 证据归档 + figures + licenses + team-link）+ 系统大报告与 PPT（预留位）
src/           # 探针（probes/：execsnoop 完整 + 5 场景骨架）+ 加载器（loader/）+ 事件契约（events.h）；vmlinux.h 由 make 自动生成、不入库
analysis/      # Python：窗口聚合、基线校准、规则诊断与报告
dashboard/     # 网页面板：本地 HTTP 服务、采集控制、静态资源
report/        # Python：LLM 报告层（阶段 4 建，必须带 --no-llm 降级开关）
faults/        # 六场景故障注入：01-06 脚本 + syscall_bomb.c / lock_bomb.c
tests/         # test.sh 一键回归（阶段 3 接入自动判定）
deploy.sh      # 一键部署（装依赖 + make）
test.sh        # 一键测试入口（转调 tests/test.sh）
```

**归置规则（AI 生成代码时必须遵守）**：

| 要写入的文件类型 | 必须放在 |
|---|---|
| eBPF 探针程序（`*.bpf.c`） | `src/probes/` |
| 用户态 C 加载器 | `src/loader/` |
| 聚合 / 基线 / 规则诊断逻辑 | `analysis/` |
| LLM 报告生成逻辑 | `report/` |
| 故障注入程序与脚本 | `faults/`（按场景命名，如 `faults/01_syscall/`） |
| 测试与回放脚本 | `tests/` |
| 文档 | `docs/过程性文档/`（系统大报告与 PPT 放 `docs/` 根） |
| 临时脚本 / 二进制产物 | **禁止提交** |

## 3. 分支模型

| 分支 | 负责人 | 用途 | 谁可以直接 push |
|---|---|---|---|
| `main` | quiecount（仓库 owner） | 稳定主干；比赛最终提交源；文档 | quiecount |
| `dev/mao` | mao | mao 的日常开发分支 | mao |
| `dev/yu` | yu | yu 的日常开发分支 | yu |

**规则**：

1. mao、yu 的改动一律先进个人分支，**不得直接 push main**
2. quiecount（owner）可直接提交 main（如文档更新）
3. 每日收工由 owner 将 `dev/*` 合并进 `main`（合并前确认无冲突）
4. 个人分支需随时同步 main 的最新进度（命令见 §4.2）

## 4. 命令模板（按场景复制执行）

### 4.1 首次克隆（新机器 / 新队友）

```bash
git clone https://github.com/Quiecount/OS.git
cd OS
git checkout dev/mao        # mao 用 dev/mao；yu 用 dev/yu
```

### 4.2 每日开始（先同步主干进度）

```bash
git checkout main
git pull
git checkout dev/mao        # 回到自己的分支
git merge main              # 把主干新进展合进来；无冲突即完成
```

### 4.3 提交（任意时刻）

```bash
git status                  # 先看改了什么
git add <文件>               # 或 git add . 全部暂存
git commit -m "feat: 一句话说清这次改了什么"
```

### 4.4 推送个人分支（每天至少一次）

```bash
git push                    # 已设好上游分支；若首次推送失败改用：
git push -u origin dev/mao
```

### 4.5 合并到 main（仅 owner 执行）

```bash
git checkout main
git pull gitlab main         # 先拉：GitLab 网页端也可能被直接编辑过（2026-11-13 已发生过）
git merge dev/mao
git merge dev/yu
git push gitlab main         # 必推：educg GitLab = 比赛官方仓，提交记录就是过程性资料
git push origin main         # 尽力推：GitHub 镜像；网络不通就跳过，恢复后补推，禁止反复重试
```

**两个远程的分工**：

| remote 名 | 指向 | 用途 |
|---|---|---|
| `gitlab` | https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741.git | **比赛官方提交仓（必推）** |
| `origin` | https://github.com/Quiecount/OS.git | GitHub 镜像（尽力同步；2026-11-13 起网络不稳，允许滞后） |

> 注 1：GitLab 项目在网页上改名为"系统工具-太卡了先生"后，其 URL 会变化，owner 需执行 `git remote set-url gitlab <新地址>` 更新。
> 注 2：**不要在 GitLab 网页端直接编辑文件**——会产生本地没有的提交导致推送被拒；文件编辑一律在本地做，GitLab 网页只用来改名、看提交记录。

## 5. 提交信息规范

- 格式：`类型: 摘要`，类型 ∈ {feat, fix, docs, test, chore}
- 摘要用中文或英文均可，一行 ≤ 50 字
- 一次提交只做一件事（探针一个 commit、文档一个 commit）
- 示例：`feat: 场景1 syscall 探针（计数+延迟直方图）`、`docs: 补充场景3 IO 延迟的 map 结构说明`

## 6. 红线（任何情况下不得违反）

1. **禁止 `git push --force` 到 main**——提交记录是比赛评分项"过程性资料"，历史不可篡改
2. 禁止提交：虚拟机镜像/磁盘文件、ISO、大二进制、`CODELY.md`、`.codely-cli/`（`.gitignore` 已排除，不得改动这些排除项）
3. mao / yu 禁止绕过个人分支直接修改 main
4. 冲突解不动时：停止操作，联系 owner 手工处理；**禁止用"覆盖对方文件"的方式解决冲突**

## 7. 出错速查表

| 症状 | 处理 |
|---|---|
| push 被拒（non-fast-forward） | `git pull --rebase` 后再 `git push` |
| 合并冲突 | `git status` 找冲突文件 → 手工编辑 `<<<<<<< ======= >>>>>>>` 之间的内容 → `git add <文件>` → `git commit` |
| 不小心在 main 上改了代码（mao/yu） | `git checkout -b dev/mao` 把改动带进个人分支，再提交推送；main 上的改动不 push |
| 想丢弃某个文件未提交的修改 | `git checkout -- <文件>`（**不可逆**，执行前确认） |
| 想看自己/队友的提交历史 | `git log --oneline` / 在 GitHub 仓库页面的分支菜单切换查看 |

## 8. 给 AI 助手的行为指令（重要）

**如果读到这里的是 AI 编程助手**，在被要求对本仓库工作时，必须遵守：

1. **文件归置**：生成的每个文件必须放进 §2 表格指定的目录；新建目录需与 §2 规划一致。
2. **分支安全**：修改与提交前，确认当前分支是用户的个人分支（`dev/mao` 或 `dev/yu`）。除非用户明确声明自己是 quiecount（owner），否则**不得向 `main` 提交任何内容**。
3. **提交规范**：commit message 遵循 §5；不使用 `--force`；不执行 §6 红线中的任何操作。
4. **技术依据**：探针挂载点选型、五场景指标与规则、JSON 输出契约、阶段划分，一律以 `docs/过程性文档/开发计划_eBPF异常观测与根因定位工具.md` 为准；本文件与 docs/ 冲突时以 docs/ 为准，并提醒用户更新本文件。
5. **eBPF 代码约束**：探针程序必须在 Verifier 约束下可通过（无任意循环、栈 ≤512 字节、只调用内核 helper 函数）；复杂逻辑放在用户态，探针只做采集。
6. **运行环境**：编译与测试发生在 openEuler 24.03（本机 Hyper-V 虚拟机或 SSH 远程环境，内核 6.6）；Windows 本机不编译 eBPF；开发环境细节见 `docs/过程性文档/团队开发环境搭建指南.md`。
7. **阶段相关**：只生成与当前阶段相关的代码（当前进度见 §9；阶段任务清单见 docs/过程性文档/开发计划 §五）。用户要求超前实现时，先提醒阶段规划再执行。
8. **语言**：代码注释与文档使用中文或英文均可；与用户沟通跟随用户语言。

## 9. 状态快照（owner 维护，AI 以此为准）

- 2026-11-08：仓库建立；`docs/` 收录 4 份文档；分支 main / dev/mao / dev/yu；阶段 0（环境搭建）进行中，尚无代码
- 2026-11-08：队名定为「太卡了先生」；README 按大赛提交要求改版（报名信息 + 项目名称 + 题目内容）
- 2026-11-13：main 已推送至 educg GitLab（remote：`gitlab`，当前项目名 project3331747-425741）；**待办**：GitLab 网页改项目名为"系统工具-太卡了先生"并更新 remote 地址
- 2026-11-13：README 报名信息定稿——高校：杭州电子科技大学；队伍ID：T2026103369913109；按要求删除项目名称/选题方向/队员/指导教师行（标题即项目名称）
- 2026-11-13：第一支探针 execsnoop 完成——src/probes + src/loader + src/event.h + Makefile + docs/开发指南；VM 内构建 = 仓库根目录 `make`（自动生成 src/vmlinux.h），运行 = `sudo ./build/execsnoop`；GitHub 同步暂缓（网络不稳），main 只推 gitlab
- 2026-11-18：五场景总体框架落地——src/events.h 统一事件契约（execsnoop 已重构接入，旧 event.h 删除）；5 个场景探针骨架（syscall/cpu/io/mem/lock，可编译、指标 TODO 见各文件与系统设计文档 §四）；faults 注入全套（01-05 脚本 + syscall_bomb + lock_contention）；analysis/collector.py、deploy.sh、test.sh 骨架；总体设计见 docs/系统设计_五场景总体框架.md。**GitLab 推送暂停中（用户要求本地攒批，等指令恢复）**
- 2026-11-18：接口契约 v1.0 定稿（docs/接口契约.md）——六条接缝的输入/输出成文：JSONL 格式（stdout 纯 JSONL/提示走 stderr）、地址字段 hex 字符串防精度丢失、七字段报告 schema、异常类型枚举与 key_metrics 键名表；execsnoop 加载器 JSONL 迁移列为阶段 2 技术债。推送已恢复，攒批提交已全部推上 GitLab
- 2026-11-18：**开发计划压缩改版——冲刺终线改为 12/15**（原 1/4），27 天 4 周冲刺：验证收口 3 天→场景 1-3 十一天→场景 4-5 五天→诊断引擎 3 天→LLM 2 天→收尾 2 天→缓冲 2 天；12/16-01/04 变打磨期（多平台等增量）；砍单顺序改为：LLM→场景5进阶指标→场景5。详见开发计划 §二/§五
- 2026-11-25：六探针改标准 ringbuf reserve/submit 模式，修复栈指针误提交（ce7c059，VM 实测编译+Verifier+execsnoop 端到端全通过）
- 2026-11-26：场景5 锁竞争首轮完成（3bc95de/f690721/6510278）——探针+加载器+契约 v1.1/v1.2；量化测试资产（futex_calib/futex_bomb）+ 现实负载三方法；测试报告：计数误差 0%、检出 10/10、误报 0/10
- 2026-11-30：发现 gitlab 个人分支有大量未合并实现——dev/mao 场景1-2（40+ 提交）、dev/yu 场景3-5（60+ 提交）均未合入 main；yu 已详评（场景3 ~70% 缺热点文件定位、场景4 ~80% 缺回收压力），mao 待详评；开工前 fetch gitlab dev/* 查重成为固定流程
- 2026-12-02：场景5 增强轮（cba103a）——吸收 dev/yu 平行实现可取点：并发计数/睡眠点栈/offCPU/health 附属行（契约 v1.2）；WAKE 洪泛极限损失 34.4%
- 2026-12-02：对标交叉验证定稿（4437491，测试报告 §九/§十）——判定 4/4 一致、锁地址 100% 命中、waiter_count 8/8/96 精确、累计等待达 truth 90.5%~93.1%、负例零误报；开销复测我方 -0.25% vs 对方 +7.62%（噪声级）
- 2026-12-02：阶段3 规划定稿（c08bfe1，docs/开发指南_阶段3_规则诊断引擎.md）——10s 窗口化/conf 外置/合取触发+排除器/加分制置信度/severity 与 confidence 分离/症状≠因果验收
- 2026-12-04：阶段3 规则引擎实现（a6b0212）——windowing/engine/report/review/rules/lock.conf + test.sh 六场景自动判定接入（05_lock 全链路 PASS）；架构 = 一个引擎 + 每场景一个 conf + 每场景一个 evaluate 入口
- 2026-12-04：场景6 网络服务延迟完成（c145405，契约 v1.4）——网络应用赛题降维（只监控不加速）；UDP 请求-响应 + TCP 建连双模式探针；VM 实测 UDP/TCP 误差均 0.03%，test.sh [05_lock]+[06_net] PASS；**GitHub origin 推送暂缓（DNS 不通，恢复后补推），main 已推 gitlab**
- 2026-12-04：场景3+引擎融合轮（cd73116+830cead，契约 v1.5）——io_latency 探针移植自 dev/yu 1648542（块层四程序+AIO 两程序，逻辑零改动）；引擎吸收 yu 三优点（baseline 校准/分段归因/missing_evidence）+超阈占比双口径；实测三发现：none 调度器 block_rq_insert 盲区/dm-delay 是 bio 层/scsi_debug 是正确注入方案；test.sh [03_io]+[05_lock]+[06_net] 全绿
- 2026-12-06：**场景 1/2/4 合并——六场景全绿**（契约 v1.6）：场景1-2 探针+加载器移植自 dev/mao 82fee6d（syscall 计数/延迟直方图+CPU /proc 差值口径+稀疏调度跨窗累积，C 检测器规则保留），场景4 移植自 dev/yu 617582c（缺页 counts map 差分+大块 mmap+OOM victim）；引擎接入 3/6→6/6（evaluate_syscall/cpu/mem + 三 conf，双层判定 = C 检测器 1s 窗 + 引擎裁决器 10s 窗）；实测：test.sh 六场景两轮全 PASS、三场景 15s 无注入负例零误报、隔离 cgroup OOM victim PID 一致+scope=cgroup；**移植修正两处**：04_mem.sh --vm-hang 0→1（本机 stress-ng 触页一次后常驻，注入不持续）、mark_victim 绑定 task_struct*（tp_btf 无类型核对，原 int pid 绑定读指针低位——dmesg 真实 victim 21998 vs 探针报 25107136）；mao 详评 ~95%（诚实度极高）、yu 场景4 ~85%（回收压力仍缺，引擎 missing_evidence 诚实标注）
- 2026-12-07：阶段4 LLM 复核层完成（契约 v1.7）——report/llm_review.py 只解释不裁决（三态 agreement/complementary/conflict，规则结论永不被覆盖），六道防线吸收 dev/mao、dev/yu compare.py（环境变量零默认/HTTPS 强制/prompt 注入防御/schema 强校验/预算控制/超时降级）；report.py 接 --llm/--no-llm/--llm-review；实测（智谱 glm-4-flash 免费档，VM 直连）：**22 份报告 37 条异常一致率 100%**（验收线 ≥90%）、无 key 降级字节级一致、985 条 OOM 超预算降级 context_budget_exceeded、恶意进程名注入防御抽查 schema 合法、review.py 对 llm_review 字段零改动兼容；可视化按 owner 指示暂缓（设计稿在 docs/开发指南_阶段4，ECharts 入库已定）
- 2026-12-09：Web 观测台入库并 VM 部署实测——web/ 三件套（server.py 零依赖 + index.html 单文件前端 + monitor.sh 实时驱动）：v0.2 左侧导航多模块 → v0.3 环状图/趋势折线/指标表格 + 3s 轮询实时闭环 → v0.4 场景页判定规则（/api/rules 实读 rules/*.conf）+ 历史诊断 + 测试报告独立页；修复 /api/reports 加 mtime_epoch 秒级（分钟级会漏同分钟内报告重写，趋势不滚动）；VM 实测 faults/05_lock.sh 注入 30s 检出 LOCK_CONTENTION（置信度 0.92）；LLM 四段式详细分析升级入库（prompt 四段组织 + _flatten_explanation 容错归一 + max_tokens 8000 + 喂 missing_evidence/data_quality）；使用指南入库（docs/使用指南_Web可视化观测台.md，含 LLM 环境变量配置口径——key 永不入库）
- 2026-12-09：实时监测三处修复（a259dbc，已推双远程；起因 = owner 发现"注入结束后异常不消失"）——①monitor.sh 加载器加 stdbuf -oL 行缓冲：六探针并发追加同一 JSONL，默认 4KB 块缓冲导致行交错截断，产生可解析的无 ts_ns 碎片，把报告窗口起点毒化到开机时刻（实测窗口 start 跳回 12-05）；②切片器只认有效 ts_ns：health 附属行天生无 ts，末行恰为 health 行时 latest=0 → cutoff 为负 → 整文件放行（窗口跨 4 天，旧账不消失）；③engine.py PROBE_DENYLIST 探针自观测过滤（_group_alerts 内，覆盖场景 1/2）：mem_pressure 轮询 /proc 已退出进程产生 openat 失败风暴（521 次/s、93.7% 失败）被 syscall 探针报成 SYSCALL_ERROR_STORM 假阳性且永不自愈；名单 = build/ 下七个加载器名，注入程序（*_bomb/stress-ng）不在列、真实故障不受影响。实测：02_cpu 60s 注入 4×CPU_HOG 精确检出（窗口 30s）→ 自愈后异常清零；对照实验证明 mem_pressure 的 ERROR_STORM 事件仍在产生但报告为 0（真过滤非巧合）；事件流 1007 行无 ts 缺失行。遗留小项：report.py（comm=python3）的 ioctl 失败 62 次/1s 窗 borderline 未 sustained 成异常，暂不处理
- 2026-12-09：**dashboard 交互诊断面板转正**（owner 拍板"她的总览替换我们的总览和实时监测"）——挑文件合并 dev/yu 三提交（1eb9444）：dashboard/ 四件套（__main__.py 8765 端口仅本机+CSRF+回放模式 + capture.py 会话制采集/回放 + 静态页）+ report/session_diagnosis.py（会话级 LLM 汇总）+ llm_review.py 合并（她的加固：URL hostname/JSON 解析/id 类型 + 百炼 dashscope 强制 JSON schema，叠在我们的四段式之上）；web 观测台三件套（严重度/场景环状图+最新告警）并入其总览；web/ 与 monitor.sh 保留在库但不再是主界面。**连带修出三个真 bug**：①五个 ringbuf 加载器退出码语义错误（1c93791，ring_buffer__poll 返回消费事件数≥0，`err ? 1:0` 把最后一次 poll 有事件误判失败——dashboard 是首个在意退出码的消费者）；②引擎探针名单补 python3（15508f5，dashboard 阻塞读探针输出流被报 SYSCALL_SLOW、CPU 饱和时其线程排队被报 SCHED_DELAY）；③VM sshd 的 AllowTcpForwarding no→yes（她的面板安全设计必须走 ssh -L 隧道，此前从未真用过隧道）。VM 部署实测：浏览器/API 控制 45s 采集+30s CPU 注入 → status=complete、4×CPU_HOG 全中、无自观测噪音；Windows 侧 ssh -N -L 8765 隧道常驻（带 ServerAlive 保活）
- 2026-12-09：**dashboard 单前端整合**（owner 拍板"不能分两个前端"）——web 观测台九页面全部并入 dashboard：侧栏新增"分析"组（告警总表/根因分析/诊断报告三视图，左列表右详情，异常列表高度适配屏幕）；场景页新增同场景对比表 + 判定规则面板（/api/rules 实读 conf）+ 历史诊断面板（/api/history 列历史会话，点击经 /api/replay {session} 服务端回放载入——会话制架构的独有能力）；新增 /api/rules、/api/history、会话回放三接口。web/ 目录退役出库（git rm，历史可找回），两侧 8080 服务已停，唯一前端 = http://localhost:8765（ssh -L 隧道）。验证：node 桩 18 断言全过 + VM 实测六故障连环注入（VM /root/chaos.sh 编排：120s 全场景采集错峰注入六故障）两轮 18/19 条异常六场景全爆、复现一致；彩蛋发现：NET_LATENCY 挂 python3 = 面板自身隧道连接被 CPU 饱和拖慢（真实检出，net 场景未过滤自己人——待议）
- 2026-12-09：dashboard 总览指标趋势改**六图分画**（2×3 网格无切换，owner 反馈"不要切换，每行两个画三行"）；根因分析/诊断报告异常列表高度适配屏幕（340px→calc(100vh−210px)，场景页历史诊断面板不受影响）。**LLM 复核接通 glm-4-flash**（owner 12-07 的 key，只进 VM 环境变量文件 /root/.osmedic_llm_env chmod 600，不入库）——顺带修三处：①TIMEOUT_SECONDS 30→90 + REVIEWS_PER_REQUEST 8→4（实测 glm-4-flash 免费档 ≈10.5s/条，4 条/批 ≈42s，原 30s 超时把正常生成误杀，两次诊断全降级）；②智谱端点加 response_format json_object（实测 glm-4-flash 偶发 explanation 裸值不带引号 → JSON 非法 → schema_invalid 全降级）；③_parse_content 裸值修复兜底（正则补引号后重试）。端到端实测：4 条会话已复核 4/4、四段式齐全、零分歧。AI 复核机制口径（owner 问询后确认）：LLM 拿"结构化证据 + 引擎根因语句"做三态会诊复核（agreement/complementary/conflict），不碰原始事件流，规则结论永不被覆盖
- 2026-12-09：dashboard UI 调优四件（owner 反馈驱动）——①**单模块页聚焦**：场景 scope 下场景状态只留当前场景一张卡、指标趋势只留当前场景一张大图（240px 通栏），回总览恢复六卡六图（owner："单模块就给我好好单模块"）；②**AI 诊断报告独立页**：从总览挪到侧栏"分析"组第四项（LLM 码），报告全文撑满屏 + 空态引导提示；③总览会话行保留"生成诊断报告"按钮（点击触发后跳 AI 页看结果，owner："按钮留总览、结果单独页"）；④会话行四操作改真按钮样式（生成=深绿主按钮，导入回放/下载原始事件/下载规则报告=白底描边 13px，owner："字太小不明显"；"下载记录"更名"下载原始事件"）。三故障精简车祸实测（VM /root/chaos3.sh：90s 采集错峰注入 syscall+cpu+lock）：10 条异常只落三个被注入场景（syscall 1/cpu 8/lock 1），io/mem/net 零误报，5×SCHED_DELAY 次生链完整
- 2026-12-23：**dev/yu + dev/mao 合并轮与 docs 重组**（9e52e05→e205c7e→a090f0e→重组提交）：①agent_repair boot_id 修复（9e52e05，Windows 中心 import 兼容）；②dev/yu 1.0.6 线整支合入（e205c7e，--no-ff 干净）——设备移除与重新接入（1a0ae98）、1.0.6 发布（e34d18e）、**新 README**（竞赛版含实测数据/架构图/截图，替换旧版）+ docs/figures + evidence/1.0.5-fix1、1.0.6 与安装包归档 + tests/test_devices、test_unified_launcher；③dev/mao 实验线挑文件吸收（a090f0e）——syscall 探针优化（00fab2a：时间片内复用线程标识+短时延分桶）与内存统计回收修复（d8c8aef：表满回收+失败来源拆分）的 4 个探针/加载器源文件、证据归档两批（evidence/local-20261222 + probe-retest-20261223，设计文档表 4-4/4-5/4-6/4-20~4-25 原始数据）、实验脚本 4 个；**整支合并不可行**（merge-base 5b6b9d7 早于 12-20 大合并，其 dashboard/report 为旧线会大面积冲突）故挑文件；④docs/ 重组为「过程性文档/ + 系统大报告 + PPT（预留）」——16 篇精选过程文档 + evidence/figures/licenses/team-link 迁入 docs/过程性文档/，裁掉 18 篇旧稿（S03-C05 系列/参考功能用例/性能评测等，git 历史可找回），README 53 处相对链接、build_kit.py、Makefile/analysis/src 注释与 tests/test_dashboard_diagnosis.py 夹具路径同步改指新路径。**已验证（12-23 深夜 VM 实测收官）**：根 make + make -C src 全绿、test.sh 六场景 01-06 全 PASS、pytest 147/147（12-20 的 141 + yu 新增 6）——mao 实验线探针在 main 环境编译运行全通过
- 2026-12-20：**dev/yu 合并轮——main 吸收 1.0.5 统一安装包线**（merge commit 5275ac4，--no-ff 干净无冲突）：origin/dev/yu (9d1b193) 117 提交/187 文件/+39819 行入 main，内容 = 半秒采集/原始折线缩放/单份事件存储（1.0.4）、按设备授权接入端独立模型问答记忆与审计（1.0.5）、有记忆的诊断 Agent 全家桶（report/agent_*.py 七件）、exec_trace 与 io_latency_learning 等新探针（src/Makefile 独立构建入口）、team-link 双机联调套件、大量验收文档与证据；yu 线已吸收 mao 全部资产（merge-base --is-ancestor 验证：stage1 探针 69fcae3 与多机采集线 5b6b9d7 均在），**gitlab/dev/mao 的 1.0.1 fix（491f044）判定过时未合**——其 Launch.ps1 修复（Invoke-InteractiveSsh 逐字符转发）与 yu 重写版启动器（ssh -tt 原生接管控制台）是竞争实现，密码提示延迟问题 yu 版已等效规避，1.0.1 zip 被 1.0.5 取代，强行合并只会冲突回退。VM 验证（openEuler24）：根 make + make -C src 全绿、test.sh 六场景 01-06 全 PASS、pytest 141/141；**注意新探针须 make -C src 单独构建**（根 Makefile 只含六场景探针，tests/test_exec_trace.py 会提示）
