# 使用指南：dashboard 交互诊断面板（新机器部署 + 演示流程）

> 前端唯一入口（web 观测台已于 12-09 退役）。适用场景：**换一台 Windows 电脑 + 同款
> openEuler 虚拟机**，从零把演示环境搭起来。所有数据均为探针真实采集，无任何模拟。

## 一、它是什么

浏览器里直接控制 eBPF 探针的采集开始/停止，六场景（系统调用/CPU/IO/内存/锁/网络）
实时判定，配套告警总表、根因分析、七字段诊断报告和 LLM 会诊复核。

| 侧栏 | 内容 |
|---|---|
| 诊断总览 | 采集控制 · 场景状态 · 严重度/场景环状图 · 六场景分画趋势 · 异常记录+根因证据 |
| 场景 01-06 | 单模块聚焦：本场景状态卡 + 大图 + 同场景对比表 + **判定规则**（实读 conf）+ **历史诊断**（点击回放载入） |
| 告警总表 | 全部异常按严重度排序的指标总表 |
| 根因分析 | 根因 · 证据链 · 已排除项 · 诚实边界 |
| 诊断报告 | 契约 §四 七字段完整呈现 + 数据质量 |
| AI 诊断报告 | 会话级 LLM 会诊（三态复核，规则结论永不被覆盖；未配 key 自动降级） |

## 二、新机器一次性部署（约 15 分钟）

### 1. 拿代码（Windows 上）

```powershell
git clone -c core.autocrlf=input https://gitlab.eduxiji.net/T2026103369913109/project3331747-425741.git
```

**`-c core.autocrlf=input` 必须带**：不加的话 Windows 检出是 CRLF，`Makefile` 传到
VM 后 `make` 直接报 "missing separator"。

### 2. 起虚拟机

Hyper-V 管理器启动 openEuler24（或 PowerShell：`Start-VM -Name openEuler24`）。

### 3. 找 IP + 配 SSH

- VMConnect 控制台登录（root）后执行 `ip addr` 看 IP（Hyper-V 网段在宿主机重启后会漂）
- `~/.ssh/config` 配别名（示例）：

```
Host openeuler
    HostName <VM的IP>
    User root
```

- 免密：`ssh-keygen` 后把公钥追加到 VM 的 `/root/.ssh/authorized_keys`（首次可用密码）

### 4. VM 开隧道权限（一次性，不开则浏览器永远连不上）

```bash
sed -i 's/^AllowTcpForwarding.*/AllowTcpForwarding yes/' /etc/ssh/sshd_config
systemctl restart sshd
```

面板只监听 VM 本机回环（127.0.0.1:8765，安全设计），**必须走 SSH 隧道访问**。

### 5. 同步代码到 VM（VM 无 git 凭据，不能 clone）

```powershell
scp -r <仓库目录> openeuler:/root/osmedic
```

### 6. VM 编译（root）

```bash
cd /root/osmedic && make
```

### 7.（可选）LLM 复核配置

```bash
cat > /root/.osmedic_llm_env <<'EOF'
export OSMEDIC_LLM_API_KEY="<你的key>"
export OSMEDIC_LLM_MODEL="glm-4-flash"
EOF
chmod 600 /root/.osmedic_llm_env
```

不配也完全能用：报告照常出，AI 解读自动降级为"未配置模型"（规则结论独立成立）。
key 只进此文件，**禁止写进任何仓库文件**。

### 8. VM 启动面板

```bash
cd /root/osmedic
. /root/.osmedic_llm_env   # 配了 LLM 才需要
nohup python3 -m dashboard --port 8765 > /tmp/dash.log 2>&1 &
```

### 9. Windows 开隧道（保持开着）

```powershell
ssh -N -L 8765:127.0.0.1:8765 -o ServerAliveInterval=15 openeuler
```

### 10. 浏览器打开 http://localhost:8765

## 三、日常演示流程（5 步）

1. 确认服务在跑：VM 里 `pgrep -f dashboard`（没起就做第 8 步）
2. 浏览器选"**全部场景 + 2 分钟**"→ **开始采集**
3. 采集期间去 VM 注故障（另开一个终端/控制台）：

```bash
cd /root/osmedic
bash faults/02_cpu.sh 30          # 单发：CPU 打满
bash /root/chaos3.sh              # 连环：系统调用+CPU+锁 错峰三连（附录）
```

4. 采集结束看结果：场景状态 → 六图趋势 → 告警总表 → 根因分析 → 诊断报告
5. 总览点"**生成诊断报告**"→ 自动跳 AI 页看四段式会诊（约 2 分钟，期间不能开新采集）

## 四、常见问题

| 症状 | 处理 |
|---|---|
| 页面打不开 | 隧道断了（重开第 9 步）或面板没起（第 8 步） |
| "采集器尚未编译" | VM 里 `make` |
| 注了故障没告警 | 引擎要连续 2 个 10s 窗才裁决——等 20-30 秒；采集时长选 ≥45 秒 |
| AI 报告秒出且显示"未配置" | 没做第 7 步——规则报告不受影响，这是设计内降级 |
| IP 变了 | 宿主机重启后 Hyper-V 网段会漂：控制台 `ip addr` 重查，改 ssh config |
| "请先结束正在进行的采集与分析" | 会话制：一次只能一个采集/回放/诊断，等当前的结束 |
| 回放历史会话 | 任一场景页 → 历史诊断 → 点击即载入（无需 eBPF，任何机器可演示） |

## 附录：三故障连环脚本（存 VM /root/chaos3.sh）

```bash
#!/bin/bash
# 三故障连环注入（演示编排·精简版）：系统调用 + CPU + 锁，错峰启动
# 用法：nohup bash chaos3.sh & 后立即开始 90 秒采集
cd /root/osmedic
bash faults/01_syscall.sh 70 >/dev/null 2>&1 &
sleep 15
bash faults/02_cpu.sh 55 >/dev/null 2>&1 &
sleep 15
bash faults/05_lock.sh 40 >/dev/null 2>&1 &
echo "[chaos3] 三故障已全部发射"
```

实测口径（12-09）：90 秒采集 → 10 条异常只落三个被注入场景（syscall 1 / cpu 8 /
lock 1），未注入场景零误报，5×SCHED_DELAY 为 CPU 打满的次生灾害链。
