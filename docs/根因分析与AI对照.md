# 两场景根因分析与 AI 对照

## 本轮范围（2026-11-25）

在自有 syscall/CPU 探针之上增加用户态机制分析与模型对照；不移植参考项目的探针或分析器。原计划在阶段 3/4 实现，本轮按用户要求提前接入。GitLab main 的 `ce7c059` 修复原始事件 ringbuf reserve/submit，合并后其他原始事件探针使用该修复；场景 1/2 保留接口契约 v1.1 已约定的 map 聚合通路，避免恢复逐次 ringbuf 上报。

当前可定位的是观测机制及下一步取证方向，不承诺定位到源代码函数：

| 异常 | 机制候选 | 关键证据 | 仍缺少的证据 |
|---|---|---|---|
| SYSCALL_HOTSPOT | SYSCALL_PRESSURE | 调用频率严格超过正基线×10；加载器负责 Top-N | 调用栈、业务合理性、批处理机会 |
| SYSCALL_SLOW | SYSCALL_BLOCKING | 完成样本数与平均耗时超过阈值 | I/O/网络/调度关联；不能据慢调用直接断言磁盘故障 |
| CPU_HOG | CPU_BUSY | >80% 单核且连续达到 10 秒 | 线程与调用栈；区分计算循环和系统调用压力 |
| SCHED_DELAY | RUNQUEUE_CONTENTION | ≥20 样本，真实超阈值样本数 >floor(N/100) | 配额、亲和性、优先级及竞争进程；不能直接断言宿主机 CPU 饱和 |

旧慢调用记录未携带最小样本配置时按已文档化的默认 20 检查；使用非默认配置的旧记录可能标为证据不足，不能据此判断加载器错误。完整 off-CPU 仍按完成窗口归属。

## 接入和输出

`analysis/collector.py` 默认在原报告之外追加 `root_cause_analysis`；原字段保持兼容。原 `confidence=1.0` 仍仅表示加载器发出规则命中，追加 `confidence_scope` 明确其并非根因概率。每个异常保留自己的 window，避免混用整个文件的总窗口。

根因记录包括机制、证据覆盖分、检查结果、证据引用、同进程同窗口的关联信号和下一步取证建议。引用绑定原始 JSONL 行号与该行内容（不含行尾 CR/LF）的 SHA-256。源 JSONL 必须留存，不能只留报告。覆盖分是五项确定性检查的通过比例，非校准概率，不能作为根因 Top-1 准确率。

```bash
python3 report/compare_syscall_cpu.py --input output/stage2/cpu.jsonl --no-llm --output output/cpu-root-report.json
python3 report/compare_syscall_cpu.py --input output/stage2/cpu.jsonl --export-context output/ai-context.json --output output/cpu-local.json
python3 report/compare_syscall_cpu.py --input output/stage2/cpu.jsonl --llm-response output/model-response.json --output output/compared.json
```

默认不访问模型。`--llm` 才向配置的 Chat Completions 兼容服务发送裁剪后的数值证据：

```bash
export OSMEDIC_LLM_URL='https://你的服务地址/v1/chat/completions'
export OSMEDIC_LLM_MODEL='你的模型名'
# OSMEDIC_LLM_API_KEY 由使用者在本机安全配置，不入库、不放命令行参数。
python3 report/compare_syscall_cpu.py --input output/stage2/cpu.jsonl --llm --output output/compared.json
```

仅允许 HTTPS，回环本地服务可用 HTTP。不跟随 HTTP 重定向，不输出供应商错误正文或密钥；超时 30 秒，响应限制 1 MB，上下文最多 64 条受支持诊断，超限需缩短输入窗口。上下文不包含 comm、任意原始文本或文件路径。

模型响应协议：

```json
{"analyses":[{"anomaly_id":"使用上下文中的原值","hypothesis_id":"CPU_BUSY","support_refs":["使用上下文中的证据引用"],"explanation":"说明机制、依据和不确定性"}]}
```

对照方式：相同机制记 agreement；同进程同窗口另有已成立机制时记 complementary_mechanism；无对应数值支持记 unsupported_conflict。未知引用、其他进程/窗口引用、未知机制、重复对象均拒绝。模型自报 confidence 不参与选择；原有受支持结论保留，补充机制单列，冲突标为待复核。有效引用不能证明任意自然语言解释正确，模型解释仍明确标为 unverified。

模型故障或引用拒绝时，仍输出本地报告，`model_comparison.status=unavailable_or_rejected`，退出码 2；输入错误为 1，正常为 0。离线导入明确标注来源未验证，测试夹具不计为真实模型结果。目前尚未配置服务，没有模型准确率、真实规则/模型一致率或融合收益结论。

## 参考项目与指标边界

来源为用户提供的 [参考项目](https://gitlink.org.cn/IlAAAzZZSM/jyedxtycgcygydwgj) 下载包，原包复制到工作区 `references/jyedxtycgcygydwgj-master.zip`，在 OS Git 仓库之外。只提取说明文档及选定负载，没有展开约 12.7 GiB 的全部内容。网页当前未能通过检索工具读取，以下判断依据本地原包，而非在线最新版。

本地 `tests/FINAL_TEST_SUMMARY.md` 说明：16 种异常有通过展示样例，但样例经过通过状态筛选，不能推算整体准确率；独立根因 Top-1 尚无充分依据。其历史性能表 CPU 吞吐变化 -0.69%、Syscall -56.31%，来自不同版本和 AUTO 配置，不是统一优秀门槛，也不与我方逐调用统计配置等价。

采用其测试思路：独立真值、正负例、目标 PID、原始证据、失败项保留、性能 OFF/ON 对照。保留我方原有阈值和失败记录；不为靠近参考数字而事后改线。

经用户授权，`tests/compare-reference-workloads.py` 可直接编译参考包的两个外部测试负载：CPU 固定计算单元、syscall 强制 getpid；仅复用负载、不编译其探针或分析器。源码留在独立参考目录，执行前核对固定 SHA-256（脚本内登记），保留来源和实测真值。CPU 原负载要求 4–32 个可用 CPU；每段 30 秒，预热 2 秒。一对用于兼容和探索，不判正式性能达标；新负载结果不能与旧 fstatat 微基准直接计算优化收益。

## 验证方法与待补项

- 原版冻结为 `41b8051`，独立部署到 `/home/mao/osmedic-baseline-20261125`，已完成修改前 smoke。
- `python3 -m unittest discover -s tests -p 'test_*.py'` 检查规则边界、同目标同窗口隔离、伪造引用、无模型默认模式、离线协议及故障降级；夹具仅证明协议行为。
- 新版 root 验证入口 `sudo bash tests/run-framework-root-check.sh`：原场景闭环、新报告回放、参考负载各一对。模型尚未选定时无需服务密钥。
- 后续冻结真实根因标签，独立评估规则、模型、融合三组 Top-1/Top-k、拒答率、误归因率、时延与费用。已知注入类型命中不等于最终根因正确；不能用同一规则生成标签再评估自身。

本轮实现与测试由 Codex 辅助完成；两个场景继续使用项目自有代码，参考来源和复用范围如上。
