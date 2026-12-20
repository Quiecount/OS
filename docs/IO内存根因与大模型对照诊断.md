# IO、内存/OOM：系统根因候选与大模型对照诊断

本轮按用户要求提前推进开发计划阶段3/4的两场景子集，未宣称五场景统一引擎或LLM验收全部完成。
原有探针、加载器和 collector 接口保持原样；新增入口消费当前加载器 JSONL。

## 现有诊断

- IO_JITTER：同一进程实例、设备的写请求至少20个完成样本，实际P99超过配置基线5倍；默认基线1ms。
  输出延迟、IOPS、字节数、在途峰值、错误数。读IO暂不触发该规则。
- MEM_PRESSURE：进程用户态缺页率超过配置基线5倍，默认基线1000次/秒；RSS增速和大块mmap提供辅助证据。
- OOM_KILL：内核 mark_victim 提供被选中PID。仅能证明选中victim，不能据此确定内存泄漏或cgroup限额不足。

## 本轮新增链路

`当前加载器 JSONL → analysis/io_memory_rca.py → report/compare.py → 系统/模型/最终结果`

系统分析保留七字段 system_report，另加 findings：匹配同进程开始时间、PID、时间窗及设备/写操作。
候选代码包括 IO_LATENCY_UNEXPLAINED、IO_ERROR_OBSERVED、IO_QUEUE_PRESSURE、
PAGE_FAULT_ACTIVITY、WORKING_SET_GROWTH、OOM_CAUSE_UNDETERMINED。
在途峰值≥8仅是排查启发值；缺页+mmap+有效RSS增长仅说明工作集增长线索，不能判定泄漏。
采集丢失使阈值分析标记 insufficient_data；OOM直接证据仍保留，但耗尽原因未知。

模型仅接收本异常的结构化观测及证据ID，不接收系统候选代码/解释，以减少直接复述。
输出限定为逐异常类型、候选代码、证据ID及解释。未知异常、跨场景代码、重复条目、虚构证据均拒绝。
文本解释仅是模型建议，字段校验不能证明其语义真实，因此明确 narrative_verified=false。

最终比较逐异常输出 agreement_on_code / disagreement / not_compared：
代码相同只表示候选分类一致；代码不同标记 needs_review，保留两边原文，最终仍保留系统可追溯候选。
模型不会新增或抹除已观测异常，不覆盖证据不足状态，不自动执行其建议。
API故障、响应非法、缺配置时降级为系统结果；无异常不调用API。

## 使用

```bash
python3 -m report.compare --input output/io.jsonl --no-llm
python3 -m report.compare --input output/mem.jsonl --no-llm
```

启用模型前在本机配置环境变量（不要把真实密钥写进版本管理或聊天）：

```bash
export OSMEDIC_LLM_BASE_URL='https://服务商域名/v1'
export OSMEDIC_LLM_MODEL='服务商模型名'
# 在终端安全设置 OSMEDIC_LLM_API_KEY
python3 -m report.compare --input output/io.jsonl
```

接口使用 HTTPS POST `<BASE_URL>/chat/completions`，Bearer认证，messages/model参数；
要求服务支持该兼容协议且返回 choices[0].message.content 内的纯JSON。
最多16个异常、64KiB上下文，每次30秒超时，不自动重试；超预算明确降级，不静默截断证据。
不将正常态或全机进程清单发送给模型。供应商尚未确定，未进行真实计费API联调。

输入不能直接使用旧项目 module/data 原始数据；其样本仍按既有核验清单做外部适配准备。
当前正常负载基线尚未校准，设备利用率、限流、回收压力、cgroup限额和长时内存增长证据仍缺失。
本轮新增的是有边界的根因候选与复核链路，不是完整因果根因证明系统。

## 验证

`python3 -m unittest discover -s tests -p 'test_io_memory_rca.py' -v`：6项离线测试通过，
覆盖对象/PID复用隔离、无LLM不请求、API失败降级、受控HTTP返回、分歧、虚构证据拒绝和内存/OOM边界。
HTTP响应使用模拟服务对象，不冒充真实模型联调或90%一致率验收。
完整报告在 findings、llm_analysis、final_diagnosis 中分别保留三路结果。
