# 太卡了先生 · 构建脚本
# 用法（在 openEuler 虚拟机、仓库根目录下）：
#   make                     编译全部探针 + 加载器（execsnoop/syscall_hotspot/cpu_hog/io_latency/
#                            mem_pressure/lock_contention/net_latency）+ 故障注入工具
#   sudo ./build/execsnoop        运行探针①（表格输出）
#   sudo ./build/lock_contention  运行场景5 加载器（JSONL 输出，--help 见接口契约 §2.5）
#   make clean               清理产物与自动生成的 vmlinux.h

BUILD  := build
CLANG  ?= clang
CC     ?= gcc
CFLAGS ?= -O2 -g -Wall
BPFTOOL ?= bpftool

# 自动发现 src/probes/ 下全部探针源码，一一编译成 BPF 目标
CORE_PROBES := execsnoop syscall_hotspot cpu_hog lock_contention net_latency io_latency mem_pressure
BPF_OBJS := $(addprefix $(BUILD)/,$(addsuffix .bpf.o,$(CORE_PROBES)))

# 故障注入用 C 程序（纯用户态）
# lock_bomb：原名 lock_contention，让位给场景5 加载器 build/lock_contention（见开发指南_场景5 §3.3）
FAULT_BINS := $(BUILD)/syscall_bomb $(BUILD)/lock_bomb

# 量化测试用 C 程序（tests/run_quant.sh 一键序列的组成部分）
# futex_calib：确定性 timeout-futex 校准源（计数/延迟/P99 真值）
# futex_bomb：FUTEX_WAKE 洪泛微基准（极限吞吐损失）
TEST_BINS := $(BUILD)/futex_calib $(BUILD)/futex_bomb $(BUILD)/net_connect

.PHONY: all clean

all: $(BPF_OBJS) $(BUILD)/execsnoop $(BUILD)/syscall_hotspot $(BUILD)/cpu_hog $(BUILD)/lock_contention $(BUILD)/net_latency $(BUILD)/io_latency $(BUILD)/mem_pressure $(FAULT_BINS) $(TEST_BINS)

# 从当前内核 BTF 自动生成内核类型头（只在缺失时执行；git 不跟踪）
src/vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $@

# eBPF 探针：clang 交叉编译到 BPF 目标（产物是字节码，不是本机机器码）
# -Isrc/common：场景1/2 探针 include osmedic.h（map 布局头，见 src/common/）
$(BUILD)/%.bpf.o: src/probes/%.bpf.c src/events.h src/vmlinux.h
	@mkdir -p $(BUILD)
	$(CLANG) -O2 -g -target bpf -Isrc -Isrc/common -c $< -o $@

# 探针① 的用户态加载器（其余场景加载器按此模板在阶段 2 补齐）
$(BUILD)/execsnoop.o: src/loader/execsnoop.c src/events.h src/loader/json_output.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Isrc -c $< -o $@

$(BUILD)/execsnoop: $(BUILD)/execsnoop.o $(BUILD)/execsnoop.bpf.o
	$(CC) $< -o $@ -lbpf -lelf -lz

# 场景5 的用户态加载器（其余场景加载器按此模板补齐）
$(BUILD)/lock_contention.o: src/loader/lock_contention.c src/events.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Isrc -c $< -o $@

$(BUILD)/lock_contention: $(BUILD)/lock_contention.o $(BUILD)/lock_contention.bpf.o
	$(CC) $< -o $@ -lbpf -lelf -lz

# 场景6 的用户态加载器（网络服务延迟，见 docs/过程性文档/开发指南_场景6_网络服务延迟.md）
$(BUILD)/net_latency.o: src/loader/net_latency.c src/events.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Isrc -c $< -o $@

$(BUILD)/net_latency: $(BUILD)/net_latency.o $(BUILD)/net_latency.bpf.o
	$(CC) $< -o $@ -lbpf -lelf -lz

# 场景3 的用户态加载器（块层配对 + AIO 取回等待，见 docs/过程性文档/开发指南_场景3_IO延迟.md）
$(BUILD)/io_latency.o: src/loader/io_latency.c src/events.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Isrc -c $< -o $@

$(BUILD)/io_latency: $(BUILD)/io_latency.o $(BUILD)/io_latency.bpf.o
	$(CC) $< -o $@ -lbpf -lelf -lz

# 场景1/2 的用户态加载器（移植自 dev/mao 82fee6d；骨架头由 bpftool 自动生成）
$(BUILD)/%.skel.h: $(BUILD)/%.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

$(BUILD)/syscall_hotspot $(BUILD)/cpu_hog: $(BUILD)/%: src/loader/%.c $(BUILD)/%.skel.h \
	src/common/osmedic.h src/common/monitor_util.h src/common/proc_cpu.h \
	src/common/latency_hist.h src/common/window_merge.h src/common/cpu_rules.h \
	src/common/runq_sparse.h src/common/extended_rules.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -I$(BUILD) -Isrc -Isrc/common $< -o $@ -lbpf -lelf -lz -lm

# 场景4 的用户态加载器（内存压力/OOM，见 docs/过程性文档/接口契约.md §2.3.1）
$(BUILD)/mem_pressure.o: src/loader/mem_pressure.c src/events.h
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -Isrc -c $< -o $@

$(BUILD)/mem_pressure: $(BUILD)/mem_pressure.o $(BUILD)/mem_pressure.bpf.o
	$(CC) $< -o $@ -lbpf -lelf -lz

# 故障注入工具
$(BUILD)/syscall_bomb: faults/syscall_bomb.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall $< -o $@

$(BUILD)/lock_bomb: faults/lock_bomb.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -pthread $< -o $@

# 量化测试工具
$(BUILD)/futex_calib: tests/futex_calib.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall -pthread $< -o $@

$(BUILD)/futex_bomb: tests/futex_bomb.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall $< -o $@

# 场景6 测试客户端（阻塞 connect 循环；Python 非阻塞 connect 测不到建连延迟，见文件头注释）
$(BUILD)/net_connect: tests/net_connect.c
	@mkdir -p $(BUILD)
	$(CC) -O2 -Wall $< -o $@

.PHONY: check fault-tools check-verifier check-stage1
check: all quality-unit

fault-tools: $(FAULT_BINS)

$(BUILD):
	mkdir -p $@

.PHONY: quality-tools quality-unit
quality-tools: check $(BUILD)/syscall_bomb $(BUILD)/quality-workload $(BUILD)/quality-reference

quality-unit: $(BUILD)/test-window-merge $(BUILD)/test-latency-hist $(BUILD)/test-cpu-rules $(BUILD)/test-runq-sparse $(BUILD)/test-extended-rules
	./$(BUILD)/test-window-merge
	./$(BUILD)/test-latency-hist
	./$(BUILD)/test-cpu-rules
	./$(BUILD)/test-runq-sparse
	./$(BUILD)/test-extended-rules

$(BUILD)/test-extended-rules: tests/test-extended-rules.c src/common/extended_rules.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wextra -Werror -Isrc/common $< -o $@

$(BUILD)/test-runq-sparse: tests/test-runq-sparse.c src/common/runq_sparse.h src/common/cpu_rules.h src/common/osmedic.h src/common/latency_hist.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wextra -Werror -Isrc/common $< -o $@

$(BUILD)/test-cpu-rules: tests/test-cpu-rules.c src/common/cpu_rules.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wextra -Werror -Isrc/common $< -o $@

$(BUILD)/test-window-merge: tests/test-window-merge.c src/common/window_merge.h src/common/osmedic.h src/common/latency_hist.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wextra -Werror -Isrc/common $< -o $@

$(BUILD)/test-latency-hist: tests/test-latency-hist.c src/common/latency_hist.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -Wextra -Werror -Isrc/common $< -o $@

$(BUILD)/quality-workload: tests/quality-workload.c | $(BUILD)
	$(CC) $(CFLAGS) -Wextra -Werror -pthread $< -o $@

$(BUILD)/quality-reference: tests/quality-reference.c $(BUILD)/quality_reference.skel.h
	$(CC) $(CFLAGS) -Wextra -Werror -I$(BUILD) $< -o $@ -lbpf -lelf -lz

$(BUILD)/verifier_lab: src/loader/verifier_lab.c
	@mkdir -p $(BUILD)
	$(CC) $(CPPFLAGS) $(CFLAGS)  $< $(LDFLAGS) -o $@ -lbpf -lelf -lz

check-verifier: $(BUILD)/verifier_lab
	PYTHONDONTWRITEBYTECODE=1 python3 tests/verifier_lab.py

check-stage1:
	PYTHONDONTWRITEBYTECODE=1 python3 tests/stage1_acceptance.py

clean:
	rm -rf $(BUILD) src/vmlinux.h
