"use strict";

const sceneInfo = {
  syscall: { name: "系统调用", code: "SYS", caption: "高频调用与耗时异常", label: "调用频率", unit: "次/s", divisor: 1 },
  cpu: { name: "CPU 与调度", code: "CPU", caption: "持续高占用与运行队列等待", label: "调度延迟 P99", unit: "µs", divisor: 1 },
  io: { name: "I/O 延迟", code: "I/O", caption: "块层排队、服务与 AIO 取回等待", label: "I/O 延迟", unit: "ms", divisor: 1000000 },
  mem: { name: "内存与 OOM", code: "MEM", caption: "持续高缺页、工作集与 OOM 事件", label: "缺页频率", unit: "次/s", divisor: 1 },
  lock: { name: "锁竞争", code: "LOCK", caption: "futex 并发等待、离 CPU 时间与调用栈", label: "锁等待", unit: "ms", divisor: 1000000 },
};
sceneInfo.net = { name: "网络服务延迟", code: "NET", caption: "UDP 查询响应与 TCP 建连耗时", label: "网络服务耗时", unit: "ms", divisor: 1000000 };
const types = {
  SYSCALL_HOTSPOT: "系统调用热点",
  SYSCALL_SLOW: "慢系统调用",
  SYSCALL_ERROR_STORM: "系统调用错误风暴",
  CPU_HOG: "CPU 持续高占用",
  SCHED_DELAY: "调度延迟",
  IO_JITTER: "块层 I/O 抖动",
  AIO_COMPLETION_WAIT: "AIO 完成后取回等待",
  MEM_PRESSURE: "持续高缺页",
  OOM_KILL: "OOM 受害进程",
  LOCK_CONTENTION: "锁竞争",
  NET_LATENCY: "网络服务延迟",
  CPU_THREAD_CONTENTION: "CPU 线程竞争",
};
const statuses = { idle: "等待采集", running: "采集中", stopping: "正在结束采集", analyzing: "规则引擎正在生成报告", complete: "采集已结束", failed: "采集失败" };
const severities = { high: "高", medium: "中", warning: "提示", low: "低" };
const severityOrder = { high: 3, medium: 2, warning: 1, low: 0 };
const severityColors = { high: "#9b3e20", medium: "#bd5e36", warning: "#b7892b", low: "#587166" };
const sceneColors = { syscall: "#435fb7", cpu: "#9b3e20", io: "#287653", mem: "#b7892b", lock: "#7a4b9e", net: "#2a7f62" };
/* 判定规则触发逻辑说明（与 analysis/rules/*.conf 注释、开发指南对齐；自 web 观测台并入） */
const sceneProse = {
  syscall: "双层判定：C 检测器 1s 窗初筛（频率 ≥1000/s 且 ≥基线×10 且进入 Top-N；单次均值 >10ms 且 ≥20 样本，排除预期等待调用；每窗 ≥50 次且错误占比 ≥30%，排除内核重启码），引擎 10s 窗裁决持续性。",
  cpu: "双层判定：C 检测器 1s 窗初筛（单核 >80% 持续 10s，/proc 差值口径；runqlat P99 > 基线×5 且 ≥20 样本，稀疏进程跨窗累积；线程竞争 = futex+切换速率合取），引擎 10s 窗裁决连续性。",
  io: "平均量阈值（规模无关）+ 尾延迟占比双口径：下发→完成均值、入队→下发均值独立判定；超阈样本占比抓重尾分布的尾延迟（平均值抓不住）；小样本不判定，防误报。",
  mem: "双层判定：C 检测器 1s 窗初筛（缺页率 > 基线×5，默认阈值 5000 次/s），引擎 10s 窗裁决持续性；OOM_KILL 为点事件，不受持续性过滤。已知缺口：回收压力（vmscan/kswapd）未观测。",
  lock: "合取触发 + 排除器：并发等待线程数与累计等待同时超阈才触发；排除周期性睡眠（timeout 占比）与调度延迟主导（off-CPU 一致率）；waiter_count 机器无关，判定权重最高。",
  net: "平均延迟阈值（规模无关，环回标定）：请求-响应平均延迟超阈且样本数足够，连续多窗触发；不用总量阈值（会随请求数线性膨胀导致高频基线误报）。",
};
const ruleLabels = {
  window_seconds: "判定窗口（秒）",
  consecutive_windows: "持续窗口数（连续触发才裁决）",
  waiter_count: "并发等待线程数下限",
  wait_total_ms: "累计等待阈值（ms）",
  timeout_ratio_max: "timeout 占比上限（排除周期性睡眠）",
  offcpu_wait_ratio_min: "off-CPU 一致率下限（排除调度延迟主导）",
  stack_valid_ratio_min: "栈有效率下限",
  io_min_samples: "最小完成样本数",
  service_avg_ms: "服务段均值阈值（ms）",
  queue_avg_ms: "排队段均值阈值（ms）",
  queue_min_samples: "排队最小配对样本数",
  aio_min_samples: "AIO 最小样本数",
  aio_reap_avg_ms: "AIO 取回均值阈值（ms）",
  over_ratio: "超阈样本占比阈值（尾延迟口径）",
  request_count: "最小请求数",
  latency_avg_ms: "平均延迟阈值（ms）",
};
const fields = {
  samples: "采样数", p99_ns: "P99", queue_p99_ns: "排队 P99", mean_ns: "平均时延",
  over_threshold_samples: "超阈值样本", threshold_ns: "阈值", top_pid: "主要进程 PID",
  rate_per_sec: "调用频率", faults_per_sec: "每秒缺页", fault_rate_per_sec: "每秒缺页",
  device: "设备", cpu_percent: "单核占用", oom_scope: "OOM 范围", victim_pid: "受害 PID",
  waiters: "等待者", uaddr: "锁地址", daddr: "目的地址", dport: "目的端口",
  request_count: "请求数", op: "操作类型", latency_avg_ns: "平均延迟", latency_ns_total: "累计延迟", sustained_windows: "连续窗口数",
};
const byId = (id) => document.getElementById(id);
const number = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 3 });
const time = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
let state = { status: "idle", scenes: {}, incidents: [], events: 0 };
let scope = "all";
let view = "overview";
let selectedId;
let rcSelected;
let rpSelected;
let rulesCache = null;
let historyCache = { key: "", sessions: null };
let incidentSignature;
let detailSignature;
let diagnosisSignature;
let actionError = "";
let submitting = false;
let statusRequest = 0;
let online = false;

function el(tag, text, cssClass) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cssClass) node.className = cssClass;
  return node;
}

function clock(value) {
  const date = new Date(value);
  return value && !isNaN(date) ? time.format(date) : "—";
}

function asText(value) {
  return typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "—");
}

function selectScope(key) {
  scope = key;
  view = "overview";
  if (key !== "all") {
    if (!isActive()) byId("capture-scene").value = key;
  } else if (!isActive()) {
    byId("capture-scene").value = "all";
  }
  selectedId = undefined;
  render();
}

function selectView(next) {
  view = next;
  render();
}

function initControls() {
  const makeOption = (key, text) => new Option(text, key);
  const capture = byId("capture-scene");
  capture.add(makeOption("all", "全部场景"));
  const entries = Object.entries(sceneInfo);
  for (const [key, { name }] of entries) {
    capture.add(makeOption(key, name));
  }

  for (const [key, { name, code }] of [["all", { name: "诊断总览", code: "ALL" }], ...entries]) {
    const item = el("button", undefined, "nav-item");
    item.type = "button";
    item.dataset.scene = key;
    item.append(el("span", code, "nav-code"), el("span", name));
    item.addEventListener("click", () => selectScope(key));
    byId("scene-nav").append(item);
  }
  for (const [key, label, code] of [["alerts", "告警总表", "ALT"], ["rootcause", "根因分析", "RCA"], ["report", "诊断报告", "RPT"], ["ai", "AI 诊断报告", "LLM"]]) {
    const item = el("button", undefined, "nav-item");
    item.type = "button";
    item.dataset.view = key;
    item.append(el("span", code, "nav-code"), el("span", label));
    item.addEventListener("click", () => selectView(key));
    byId("analysis-nav").append(item);
  }
  for (const [key, { name }] of entries) {
    const card = el("button", undefined, "scene-card");
    card.type = "button";
    card.dataset.scene = key;
    card.append(el("strong", name), el("span", "—", "card-value"), el("span", "等待记录", "card-label"));
    card.addEventListener("click", () => selectScope(key));
    byId("scene-cards").append(card);
  }
}

function isActive() {
  return ["running", "stopping", "analyzing"].includes(state.status);
}

const viewTitles = {
  alerts: ["告警总表", "全部告警按严重度排序 · 点击行进入根因分析"],
  rootcause: ["根因分析", "根因 · 证据链 · 已排除项 · 诚实边界"],
  report: ["诊断报告", "契约 §四 七字段完整呈现 · 数据质量"],
  ai: ["AI 诊断报告", "会话级 LLM 会诊 · 三态复核 · 规则结论永不被覆盖"],
};

function render() {
  for (const key of ["overview", "alerts", "rootcause", "report", "ai"]) {
    byId("view-" + key).hidden = view !== key;
  }
  if (view === "overview") {
    byId("page-title").textContent = scope === "all" ? "系统诊断总览" : sceneInfo[scope].name;
    byId("page-caption").textContent = scope === "all" ? "查看六个核心场景的异常、指标与根因证据" : sceneInfo[scope].caption;
  } else {
    byId("page-title").textContent = viewTitles[view][0];
    byId("page-caption").textContent = viewTitles[view][1];
  }
  for (const button of byId("scene-nav").children) {
    if (view === "overview" && button.dataset.scene === scope) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  for (const button of byId("analysis-nav").children) {
    if (button.dataset.view === view) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  byId("connection").dataset.error = String(!online);
  byId("connection-text").textContent = online ? "虚拟机已连接" : "等待连接";
  const error = actionError || state.error;
  byId("error").textContent = error || "";
  byId("error").hidden = !error;
  if (view !== "overview") {
    if (view === "alerts") renderAlerts();
    else if (view === "rootcause") renderRootcause();
    else if (view === "report") renderReport();
    else renderDiagnosis();
    return;
  }
  let totalAlerts = 0;
  for (const card of byId("scene-cards").children) {
    const key = card.dataset.scene;
    const data = state.scenes[key];
    card.hidden = scope !== "all" && key !== scope;
    card.setAttribute("aria-pressed", String(key === scope));
    card.dataset.incomplete = String(Boolean(data?.incomplete));
    card.querySelector(".card-value").textContent = data?.events ? number.format(data.events) : "—";
    const label = card.querySelector(".card-label");
    label.textContent = data?.events ? (data.incomplete ? "采集不完整" : number.format(data.alerts) + " 条告警") : "等待记录";
    label.classList.toggle("has-alert", Boolean(data?.incomplete || data?.alerts));
    totalAlerts += data?.alerts || 0;
  }
  byId("scene-cards").dataset.single = String(scope !== "all");
  byId("total").textContent = number.format(state.events) + " 条事件 · " + number.format(totalAlerts) + " 条告警";
  const captureStatus = state.mode === "replay" ? "历史回放已载入" : statuses[state.status];
  const statusText = submitting ? "正在处理" : captureStatus;
  if (byId("capture-status").textContent !== statusText) byId("capture-status").textContent = statusText;
  const context = state.mode === "replay" ? "JSONL 回放" : "实机采集";
  const scopeLabel = state.scene === "all" ? "全部场景" : sceneInfo[state.scene]?.name;
  const baseline = state.mode === "live" && state.baseline_active ? " · 使用已保存基线" : "";
  const issues = state.read_errors ? " · " + state.read_errors + " 行解析失败" : "";
  byId("session-note").textContent = state.started_at ? context + " · " + scopeLabel + baseline + issues
    : "选择场景与时长，或导入已有采集记录";
  const diagnosing = state.diagnosis_status === "running";
  byId("start").disabled = !online || submitting || isActive() || diagnosing;
  byId("stop").disabled = !online || submitting || state.status !== "running";
  byId("replay").disabled = !online || submitting || isActive() || diagnosing;
  byId("capture-scene").disabled = isActive();
  byId("capture-duration").disabled = isActive();
  byId("export").hidden = !state.download_ready;
  byId("export-report").hidden = !state.report_ready;
  renderDiagnosis();
  renderDistribution();
  renderSceneExtras();
  renderChart();
  renderIncidents(scope === "all" ? totalAlerts : (state.scenes[scope]?.alerts || 0));
}

function renderDiagnosis() {
  const status = state.diagnosis_status || "idle";
  const signature = state.session + "/" + state.diagnosis_revision + "/" + status;
  const button = byId("generate-diagnosis");
  const overviewButton = byId("generate-diagnosis-overview");
  byId("ai-hint").hidden = Boolean(state.report_ready);
  overviewButton.hidden = !state.report_ready;
  overviewButton.disabled = !online || submitting || status === "running";
  overviewButton.textContent = status === "complete" ? "重新生成诊断报告" : "生成诊断报告";
  button.disabled = !online || submitting || status === "running" || !state.report_ready;
  button.textContent = status === "complete" ? "重新生成" : "生成诊断报告";
  if (diagnosisSignature === signature) return;
  diagnosisSignature = signature;
  byId("diagnosis-document").hidden = true;
  byId("diagnosis-document").textContent = "";
  byId("download-diagnosis").hidden = true;
  const messages = {
    idle: "汇总本次会话的根因、证据和排查建议。已配置模型时会发起复核。",
    running: "正在生成本次会话的诊断报告…",
    complete: "正在读取报告…",
    failed: "报告生成失败，可以重试。",
  };
  byId("diagnosis-status").textContent = messages[status];
  if (status === "complete") loadDiagnosis(signature);
}

async function loadDiagnosis(signature) {
  try {
    const response = await fetch("/api/diagnosis");
    if (!response.ok) throw new Error();
    const report = await response.json();
    if (diagnosisSignature !== signature || state.session !== report.session) return;
    byId("diagnosis-status").textContent =
      "规则告警 " + number.format(report.total) + " 条 · 模型已复核 " +
      number.format(report.reviewed) + " 条 · 待复核分歧 " + number.format(report.conflicts) + " 条";
    byId("diagnosis-document").textContent = report.text;
    byId("diagnosis-document").hidden = false;
    byId("download-diagnosis").hidden = false;
  } catch {
    if (diagnosisSignature === signature) {
      byId("diagnosis-status").textContent = "暂时无法读取诊断报告，刷新页面后重试。";
    }
  }
}

function initCharts() {
  const grid = byId("charts-grid");
  for (const [key, config] of Object.entries(sceneInfo)) {
    const panel = el("section", undefined, "panel chart-panel");
    panel.id = "chart-panel-" + key;
    panel.dataset.scene = key;
    const heading = el("div", undefined, "section-heading panel-inset");
    const headingText = el("div");
    headingText.append(el("h2", config.name));
    const note = el("p", undefined);
    note.id = "chart-note-" + key;
    headingText.append(note);
    heading.append(headingText);
    const wrap = el("div", undefined, "chart-wrap");
    const canvas = el("canvas");
    canvas.id = "chart-" + key;
    canvas.setAttribute("role", "img");
    const empty = el("p", "等待采集记录。", "chart-empty");
    empty.id = "chart-empty-" + key;
    wrap.append(canvas, empty);
    const legend = el("div", undefined, "legend panel-inset");
    legend.id = "legend-" + key;
    panel.append(heading, wrap, legend);
    grid.append(panel);
  }
}

function renderChart() {
  const grid = byId("charts-grid");
  const single = scope !== "all";
  grid.dataset.single = String(single);
  byId("charts-hint").textContent = single ? "窗口内最大值" : "六场景分窗曲线 · 窗口内最大值";
  for (const scene of Object.keys(sceneInfo)) {
    const panel = byId("chart-panel-" + scene);
    if (!panel) continue;
    panel.hidden = single && scene !== scope;
    if (!panel.hidden) drawSceneChart(scene);
  }
}

function drawSceneChart(scene) {
  const canvas = byId("chart-" + scene);
  if (!canvas) return;
  const data = state.scenes[scene]?.timeline || [];
  const config = sceneInfo[scene];
  const definitions = scene === "io" ? [
    ["service", "下发到完成", "#287653"],
    ["queue", "入队到下发", "#bd5e36"],
    ["aio", "AIO 取回等待", "#435fb7"],
  ] : scene === "net" ? [
    ["udp", "UDP 查询", "#435fb7"], ["tcp", "TCP 建连", "#287653"],
  ] : [["primary", config.label, "#287653"]];
  const series = definitions.filter(([key]) => data.some((item) => Number.isFinite(item[key])));
  byId("chart-note-" + scene).textContent = config.label + " · " + config.unit + " · 窗口内最大值";
  byId("legend-" + scene).replaceChildren(...series.map(([key, label]) => {
    const item = el("span");
    item.dataset.series = key;
    item.append(el("i"), document.createTextNode(label));
    return item;
  }));
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  byId("chart-empty-" + scene).hidden = Boolean(series.length);
  if (!series.length) return;
  const plot = { left: 52, top: 12, right: width - 15, bottom: height - 23 };
  const max = Math.max(...data.flatMap((row) => series.map(([key]) => (row[key] || 0) / config.divisor)), 0.001);
  const y = (value) => plot.bottom - (value / max) * (plot.bottom - plot.top);
  const x = (i) => data.length === 1 ? (plot.left + plot.right) / 2
    : plot.left + i * (plot.right - plot.left) / (data.length - 1);
  ctx.font = "11px monospace";
  ctx.textAlign = "right";
  for (let n = 0; n <= 4; n += 1) {
    const value = max * n / 4;
    const py = y(value);
    ctx.fillStyle = "#587166";
    ctx.fillText(number.format(value), plot.left - 6, py + 4);
    ctx.strokeStyle = "#dce7df";
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(plot.left, py); ctx.lineTo(plot.right, py); ctx.stroke();
  }
  for (const [key, , color] of series) {
    ctx.strokeStyle = color;
    ctx.lineWidth = 2;
    ctx.beginPath();
    let connected = false;
    data.forEach((item, i) => {
      if (!Number.isFinite(item[key])) { connected = false; return; }
      const py = y(item[key] / config.divisor);
      if (connected) ctx.lineTo(x(i), py);
      else ctx.moveTo(x(i), py);
      connected = true;
    });
    ctx.stroke();
    ctx.fillStyle = color;
    data.forEach((item, i) => {
      if (!Number.isFinite(item[key])) return;
      ctx.beginPath(); ctx.arc(x(i), y(item[key] / config.divisor), 2, 0, Math.PI * 2); ctx.fill();
    });
  }
  ctx.fillStyle = "#587166";
  ctx.textAlign = "left";
  ctx.fillText(data[0].label || clock(data[0].time), plot.left, height - 5);
  if (data.length > 1) {
    ctx.textAlign = "right";
    ctx.fillText(data[data.length - 1].label || clock(data[data.length - 1].time), plot.right, height - 5);
  }
  const description = series.map(([key, name]) => {
    const last = data.filter((row) => Number.isFinite(row[key])).at(-1);
    return name + " " + number.format(last[key] / config.divisor) + " " + config.unit;
  }).join("，");
  canvas.setAttribute("aria-label", config.name + "最近窗口。" + description);
}

// 总览三件套（自 web 观测台并入）：严重度/场景环状图 + 最新告警
function donutBlock(segments) {
  const total = segments.reduce((sum, seg) => sum + seg.value, 0);
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  let arcs;
  if (!total) {
    arcs = `<circle r="${radius}" cx="70" cy="70" fill="none" stroke="#dce7df" stroke-width="18" stroke-dasharray="${circumference}" transform="rotate(-90 70 70)"/>`;
  } else {
    arcs = "";
    let offset = 0;
    for (const { value, color } of segments) {
      if (!value) continue;
      const length = circumference * value / total;
      arcs += `<circle r="${radius}" cx="70" cy="70" fill="none" stroke="${color}" stroke-width="18" stroke-dasharray="${length > 4 ? length - 1.5 : length} ${circumference}" stroke-dashoffset="${-offset}" transform="rotate(-90 70 70)"/>`;
      offset += length;
    }
  }
  const holder = el("div", undefined, "dist-flex");
  const chart = el("div", undefined, "dist-chart");
  chart.innerHTML = `<svg viewBox="0 0 140 140" class="dist-svg">${arcs}
    <text x="70" y="66" text-anchor="middle" class="dist-center">${total}</text>
    <text x="70" y="86" text-anchor="middle" class="dist-caption">条告警</text></svg>`;
  const legend = el("ul", undefined, "dist-legend");
  for (const { label, value, color } of segments) {
    const item = el("li");
    const swatch = el("i", undefined, "dist-swatch");
    swatch.style.background = value ? color : "#c9d6cc";
    item.append(swatch, document.createTextNode(label), el("span", String(value), "dist-count"));
    if (!value) item.classList.add("zero");
    legend.append(item);
  }
  holder.append(chart, legend);
  return holder;
}

function renderDistribution() {
  const show = scope === "all";
  byId("extras").hidden = !show;
  if (!show) return;
  const rows = state.incidents.map(({ row }) => row);
  byId("severity-dist").replaceChildren(donutBlock(
    Object.keys(severityColors).map((key) => ({
      label: severities[key] || key,
      value: rows.filter((row) => row.severity === key).length,
      color: severityColors[key],
    }))));
  byId("scene-dist").replaceChildren(donutBlock(
    Object.keys(sceneInfo).map((key) => ({
      label: sceneInfo[key].name,
      value: rows.filter((row) => row.scene === key).length,
      color: sceneColors[key],
    }))));
  const latest = [...state.incidents]
    .sort((a, b) => (severityOrder[b.row.severity] ?? -1) - (severityOrder[a.row.severity] ?? -1))
    .slice(0, 5);
  byId("latest-note").textContent = latest.length ? "按严重度取前 5 · 点击查看证据" : "";
  const list = byId("latest-list");
  list.replaceChildren(...latest.map(({ id, row }) => {
    const item = el("button", undefined, "latest-item");
    item.type = "button";
    item.dataset.id = id;
    const tag = el("span", severities[row.severity] || row.severity || "—", "latest-sev");
    tag.dataset.severity = row.severity || "";
    item.append(tag, el("strong", types[row.type] || row.type),
      el("small", (sceneInfo[row.scene]?.name || row.scene) + " · " + (row.comm || "—") + " / PID " + (row.pid ?? "—")));
    item.addEventListener("click", () => { selectedId = id; render(); });
    return item;
  }));
  if (!latest.length) list.append(el("p", "本次会话暂无告警。", "event-empty"));
}

/* ── 分析视图（自 web 观测台并入）：告警总表 / 根因分析 / 诊断报告 ── */
async function ensureRules() {
  if (rulesCache) return rulesCache;
  try {
    const response = await fetch("/api/rules");
    rulesCache = (await response.json()).rules || {};
  } catch {
    rulesCache = {};
  }
  return rulesCache;
}

async function ensureHistory() {
  const response = await fetch("/api/history");
  const data = await response.json();
  const sessions = data.sessions || [];
  const key = sessions.map(item => item.session).join("|");
  if (historyCache.sessions && key === historyCache.key) return historyCache;
  historyCache = { key, sessions };
  return historyCache;
}

function sortedIncidents() {
  return [...state.incidents].sort((a, b) =>
    (severityOrder[b.row.severity] ?? -1) - (severityOrder[a.row.severity] ?? -1));
}

function metricSummary(row) {
  return Object.entries(row.key_metrics || {})
    .filter(([, value]) => value === null || typeof value !== "object")
    .slice(0, 3)
    .map(([key, value]) => (fields[key] || key) + " " + asText(value))
    .join(" · ");
}

function renderAlerts() {
  const rows = sortedIncidents();
  const chips = byId("alert-chips");
  chips.replaceChildren(...["high", "medium", "warning", "low"].map(key => {
    const count = rows.filter(({ row }) => row.severity === key).length;
    const chip = el("span", (severities[key] || key) + " " + count, "stat-chip");
    chip.dataset.severity = key;
    chip.dataset.on = String(count > 0);
    return chip;
  }), el("span", "共 " + rows.length + " 条", "stat-chip"));
  const table = byId("alerts-table");
  const head = el("thead");
  const headRow = el("tr");
  for (const label of ["严重度", "场景", "类型", "进程", "PID", "置信度", "关键指标（前 3 项）"]) {
    headRow.append(el("th", label));
  }
  head.append(headRow);
  const body = el("tbody");
  for (const { id, row } of rows) {
    const tr = el("tr");
    tr.addEventListener("click", () => { rcSelected = id; view = "rootcause"; render(); });
    const severity = el("td", severities[row.severity] || row.severity || "—", "cell-sev");
    severity.dataset.severity = row.severity || "";
    tr.append(severity,
      el("td", sceneInfo[row.scene]?.name || row.scene || "—"),
      el("td", types[row.type] || row.type || "—"),
      el("td", row.comm || "—"),
      el("td", String(row.pid ?? "—")),
      el("td", typeof row.confidence === "number" ? Math.round(row.confidence * 100) + "%" : "—"),
      el("td", metricSummary(row) || "—"));
    body.append(tr);
  }
  table.replaceChildren(head, body);
  if (!rows.length) {
    const tr = el("tr");
    const td = el("td", "本次会话暂无告警。", "event-empty");
    td.colSpan = 7;
    tr.append(td);
    body.append(tr);
  }
}

function renderPicker(listId, countId, selected, onPick) {
  const incidents = state.incidents;
  const list = byId(listId);
  if (!selected || !incidents.some(item => item.id === selected)) selected = incidents[0]?.id;
  byId(countId).textContent = incidents.length ? incidents.length + " 条" : "";
  list.replaceChildren(...incidents.map(({ id, row }) => {
    const item = el("button", undefined, "incident");
    item.type = "button";
    item.dataset.id = id;
    item.setAttribute("aria-pressed", String(id === selected));
    const tag = el("span", severities[row.severity] || row.severity || "—", "latest-sev");
    tag.dataset.severity = row.severity || "";
    item.append(tag, el("strong", types[row.type] || row.type),
      el("small", (sceneInfo[row.scene]?.name || row.scene) + " · " + (row.comm || "—") + " / PID " + (row.pid ?? "—")));
    item.addEventListener("click", () => onPick(id));
    return item;
  }));
  if (!incidents.length) list.append(el("p", "本次会话暂无告警。", "event-empty"));
  return incidents.find(item => item.id === selected);
}

function analysisHead(target, incident) {
  const row = incident.row;
  const head = el("div", undefined, "analysis-head");
  head.append(el("h3", types[row.type] || row.type));
  const severity = el("span", "严重度 " + (severities[row.severity] || row.severity || "—"), "tag");
  severity.dataset.severity = row.severity || "";
  head.append(severity, el("span",
    "置信度 " + (typeof row.confidence === "number" ? Math.round(row.confidence * 100) + "%" : "—") +
    "（证据覆盖率，非正确概率）", "analysis-conf"));
  target.append(head);
  const cause = el("p", undefined, "detail-reason");
  cause.append(el("strong", "疑似根因："), document.createTextNode(asText(row.suspected_root_cause)));
  target.append(cause);
}

function renderRootcause() {
  const incident = renderPicker("rc-list", "rc-count", rcSelected, id => { rcSelected = id; renderRootcause(); });
  const target = byId("rc-detail");
  target.replaceChildren();
  if (!incident) {
    target.append(el("p", "选中告警后查看根因、证据链与已排除项。", "event-empty"));
    return;
  }
  rcSelected = incident.id;
  analysisHead(target, incident);
  appendList(target, "证据链（每条可核查）", incident.row.evidence_chain);
  appendList(target, "已排除的替代解释", incident.row.excluded_causes);
  if (Array.isArray(incident.row.missing_evidence) && incident.row.missing_evidence.length) {
    appendList(target, "尚缺的证据（诚实边界）", incident.row.missing_evidence);
  }
  target.append(el("p", "LLM 复核见总览页「辅助诊断报告」；规则引擎结论永不被模型覆盖。", "analysis-note"));
}

function renderReport() {
  const incident = renderPicker("rp-list", "rp-count", rpSelected, id => { rpSelected = id; renderReport(); });
  const target = byId("rp-detail");
  target.replaceChildren();
  if (!incident) {
    target.append(el("p", "选中告警后查看七字段诊断报告。", "event-empty"));
    return;
  }
  rpSelected = incident.id;
  const row = incident.row;
  analysisHead(target, incident);
  appendList(target, "证据链（每条可核查）", row.evidence_chain);
  appendList(target, "已排除的替代解释", row.excluded_causes);
  const measurements = Object.entries(row.key_metrics || {})
    .filter(([, value]) => value === null || typeof value !== "object");
  if (measurements.length) {
    const list = el("dl", undefined, "metric-list");
    for (const [key, value] of measurements) {
      const duration = typeof value === "number" && (key.endsWith("_ns") || key.includes("_ns_")) && !key.endsWith("ts_ns");
      const display = row.scene === "net" && key === "op"
        ? ({ 0: "TCP 建连", 1: "UDP 查询" })[value] || asText(value)
        : duration ? number.format(value / 1e6) + " ms" : asText(value);
      list.append(el("dt", fields[key] || key), el("dd", display));
    }
    target.append(el("h4", "关键指标"), list);
  }
  appendList(target, "处置建议", row.recommendation);
  if (Array.isArray(row.missing_evidence) && row.missing_evidence.length) {
    appendList(target, "尚缺的证据（诚实边界）", row.missing_evidence);
  }
  const quality = row.data_quality || {};
  target.append(el("p", "采集完整性：" + (quality.complete === false ? "存在缺口" : "完整") +
    (quality.ringbuf_dropped != null ? " · ringbuf 丢弃 " + quality.ringbuf_dropped : ""), "analysis-note"));
}

/* ── 场景页增强（自 web 观测台并入）：对比表 + 判定规则 + 历史诊断 ── */
function renderSceneExtras() {
  const section = byId("scene-extras");
  const show = scope !== "all";
  section.hidden = !show;
  if (!show) return;
  const incidents = state.incidents.filter(({ row }) => row.scene === scope);
  const compareBox = byId("compare-box");
  if (incidents.length > 1) {
    compareBox.hidden = false;
    const keys = [];
    for (const { row } of incidents) {
      for (const key of Object.keys(row.key_metrics || {})) {
        if (!keys.includes(key)) keys.push(key);
      }
    }
    const cols = keys.slice(0, 8);
    const head = el("thead");
    const headRow = el("tr");
    headRow.append(el("th", "进程"));
    for (const key of cols) headRow.append(el("th", fields[key] || key));
    head.append(headRow);
    const body = el("tbody");
    for (const incident of incidents) {
      const tr = el("tr");
      tr.addEventListener("click", () => { selectedId = incident.id; render(); });
      const proc = el("td");
      proc.append(el("strong", incident.row.comm || "—"),
        document.createTextNode("（" + (incident.row.pid ?? "?") + "）"));
      tr.append(proc);
      for (const key of cols) {
        const value = (incident.row.key_metrics || {})[key];
        const duration = typeof value === "number" && (key.endsWith("_ns") || key.includes("_ns_")) && !key.endsWith("ts_ns");
        tr.append(el("td", value === undefined || value === null ? "—" : duration ? number.format(value / 1e6) + " ms" : asText(value)));
      }
      body.append(tr);
    }
    byId("compare-table").replaceChildren(head, body);
  } else {
    compareBox.hidden = true;
  }
  renderRulesPanel(scope);
  renderHistoryPanel(scope);
}

function renderRulesPanel(scene) {
  const box = byId("rules-body");
  box.replaceChildren();
  const prose = el("p", undefined, "detail-reason");
  prose.append(el("strong", "触发逻辑："), document.createTextNode(sceneProse[scene] || ""));
  box.append(prose);
  byId("rules-hint").textContent = "analysis/rules/" + scene + ".conf";
  if (!rulesCache) {
    box.append(el("p", "规则包加载中…", "event-empty"));
    ensureRules().then(() => { if (view === "overview" && scope === scene) render(); });
    return;
  }
  const conf = rulesCache[scene] || {};
  const keys = Object.keys(conf);
  if (!keys.length) {
    box.append(el("p", "未读取到规则包文件。", "event-empty"));
    return;
  }
  const list = el("dl", undefined, "metric-list");
  for (const key of keys) list.append(el("dt", ruleLabels[key] || key), el("dd", asText(conf[key])));
  box.append(el("h4", "判定参数"), list);
  box.append(el("p", "置信度 = 证据覆盖率（加分制），与 severity 分离；报告给「疑似根因」，症状 ≠ 因果。", "analysis-note"));
}

function renderHistoryPanel(scene) {
  const box = byId("history-body");
  const dataKey = historyCache.key;
  if (historyCache.sessions) {
    box.replaceChildren();
    const hits = historyCache.sessions.filter(item => item.scenes[scene]);
    if (!hits.length) {
      box.append(el("p", "历史会话（" + historyCache.sessions.length + " 个）中该场景无异常记录。", "event-empty"));
    } else {
      for (const item of hits) {
        const info = item.scenes[scene];
        const button = el("button", undefined, "incident");
        button.type = "button";
        button.append(el("strong", item.session.replace("session-", "")),
          el("small", (item.mode === "replay" ? "回放" : "实采") + " · " + info.summary +
            (info.comm ? " · " + info.comm : "")));
        button.addEventListener("click", () => act("replay", { session: item.session }));
        box.append(button);
      }
      box.append(el("p", "点击载入该会话（以回放模式重现）。", "analysis-note"));
    }
  } else {
    box.replaceChildren(el("p", "历史会话加载中…", "event-empty"));
  }
  ensureHistory().then(cache => {
    if (cache.key !== dataKey && view === "overview" && scope === scene) render();
  });
}

function renderIncidents(totalAlerts) {
  const entries = state.incidents.filter(({ row }) => scope === "all" || row.scene === scope);
  const list = byId("event-list");
  byId("event-count").textContent = entries.length < totalAlerts ? "显示最近 " + entries.length + " 条" : entries.length + " 条";
  const selected = entries.find(({ id }) => id === selectedId) || entries[0];
  selectedId = selected?.id;
  const signature = JSON.stringify([state.session, scope, selectedId, state.status, entries.map(({ id }) => id)]);
  if (signature !== incidentSignature) {
    const focusedId = list.contains(document.activeElement) ? document.activeElement.dataset.id : null;
    const scroll = list.scrollTop;
    list.replaceChildren(...entries.map(({ id, row }) => {
      const item = el("button", undefined, "incident");
      item.type = "button";
      item.dataset.id = id;
      item.setAttribute("aria-pressed", String(id === selectedId));
      item.append(el("strong", types[row.type] || row.type), el("small", sceneInfo[row.scene].name + " · " + (row.comm || "—") + " / PID " + (row.pid ?? "—")),
        el("time", row.window?.end ? clock(row.window.end) : "—"));
      item.addEventListener("click", () => { selectedId = id; renderIncidents(totalAlerts); });
      return item;
    }));
    if (!entries.length) {
      const hint = isActive() ? "采集指标实时更新，结束后生成诊断报告。" : "当前范围内没有告警。";
      list.append(el("p", hint, "event-empty"));
    }
    list.scrollTop = scroll;
    if (focusedId) Array.from(list.children).find((item) => item.dataset.id === focusedId)?.focus({ preventScroll: true });
    incidentSignature = signature;
  }
  const signature2 = JSON.stringify([state.session, selected]);
  if (signature2 !== detailSignature) {
    renderDetail(selected);
    detailSignature = signature2;
  }
}

function appendList(container, heading, items) {
  if (!Array.isArray(items) || !items.length) return;
  const list = el("ul");
  for (const item of items) list.append(el("li", asText(item)));
  container.append(el("h4", heading), list);
}

function renderDetail(incident) {
  const target = byId("event-detail");
  target.replaceChildren();
  if (!incident) {
    target.append(el("p", "选中告警后查看诊断理由、关联对象和原始证据。", "event-empty"));
    return;
  }
  const { row, source } = incident;
  const tags = [row.type, source === "recorded" ? "原记录告警" : "新版规则报告"];
  if (severities[row.severity]) tags.push("严重度 " + severities[row.severity]);
  if (typeof row.confidence === "number") tags.push("规则置信分 " + number.format(row.confidence));
  if (row.data_quality?.complete === false) tags.push("采集证据不完整");
  const label = el("p", tags.join(" · "), "tag");
  label.dataset.warning = String(row.data_quality?.complete === false);
  target.append(el("h3", types[row.type] || row.type), label);
  target.append(el("p", asText(row.suspected_root_cause), "detail-reason"));
  appendList(target, "诊断证据", row.evidence_chain);
  const measurements = Object.entries(row.key_metrics).filter(([, value]) => value === null || typeof value !== "object");
  if (measurements.length) {
    const list = el("dl", undefined, "metric-list");
    for (const [key, value] of measurements) {
      const duration = typeof value === "number" && (key.endsWith("_ns") || key.includes("_ns_")) && !key.endsWith("ts_ns");
      const display = row.scene === "net" && key === "op" ? ({0:"TCP 建连",1:"UDP 查询"})[value] || asText(value)
        : duration ? number.format(value / 1e6) + " ms" : asText(value);
      list.append(el("dt", fields[key] || key), el("dd", display));
    }
    target.append(el("h4", "关键指标"), list);
  }
  appendList(target, "排查建议", row.recommendation);
  appendList(target, "已排除的原因", row.excluded_causes);
  appendList(target, "还需核实", row.missing_evidence);
  const raw = el("details");
  raw.append(el("summary", "查看关联对象和结构化证据"),
    el("pre", JSON.stringify({ 关联对象: row.related_objects, 告警: row }, null, 2)));
  target.append(raw);
}

async function refresh() {
  const request = ++statusRequest;
  try {
    const response = await fetch("/api/state");
    if (!response.ok) throw new Error("无法连接虚拟机诊断服务");
    const next = await response.json();
    if (request !== statusRequest) return;
    if (state.session !== next.session) selectedId = undefined;
    state = next;
    online = true;
  } catch {
    if (request !== statusRequest) return;
    online = false;
  }
  render();
}

async function act(path, payload, contentType = "application/json") {
  if (submitting) return;
  submitting = true;
  actionError = "";
  render();
  try {
    const response = await fetch("/api/" + path, {
      method: "POST", headers: { "Content-Type": contentType },
      body: contentType === "application/json" ? JSON.stringify(payload) : payload,
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error);
  } catch (error) {
    actionError = error.message || "请求失败";
  } finally {
    submitting = false;
    await refresh();
  }
}

initControls();
initCharts();
byId("start").addEventListener("click", () => {
  const scene = byId("capture-scene").value;
  const duration = Number(byId("capture-duration").value);
  selectScope(scene);
  act("start", { scene, duration });
});
byId("stop").addEventListener("click", () => act("stop", {}));
byId("generate-diagnosis").addEventListener("click", () => act("diagnosis", { session: state.session }));
byId("generate-diagnosis-overview").addEventListener("click", () => {
  act("diagnosis", { session: state.session });
  selectView("ai");
});
byId("replay").addEventListener("click", () => byId("replay-file").click());
byId("replay-file").addEventListener("change", (event) => {
  const file = event.target.files[0];
  if (file) {
    if (file.size > 256 * 1024 * 1024) {
      actionError = "记录超过 256 MiB，请按采集范围拆分后导入。";
      render();
    } else {
      selectScope("all");
      act("replay", file, "application/octet-stream");
    }
  }
  event.target.value = "";
});
window.addEventListener("resize", renderChart);
render();
async function poll() {
  await refresh();
  setTimeout(poll, 1300);
}
poll();
