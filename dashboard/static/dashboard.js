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
let chartScene = "io";
let selectedId;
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
  if (key !== "all") {
    chartScene = key;
    byId("chart-scene").value = key;
    if (!isActive()) byId("capture-scene").value = key;
  } else if (!isActive()) {
    byId("capture-scene").value = "all";
  }
  selectedId = undefined;
  render();
}

function initControls() {
  const makeOption = (key, text) => new Option(text, key);
  const capture = byId("capture-scene");
  capture.add(makeOption("all", "全部场景"));
  const entries = Object.entries(sceneInfo);
  for (const [key, { name }] of entries) {
    capture.add(makeOption(key, name));
    byId("chart-scene").add(makeOption(key, name));
  }
  byId("chart-scene").value = chartScene;

  for (const [key, { name, code }] of [["all", { name: "诊断总览", code: "ALL" }], ...entries]) {
    const item = el("button", undefined, "nav-item");
    item.type = "button";
    item.dataset.scene = key;
    item.append(el("span", code, "nav-code"), el("span", name));
    item.addEventListener("click", () => selectScope(key));
    byId("scene-nav").append(item);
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

function render() {
  byId("page-title").textContent = scope === "all" ? "系统诊断总览" : sceneInfo[scope].name;
  byId("page-caption").textContent = scope === "all" ? "查看六个核心场景的异常、指标与根因证据" : sceneInfo[scope].caption;
  for (const button of byId("scene-nav").children) {
    if (button.dataset.scene === scope) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  let totalAlerts = 0;
  for (const card of byId("scene-cards").children) {
    const key = card.dataset.scene;
    const data = state.scenes[key];
    card.setAttribute("aria-pressed", String(key === scope));
    card.dataset.incomplete = String(Boolean(data?.incomplete));
    card.querySelector(".card-value").textContent = data?.events ? number.format(data.events) : "—";
    const label = card.querySelector(".card-label");
    label.textContent = data?.events ? (data.incomplete ? "采集不完整" : number.format(data.alerts) + " 条告警") : "等待记录";
    label.classList.toggle("has-alert", Boolean(data?.incomplete || data?.alerts));
    totalAlerts += data?.alerts || 0;
  }
  byId("total").textContent = number.format(state.events) + " 条事件 · " + number.format(totalAlerts) + " 条告警";
  byId("connection").dataset.error = String(!online);
  byId("connection-text").textContent = online ? "虚拟机已连接" : "等待连接";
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
  const error = actionError || state.error;
  byId("error").textContent = error || "";
  byId("error").hidden = !error;
  renderDiagnosis();
  renderDistribution();
  renderChart();
  renderIncidents(scope === "all" ? totalAlerts : (state.scenes[scope]?.alerts || 0));
}

function renderDiagnosis() {
  const status = state.diagnosis_status || "idle";
  const signature = state.session + "/" + state.diagnosis_revision + "/" + status;
  const button = byId("generate-diagnosis");
  byId("diagnosis-panel").hidden = !state.report_ready;
  button.disabled = !online || submitting || status === "running";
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

function renderChart() {
  const data = state.scenes[chartScene]?.timeline || [];
  const config = sceneInfo[chartScene];
  const definitions = chartScene === "io" ? [
    ["service", "下发到完成", "#287653"],
    ["queue", "入队到下发", "#bd5e36"],
    ["aio", "AIO 取回等待", "#435fb7"],
  ] : chartScene === "net" ? [
    ["udp", "UDP 查询", "#435fb7"], ["tcp", "TCP 建连", "#287653"],
  ] : [["primary", config.label, "#287653"]];
  const series = definitions.filter(([key]) => data.some((item) => Number.isFinite(item[key])));
  byId("chart-note").textContent = config.label + " · " + config.unit + " · 窗口内最大值";
  byId("legend").replaceChildren(...series.map(([key, label]) => {
    const item = el("span");
    item.dataset.series = key;
    item.append(el("i"), document.createTextNode(label));
    return item;
  }));
  const canvas = byId("chart");
  const width = canvas.clientWidth;
  const height = canvas.clientHeight;
  const ratio = window.devicePixelRatio || 1;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);
  byId("chart-empty").hidden = Boolean(series.length);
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
byId("chart-scene").addEventListener("change", (event) => { chartScene = event.target.value; renderChart(); });
byId("start").addEventListener("click", () => {
  const scene = byId("capture-scene").value;
  const duration = Number(byId("capture-duration").value);
  selectScope(scene);
  act("start", { scene, duration });
});
byId("stop").addEventListener("click", () => act("stop", {}));
byId("generate-diagnosis").addEventListener("click", () => act("diagnosis", { session: state.session }));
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
