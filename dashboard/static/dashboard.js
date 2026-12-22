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
  duration_over_80_percent_s: "持续超过 80%", pid: "进程号",
  samples: "采样数", p99_ns: "P99", queue_p99_ns: "排队 P99", mean_ns: "平均时延",
  over_threshold_samples: "超阈值样本", threshold_ns: "阈值", top_pid: "主要进程 PID",
  rate_per_sec: "调用频率", faults_per_sec: "每秒缺页", fault_rate_per_sec: "每秒缺页",
  device: "设备", cpu_percent: "单核占用", oom_scope: "OOM 范围", victim_pid: "受害 PID",
  waiters: "等待者", uaddr: "锁地址", daddr: "目的地址", dport: "目的端口",
  request_count: "请求数", op: "操作类型", latency_avg_ns: "平均延迟", latency_ns_total: "累计延迟", sustained_windows: "连续窗口数",
};
const byId = (id) => document.getElementById(id);
const readOnly = document.body.dataset.viewer === "true";
let viewerAnalysis = null;
let selfAgent = null;
let viewerError = "";
if (readOnly) {
  const key = new URLSearchParams(location.hash.slice(1)).get("view");
  if (key) sessionStorage.setItem("viewKey", key);
  history.replaceState(null, "", location.pathname);
  byId("viewer-toolbar").hidden = false;
  document.title = "本机诊断 · OSMedic";
}
const number = new Intl.NumberFormat("zh-CN", { maximumFractionDigits: 3 });
const time = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const emptyState = () => ({ status: "idle", scenes: {}, incidents: [], events: 0 });
let state = emptyState();
let scope = "all";
let view = "devices";
let activeDevice = null;
let devices = [];
let deviceListSignature;
let agentAddress = null;
let reportTab = "rule";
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
let routeRevision = 0;
let online = false;
let connectionFailed = false;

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

function selectReportTab(tab) {
  reportTab = tab;
  selectView("report");
}

function analysisButton(key, label, code, action = () => selectView(key)) {
  const item = el("button", undefined, "nav-item");
  item.type = "button";
  item.dataset.view = key;
  if (code) item.append(el("span", code, "nav-code"));
  item.append(el("span", label));
  item.addEventListener("click", action);
  return item;
}

function initAnalysisNavigation() {
  const group = el("div", undefined, "root-nav-group");
  const submenu = el("div", undefined, "root-subnav");
  submenu.id = "root-subnav";
  submenu.hidden = true;
  let hoverOnly = false;
  const toggle = analysisButton("root-menu", "根因分析", "RCA", () => open(submenu.hidden || hoverOnly));
  toggle.setAttribute("aria-controls", submenu.id);
  toggle.setAttribute("aria-expanded", "false");
  function positionMenu() {
    if (submenu.hidden) return;
    const anchor = toggle.getBoundingClientRect();
    const width = document.documentElement.clientWidth;
    const height = window.innerHeight;
    if (anchor.bottom <= 0 || anchor.top >= height) return open(false);
    const menu = submenu.getBoundingClientRect();
    const beside = width > 740 && anchor.right + menu.width <= width - 8;
    const left = beside ? anchor.right : Math.min(anchor.left, width - menu.width - 8);
    const top = beside ? anchor.top : (anchor.bottom + menu.height <= height - 8
      ? anchor.bottom : anchor.top - menu.height);
    submenu.style.left = Math.max(8, left) + "px";
    submenu.style.top = Math.max(8, Math.min(top, height - menu.height - 8)) + "px";
  }
  window.addEventListener("resize", positionMenu);
  window.addEventListener("scroll", positionMenu, true);
  function open(expanded, hover = false) {
    hoverOnly = hover;
    submenu.hidden = !expanded;
    toggle.setAttribute("aria-expanded", String(expanded));
    if (expanded) positionMenu();
  }
  for (const [key, label] of [["rootcause", "规则根因分析"], ["ai-root", "AI 根因分析"]]) {
    submenu.append(analysisButton(key, label, null, () => {
      open(false);
      toggle.focus({ preventScroll: true });
      selectView(key);
    }));
  }
  group.addEventListener("pointerenter", event => {
    if (event.pointerType === "mouse" && submenu.hidden) open(true, true);
  });
  group.addEventListener("pointerleave", event => {
    if (event.pointerType === "mouse" && !submenu.contains(document.activeElement)) open(false);
  });
  group.addEventListener("focusout", event => {
    if (!group.contains(event.relatedTarget)) open(false);
  });
  group.addEventListener("keydown", event => {
    if (event.key === "Escape" && !submenu.hidden) {
      open(false);
      toggle.focus({ preventScroll: true });
      event.preventDefault();
    }
  });
  group.append(toggle, submenu);
  byId("analysis-nav").append(
    analysisButton("alerts", "告警总表", "ALT"),
    group,
    analysisButton("report", "诊断报告", "RPT", () => selectReportTab("rule")),
    analysisButton("assistant", "智能诊断 Agent", "AI"),
    analysisButton("compare", "诊断结果对比", "VS"),
  );
}

function initReportTabs() {
  const keys = ["rule", "ai"];
  const tabs = [byId("tab-rule-report"), byId("tab-ai-review")];
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => selectReportTab(keys[index]));
    tab.addEventListener("keydown", event => {
      const next = {ArrowLeft: 1 - index, ArrowRight: 1 - index, Home: 0, End: 1}[event.key];
      if (next === undefined) return;
      event.preventDefault();
      selectReportTab(keys[next]);
      tabs[next].focus();
    });
  });
}

function initControls() {
  const makeOption = (key, text) => new Option(text, key);
  const capture = byId("capture-scene");
  capture.add(makeOption("all", "全部场景"));
  const entries = Object.entries(sceneInfo);
  for (const [key, { name }] of entries) {
    capture.add(makeOption(key, name));
  }
  for (const field of ["scene", "duration"]) {
    const options = byId("capture-" + field).options;
    byId("batch-" + field).replaceChildren(...Array.from(options, item => item.cloneNode(true)));
  }
  byId("batch-duration").value = "60";

  for (const [key, { name, code }] of [["all", { name: "诊断总览", code: "ALL" }], ...entries]) {
    const item = el("button", undefined, "nav-item");
    item.type = "button";
    item.dataset.scene = key;
    item.append(el("span", code, "nav-code"), el("span", name));
    item.addEventListener("click", () => selectScope(key));
    byId("scene-nav").append(item);
  }
  initAnalysisNavigation();
  initReportTabs();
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
  assistant: ["智能诊断 Agent", "围绕一次采集连续追问，核对原始证据并管理修复操作"],
  compare: ["诊断结果对比", "同一设备、同一完整采集 · 独立评测隔离历史记忆与规则结论"],
  devices: ["设备列表", "选择一台虚拟机查看采集数据、告警和诊断报告"],
  alerts: ["告警总表", "全部告警按严重度排序 · 点击行进入根因分析"],
  rootcause: ["规则根因分析", "疑似根因、证据链、已排除和待核查事项"],
  report: ["诊断报告", "查看本次会话的规则报告与 AI 复核记录"],
  "ai-root": ["AI 根因分析", "基于本次会话的采集指标独立分析，并引用可核查的测量证据"],
};

function apiPath(path, device = activeDevice) {
  const url = new URL("/api/" + path, location.origin);
  if (device) url.searchParams.set("device", device);
  return url.pathname + url.search;
}

function routeDevice() {
  const route = location.hash.match(/^#device\/(local|[a-f0-9]{32})(?:\/(assistant|compare|ai-root))?$/);
  const next = readOnly ? "self" : route?.[1] || null;
  activeDevice = next;
  statusRequest++;
  routeRevision++;
  state = emptyState();
  view = readOnly ? "overview" : next ? (route[2] || "overview") : "devices";
  scope = "all";
  reportTab = "rule";
  online = false;
  submitting = false;
  actionError = "";
  selectedId = rcSelected = rpSelected = undefined;
  incidentSignature = detailSignature = diagnosisSignature = undefined;
  historyCache = { key: "", sessions: null };
  byId("capture-scene").value = "all";
  byId("root-subnav").hidden = true;
  document.querySelector("[data-view=root-menu]").setAttribute("aria-expanded", "false");
  for (const [id, path] of [["export", "export"], ["export-report", "report"], ["download-rule-report", "report"],
                            ["download-diagnosis", "independent-analysis?download=1"]]) {
    byId(id).href = apiPath(path);
  }
  render();
}

// Keep selections by device ID, never by the row index or a display name.
const picked = new Set();
let batchPending = false;

function canBatch(device, action) {
  if (action === "stop") return device.capture_status === "running";
  return device.online && device.ready && ["idle", "complete", "failed"].includes(device.capture_status);
}

function updateBatch() {
  const unavailable = !online || batchPending;
  const selected = devices.filter(d => picked.has(d.id));
  byId("batch").hidden = !agentAddress && devices.length < 2;
  byId("batch-count").textContent = "已选 " + selected.length + " 台";
  byId("batch-remote").disabled = unavailable || !devices.some(d => d.id !== "local" && d.online);
  byId("batch-clear").disabled = batchPending || !selected.length;
  for (const field of ["scene", "duration"]) byId("batch-" + field).disabled = unavailable;
  for (const action of ["start", "stop"]) {
    const count = selected.filter(d => canBatch(d, action)).length;
    const button = byId("batch-" + action);
    button.disabled = unavailable || count === 0;
    button.textContent = (action === "start" ? "批量开始" : "批量停止") + (count ? " · " + count : "");
  }
  for (const button of byId("device-rows").querySelectorAll(".device-remove")) {
    button.disabled = unavailable || button.dataset.busy === "true";
  }
  for (const input of byId("device-rows").querySelectorAll("input")) {
    input.checked = picked.has(input.value);
    input.disabled = unavailable || (!input.checked && input.dataset.offline === "true");
    input.closest("tr").toggleAttribute("data-selected", input.checked);
  }
}

function changeSelection() {
  byId("batch-result").hidden = true;
  updateBatch();
}

byId("batch-remote").addEventListener("click", () => {
  picked.clear();
  for (const d of devices) if (d.id !== "local" && d.online) picked.add(d.id);
  changeSelection();
});
byId("batch-clear").addEventListener("click", () => {
  picked.clear();
  changeSelection();
});
byId("device-rows").addEventListener("change", event => {
  const input = event.target;
  if (input.checked) picked.add(input.value);
  else picked.delete(input.value);
  changeSelection();
});

async function runBatch(action) {
  if (!online || batchPending) return;
  const selected = devices.filter(d => picked.has(d.id));
  const targets = selected.filter(d => canBatch(d, action));
  if (!targets.length) return;
  const verb = action === "start" ? "开始" : "停止";
  const payload = action === "start" ? {
    scene: byId("batch-scene").value, duration: Number(byId("batch-duration").value),
  } : {};
  const result = byId("batch-result");
  result.hidden = false;
  result.textContent = "正在向 " + targets.length + " 台设备提交" + verb + "请求…";
  batchPending = true;
  updateBatch();
  try {
    // A failed request must not cancel the other machines or report them as failed.
    const responses = await Promise.allSettled(targets.map(d => sendCapture(action, d.id, payload)));
    const failed = [];
    responses.forEach((response, i) => {
      if (response.status === "rejected") failed.push(targets[i].name + "：" + response.reason.message);
    });
    const skipped = selected.filter(d => !canBatch(d, action)).map(d => d.name);
    result.textContent = verb + "请求已受理 " + (targets.length - failed.length) + " 台" +
      (skipped.length ? " · 状态不符已跳过 " + skipped.join("、") : "") +
      (failed.length ? " · 未确认 " + failed.join("；") : "") + "。请查看各设备的采集状态。";
    await refresh();
  } finally {
    batchPending = false;
    updateBatch();
  }
}

function liveMessage(info, status, queued) {
  if (queued) return "等待设备接收任务";
  if (status === "analyzing") return "正在复核完整采集记录";
  if (info.alerts) return "实时告警 " + info.alerts + " 条 · " + (types[info.type] || info.type);
  if (info.failed.length) return "部分规则检测失败，正在重试";
  return Object.keys(info.checked).length ? "检测中 · 当前窗口尚未触发告警" : "检测中 · 等待可分析的数据";
}

function emptyAlerts() {
  if (!state.detection) return "本次会话暂无告警。";
  return liveMessage(state.detection, state.status, devices.find(d => d.id === activeDevice)?.queued);
}

function renderLive(device) {
  const info = state.detection;
  const panel = byId("live-monitor");
  panel.hidden = !info || view === "devices";
  if (panel.hidden) return;
  const latest = state.incidents[0];
  panel.toggleAttribute("data-attention", Boolean(latest || info.failed.length));
  const title = liveMessage(info, state.status, device?.queued);
  if (byId("live-title").textContent !== title) byId("live-title").textContent = title;
  const details = [];
  if (latest) {
    const { row, detected_at } = latest;
    if (detected_at) details.push(clock(detected_at) + " 检出");
    details.push(sceneInfo[row.scene]?.name, row.comm, row.pid != null ? "PID " + row.pid : "", metricSummary(row));
  } else {
    const last = Object.values(info.checked).sort().pop();
    if (last) details.push("最近检测 " + clock(last));
  }
  if (info.failed.length) details.push("检测失败，待重试：" + info.failed.map(k => sceneInfo[k].name).join("、"));
  if (!device?.online || !online) details.push("连接中断，结果可能已过期");
  details.push("近 " + info.seconds + " 秒滚动检测，结束后以完整报告为准");
  byId("live-detail").textContent = details.filter(Boolean).join(" · ");
  byId("live-alerts").hidden = !latest || view === "alerts";
}

const accessDialog = byId("agent-access");
const accessFields = ["enabled", "history", "export"];
let accessDevice;
async function requestAccess(device, policy) {
  const response = await fetch("/api/agent-access", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({device, policy})});
  const result = await response.json();
  if (!response.ok) throw new Error(result.error);
  return result;
}
function showAccess(result) {
  for (const key of accessFields) byId("access-" + key).checked = result.policy[key];
  byId("access-enabled").onchange();
  const titles = {grant:"更新授权", revoke:"关闭问答", access:"校验问答权限", snapshot:"读取测量", query:"查询原始证据"};
  const audit = result.audit.recent.map(item => el("p", new Date(item.at * 1000).toLocaleString("zh-CN")
    + " · " + titles[item.op] + (item.ok ? "" : " · 拒绝") + (item.session ? " · " + item.session.slice(-8) : "")));
  byId("access-audit").replaceChildren(...(audit.length ? audit : [el("p", "暂无记录")]));
}
byId("access-enabled").onchange = () => {
  for (const key of ["history", "export"]) byId("access-" + key).disabled = !byId("access-enabled").checked;
};
byId("access-close").onclick = () => accessDialog.close();
async function manageAccess(device) {
  accessDevice = device.id;
  byId("access-title").textContent = device.name + " · 接入端权限";
  byId("access-result").textContent = "";
  try {
    const result = await requestAccess(device.id);
    if (accessDevice !== device.id || view !== "devices") return;
    showAccess(result);
    accessDialog.showModal();
  } catch (error) { actionError = error.message; render(); }
}
byId("access-form").onsubmit = async event => {
  event.preventDefault();
  const id = accessDevice;
  const policy = Object.fromEntries(accessFields.map(key => [key, byId("access-" + key).checked]));
  byId("access-save").disabled = true;
  try {
    const result = await requestAccess(id, policy);
    if (id === accessDevice) {
      showAccess(result);
      byId("access-result").textContent = "权限已保存，接入端将在下次同步时更新。";
    }
    refresh();
  } catch (error) { byId("access-result").textContent = error.message; }
  finally { byId("access-save").disabled = false; }
};

let removeNoticeTimer;
const removeDialog = byId("remove-device");
const removeConfirm = byId("remove-confirm");
const removeError = byId("remove-error");
const removeResult = byId("remove-result");
function askRemove(device) {
  if (readOnly || device.id === "local" || batchPending) return;
  removeDialog.dataset.device = device.id;
  byId("remove-target").textContent = device.name + " · " + device.hostname + " · " + device.id.slice(-8);
  removeError.hidden = removeResult.hidden = true;
  removeDialog.showModal();
}
byId("remove-cancel").onclick = () => removeDialog.close();
removeDialog.oncancel = event => { if (removeConfirm.disabled) event.preventDefault(); };
byId("remove-form").onsubmit = async event => {
  event.preventDefault();
  if (!removeDialog.open || removeConfirm.disabled || readOnly) return;
  const id = removeDialog.dataset.device;
  const device = devices.find(d => d.id === id);
  if (!device || device.id === "local") {
    removeDialog.close();
    return;
  }
  removeConfirm.disabled = byId("remove-cancel").disabled = true;
  removeError.hidden = true;
  try {
    const response = await fetch("/api/devices/remove", {
      method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({device: id}),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "移除失败，请刷新后重试");
    picked.delete(id);
    byId("batch-result").hidden = true;
    removeDialog.close();
    removeResult.textContent = "已移除 " + device.name + "，原采集文件和报告已保留。";
    removeResult.hidden = false;
    window.clearTimeout(removeNoticeTimer);
    removeNoticeTimer = window.setTimeout(() => { removeResult.hidden = true; }, 6000);
    await refresh();
  } catch (error) {
    removeError.textContent = error.message || "无法连接中心，请先刷新设备列表";
    removeError.hidden = false;
  } finally {
    removeConfirm.disabled = byId("remove-cancel").disabled = false;
  }
};

function renderDevices() {
  for (const id of picked) if (!devices.some(d => d.id === id)) picked.delete(id);
  byId("show-enroll").hidden = !agentAddress;
  byId("device-note").hidden = Boolean(agentAddress || !devices.length);
  byId("device-table").hidden = !devices.length;
  byId("device-count").textContent = devices.length
    ? devices.filter(device => device.online).length + " 台在线 · " + devices.filter(device => !device.online).length + " 台离线"
    : online ? "暂无设备" : "正在连接中心服务…";
  const signature = JSON.stringify(devices);
  if (deviceListSignature === signature) return updateBatch();
  deviceListSignature = signature;
  const rows = byId("device-rows");
  const focused = rows.contains(document.activeElement) ? document.activeElement : null;
  rows.replaceChildren(...devices.map(device => {
    const row = el("tr");
    const name = el("td");
    const details = el("small", device.hostname);
    if (device.kernel) details.append(el("span", " · " + device.kernel, "device-kernel"));
    const label = el("label", undefined, "device-pick");
    const check = el("input");
    check.type = "checkbox";
    check.value = device.id;
    check.dataset.offline = String(!device.online && !canBatch(device, "stop"));
    check.setAttribute("aria-label", "选择 " + device.name);
    check.hidden = !agentAddress && devices.length < 2;
    const text = el("span");
    text.append(el("strong", device.name), details);
    label.append(check, text);
    name.append(label);
    const capture = device.queued ? "等待设备接收"
      : !device.ready && device.online ? device.problem || "未就绪"
      : statuses[device.capture_status];
    const action = el("td");
    const link = el("a", "查看诊断", "line-btn");
    link.href = "#device/" + device.id;
    link.setAttribute("aria-label", "查看 " + device.name + " 的诊断");
    action.append(link);
    if (device.id !== "local") {
      const permissions = el("button", "权限设置 · " + (device.agent?.enabled ? "已授权" : "只读"), "text-action agent-permission");
      permissions.dataset.enabled = String(Boolean(device.agent?.enabled));
      permissions.setAttribute("aria-label", device.name + " 接入端权限设置");
      permissions.onclick = () => manageAccess(device);
      const remove = el("button", "移除设备", "text-action device-remove");
      remove.type = "button";
      remove.setAttribute("aria-label", "移除设备 " + device.name);
      const busy = device.queued || ["running", "stopping", "analyzing"].includes(device.capture_status);
      remove.dataset.busy = String(Boolean(busy));
      if (busy) remove.title = "请等待该设备采集和分析结束";
      remove.onclick = () => askRemove(device);
      const controls = el("div", undefined, "device-controls");
      controls.append(link, permissions, remove);
      action.append(controls);
    }
    const status = el("td", capture);
    if (device.detection && !device.queued) {
      status.append(el("small", liveMessage(device.detection, device.capture_status, false),
        device.detection.alerts || device.detection.failed.length ? "live-hit" : ""));
    } else if (device.capture_status === "complete" && device.alerts) {
      status.append(el("small", "最终报告 · " + device.alerts + " 条告警", "live-hit"));
    }
    row.append(name, el("td", device.online ? "在线" : "离线", device.online ? "device-online" : "device-offline"),
      status, el("td", device.last_seen ? new Date(device.last_seen).toLocaleString("zh-CN") : "—", "device-heartbeat"),
      action);
    return row;
  }));
  updateBatch();
  if (focused) Array.from(rows.querySelectorAll("a,input")).find(item =>
    focused.tagName === item.tagName && (item.href || item.value) === (focused.href || focused.value)
  )?.focus({ preventScroll: true });
}

function render() {
  if (readOnly) {
    if (view === "assistant" && !selfAgent?.enabled) view = "overview";
    document.body.toggleAttribute("data-self-agent", Boolean(selfAgent?.enabled));
    byId("viewer-role").textContent = selfAgent?.enabled ? "本机诊断 · 已授权问答" : "本机诊断 · 只读";
    byId("viewer-toolbar").hidden = view === "assistant";
  }
  if (activeDevice) {
    const suffix = ["assistant", "compare", "ai-root"].includes(view) ? "/" + view : "";
    const anchor = "#device/" + activeDevice + suffix;
    if (location.hash !== anchor && location.hash.startsWith("#device/" + activeDevice)) {
      history.replaceState(null, "", anchor);
    }
  }
  for (const key of ["devices", "overview", "alerts", "rootcause", "report", "ai-root", "assistant", "compare"]) {
    byId("view-" + key).hidden = view !== key;
  }
  assistantView.update(view, activeDevice, state, selfAgent);
  byId("diagnostic-nav").hidden = view === "devices";
  byId("device-context").hidden = view === "devices";
  if (view === "devices") byId("device-nav").setAttribute("aria-current", "page");
  else byId("device-nav").removeAttribute("aria-current");
  if (view === "overview") {
    byId("page-title").textContent = scope === "all" ? "系统诊断总览" : sceneInfo[scope].name;
    byId("page-caption").textContent = scope === "all" ? "查看六个核心场景的异常、指标与根因证据" : sceneInfo[scope].caption;
  } else {
    byId("page-title").textContent = viewTitles[view][0];
    byId("page-caption").textContent = readOnly && view === "assistant"
      ? "仅查询本机实机采集 · 使用你配置的模型 · 提供排查与修复建议，不执行系统操作"
      : viewTitles[view][1];
  }
  for (const button of byId("scene-nav").children) {
    if (view === "overview" && button.dataset.scene === scope) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  for (const button of byId("analysis-nav").querySelectorAll("[data-view]")) {
    if (button.dataset.view === view) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  byId("analysis-nav").querySelector(".root-nav-group").dataset.active = String(
    view === "rootcause" || view === "ai-root",
  );
  const device = devices.find(item => item.id === activeDevice);
  const deviceOnline = online && Boolean(device?.online);
  byId("current-device").textContent = device?.name || "设备诊断";
  byId("connection").dataset.error = String(!deviceOnline);
  byId("connection-text").textContent = !online ? "中心连接中断" : deviceOnline ? "设备在线" : "设备离线";
  const error = viewerError || actionError || state.error || (connectionFailed ? "无法连接中心服务，设备状态可能已过期。" : "")
    || (deviceOnline && !device.ready ? device.problem : "");
  byId("error").textContent = error || "";
  byId("error").hidden = !error;
  renderLive(device);
  if (view === "devices") {
    renderDevices();
    return;
  }
  if (view !== "overview") {
    if (view === "alerts") renderAlerts();
    else if (view === "rootcause") renderRootcause();
    else if (view === "report") renderReportTabs();
    else if (view === "ai-root") renderDiagnosis();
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
    const detection = state.detection;
    const waiting = detection && !detection.checked[key] && !data?.alerts;
    label.textContent = detection?.failed.includes(key) ? "检测失败 · 重试中"
      : !data?.events ? "等待记录" : waiting ? "检测中"
      : (data.incomplete ? "采集不完整 · " : "") + number.format(data.alerts) + " 条告警";
    label.classList.toggle("has-alert", Boolean(data?.incomplete || data?.alerts));
    totalAlerts += data?.alerts || 0;
  }
  byId("scene-cards").dataset.single = String(scope !== "all");
  byId("total").textContent = number.format(state.events) + " 条事件 · " +
    (state.detection && !totalAlerts ? "检测中" : number.format(totalAlerts) + " 条告警");
  const captureStatus = state.mode === "replay" ? "历史回放已载入"
    : device?.queued ? "等待设备接收采集任务" : statuses[state.status];
  const statusText = submitting ? "正在处理" : captureStatus;
  if (byId("capture-status").textContent !== statusText) byId("capture-status").textContent = statusText;
  const context = state.archive ? "历史样本 · " + state.archive.slice(0, 8) : state.mode === "replay" ? "JSONL 回放" : "实机采集";
  const scopeLabel = state.scene === "all" ? "全部场景" : sceneInfo[state.scene]?.name;
  const baseline = state.mode === "live" && state.baseline_active ? " · 使用已保存基线" : "";
  const issues = state.read_errors ? " · " + state.read_errors + " 行解析失败" : "";
  byId("session-note").textContent = state.started_at ? context + " · " + scopeLabel + baseline + issues
    : readOnly ? "等待主机对本机发起采集" : "选择场景与时长，或导入已有采集记录";
  const diagnosing = state.diagnosis_status === "running" || state.independent_status === "running";
  byId("start").disabled = !deviceOnline || !device.ready || submitting || isActive() || diagnosing || Boolean(state.followup_running);
  byId("stop").disabled = !online || submitting || state.status !== "running";
  byId("replay").disabled = !online || submitting || isActive() || diagnosing || Boolean(state.followup_running);
  byId("capture-scene").disabled = isActive();
  byId("capture-duration").disabled = isActive();
  byId("export").hidden = !state.download_ready;
  byId("export-report").hidden = !state.report_ready;
  const followupReport = byId("download-followup");
  followupReport.href = apiPath("diagnosis") + "&download=1";
  followupReport.hidden = !state.followup_revision;
  renderDiagnosis();
  renderDistribution();
  renderSceneExtras();
  renderChart();
  renderIncidents(scope === "all" ? totalAlerts : (state.scenes[scope]?.alerts || 0));
}

function renderDiagnosis() {
  const status = state.independent_status || "idle";
  const signature = activeDevice + "/" + state.session + "/" + state.independent_revision + "/" + status + "/" + state.download_ready;
  if (view === "ai-root" || (view === "report" && reportTab === "ai")) {
    const slot = byId(view === "ai-root" ? "ai-root-slot" : "report-ai-slot");
    const panel = byId("diagnosis-panel");
    if (panel.parentNode !== slot) slot.append(panel);
    byId("diagnosis-title").textContent = view === "ai-root" ? "独立分析结果" : "AI 复核结果";
  }
  const button = byId("generate-diagnosis");
  const overviewButton = byId("generate-diagnosis-overview");
  const busy = status === "running" || state.diagnosis_status === "running";
  overviewButton.hidden = !state.download_ready;
  overviewButton.disabled = !online || submitting || busy;
  overviewButton.textContent = status === "complete" ? "查看 AI 复核" : "生成 AI 复核";
  button.disabled = !online || submitting || busy || !state.download_ready;
  button.textContent = {
    idle: "生成独立分析", running: "正在分析", complete: "重新分析", failed: "重试分析",
  }[status];
  if (diagnosisSignature === signature) return;
  diagnosisSignature = signature;
  byId("diagnosis-document").hidden = true;
  byId("diagnosis-document").replaceChildren();
  byId("download-diagnosis").hidden = true;
  const messages = {
    idle: state.download_ready ? "用本次会话的测量记录生成独立分析。" : "完成采集或回放后，可生成独立分析。",
    running: "正在分析采集数据并核对证据引用…",
    complete: "正在读取分析结果…",
    failed: "无法生成独立分析，可以重试。",
  };
  if (readOnly) {
    messages.idle = "主机尚未为这次采集生成 AI 分析。";
    messages.failed = "主机未能完成这次 AI 分析。";
  }
  byId("diagnosis-status").textContent = messages[status];
  if (status === "complete") loadDiagnosis(signature);
}

async function loadDiagnosis(signature) {
  try {
    let report = viewerAnalysis;
    if (!readOnly) {
      const response = await fetch(apiPath("independent-analysis"));
      if (!response.ok) throw new Error();
      report = await response.json();
    }
    if (!report) throw new Error();
    if (diagnosisSignature !== signature || state.session !== report.session) return;
    const status = byId("diagnosis-status");
    if (report.status !== "complete") {
      status.textContent = report.summary;
      return;
    }
    status.textContent = report.model + " · " + number.format(report.measurement_rows)
      + " 条测量记录 · " + report.findings.length + " 项候选分析 · 已核对证据编号，因果关系仍需验证";
    renderIndependentFindings(report);
  } catch {
    if (diagnosisSignature === signature) {
      diagnosisSignature = null;
      byId("diagnosis-status").textContent = "暂时无法读取独立分析结果。";
    }
  }
}

function renderIndependentFindings(report) {
  const documentPanel = byId("diagnosis-document");
  const evidence = el("details", undefined, "ai-evidence");
  evidence.append(el("summary", "查看测量指标摘要"));
  for (const item of report.evidence) {
    const entry = el("p");
    entry.id = "measurement-" + item.id;
    entry.tabIndex = -1;
    const subject = item.peak_subject;
    const process = [
      subject.comm, subject.pid == null ? "" : "PID " + subject.pid,
      subject.major == null || subject.minor == null ? "" : "设备 " + subject.major + ":" + subject.minor,
      subject.dport ? "端口 " + subject.dport : "",
      subject.line ? item.scene + ".jsonl 第 " + subject.line + " 行" : ""
    ].filter(Boolean).join(" · ");
    entry.textContent = item.id + " · " + (sceneInfo[item.scene]?.name || item.scene)
      + " · " + (fields[item.metric] || item.metric) + " · " + number.format(item.samples)
      + " 条样本 · 峰值 " + number.format(item.peak) + " " + item.unit + (process ? " · " + process : "");
    evidence.append(entry);
  }
  documentPanel.replaceChildren(el("p", report.summary, "ai-summary"));
  for (const item of report.findings) {
    const finding = el("section", undefined, "ai-finding");
    finding.append(el("h3", sceneInfo[item.scene]?.name || item.scene), el("p", item.hypothesis));
    appendList(finding, "建议核查", item.next_checks);
    const refs = el("div", undefined, "session-actions");
    for (const id of new Set(item.evidence_ids)) {
      const button = el("button", "证据 " + id, "line-btn");
      button.type = "button";
      button.addEventListener("click", () => {
        evidence.open = true;
        byId("measurement-" + id)?.focus();
      });
      refs.append(button);
    }
    finding.append(refs);
    documentPanel.append(finding);
  }
  documentPanel.append(evidence);
  documentPanel.hidden = false;
  byId("download-diagnosis").hidden = false;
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
    const zoom = el("select");
    zoom.id = "zoom-" + key;
    zoom.setAttribute("aria-label", config.name + "时间范围");
    for (const sec of [0, 20, 10, 5, 2]) {
      zoom.add(new Option(sec ? sec + " 秒" : "全部窗口", sec));
    }
    const pan = el("input", undefined, "chart-pan");
    pan.id = "pan-" + key;
    pan.type = "range";
    pan.title = "拖动查看早先窗口，滑至最右跟随最新数据";
    pan.hidden = true;
    pan.setAttribute("aria-label", config.name + "时间轴位置，最右跟随最新数据");
    zoom.addEventListener("change", () => {
      delete pan.dataset.end;
      drawSceneChart(key);
    });
    pan.addEventListener("input", () => {
      if (pan.value === pan.max) delete pan.dataset.end;
      else pan.dataset.end = String(Number(pan.dataset.firstEnd) + pan.valueAsNumber);
      drawSceneChart(key);
    });
    heading.append(headingText, zoom);
    const wrap = el("div", undefined, "chart-wrap");
    const canvas = el("canvas");
    canvas.id = "chart-" + key;
    canvas.setAttribute("role", "img");
    const empty = el("p", "等待采集记录。", "chart-empty");
    empty.id = "chart-empty-" + key;
    wrap.append(canvas, empty);
    const legend = el("div", undefined, "legend panel-inset");
    legend.id = "legend-" + key;
    panel.append(heading, wrap, pan, legend);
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

// 历史快照使用 +Ns，定时探针使用 ISO 时间。按真实时间定位，缩放不插值。
function chartWindow(scene, rows) {
  const zoom = byId("zoom-" + scene);
  const pan = byId("pan-" + scene);
  const session = activeDevice + "/" + state.session;
  if (pan.dataset.session !== session) {
    pan.dataset.session = session;
    delete pan.dataset.end;
    zoom.value = "0";
  }
  const times = rows.map(row => row.time ? Date.parse(row.time) : parseFloat(row.label) * 1000);
  const valid = times.every((t, i) => Number.isFinite(t) && (!i || t > times[i - 1]));
  zoom.disabled = !valid || rows.length < 2;
  pan.hidden = true;
  if (zoom.disabled) return {data: rows, offsets: rows.map((_, i) => i), span: rows.length - 1};
  const first = times[0], last = times.at(-1);
  const span = Math.min(Number(zoom.value) * 1000 || last - first, last - first);
  const end = Math.max(first + span, Math.min(last, Number(pan.dataset.end ?? last)));
  pan.hidden = span >= last - first;
  pan.dataset.firstEnd = String(first + span);
  pan.max = String(last - first - span);
  pan.value = String(end - first - span);
  const start = end - span;
  const lo = times.findIndex(t => t >= start);
  const hi = times.findIndex(t => t > end);
  const stop = hi < 0 ? rows.length : hi;
  const label = t => rows[0].time ? clock(t) + "." + String(t % 1000).padStart(3, "0") : "+" + t / 1000 + "s";
  const range = label(start) + " – " + label(end);
  pan.setAttribute("aria-valuetext", range);
  return {data: rows.slice(lo, stop), offsets: times.slice(lo, stop).map(t => t - start),
          span, left: label(start), right: label(end), range};
}

function drawSceneChart(scene) {
  const canvas = byId("chart-" + scene);
  if (!canvas) return;
  const view = chartWindow(scene, state.scenes[scene]?.timeline || []);
  const {data, offsets, span} = view;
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
  if (!byId("pan-" + scene).hidden) {
    byId("chart-note-" + scene).textContent += " · 拖动时间轴，最右跟随最新";
  }
  const empty = byId("chart-empty-" + scene);
  empty.hidden = Boolean(series.length);
  empty.textContent = view.range ? view.range + " · 此区间无测量记录" : "等待采集记录。";
  if (!series.length) {
    canvas.setAttribute("aria-label", empty.textContent);
    return;
  }
  const plot = { left: 52, top: 12, right: width - 15, bottom: height - 23 };
  const max = Math.max(...data.flatMap((row) => series.map(([key]) => (row[key] || 0) / config.divisor)), 0.001);
  const y = (value) => plot.bottom - (value / max) * (plot.bottom - plot.top);
  const x = i => plot.left + (span ? offsets[i] / span : 0.5) * (plot.right - plot.left);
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
      const gap = item.label && offsets[i] - offsets[i - 1] > (state.scenes[scene].bucket_ms || 1000);
      if (connected && !gap) ctx.lineTo(x(i), py);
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
  ctx.fillText(view.left || data[0].label || clock(data[0].time), plot.left, height - 5);
  if (view.right || data.length > 1) {
    ctx.textAlign = "right";
    ctx.fillText(view.right || data[data.length - 1].label || clock(data[data.length - 1].time), plot.right, height - 5);
  }
  const description = series.map(([key, name]) => {
    const last = data.filter((row) => Number.isFinite(row[key])).at(-1);
    return name + " " + number.format(last[key] / config.divisor) + " " + config.unit;
  }).join("，");
  canvas.setAttribute("aria-label", config.name + " " + (view.range || "当前窗口") + "。" + description);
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
  if (!latest.length) list.append(el("p", emptyAlerts(), "event-empty"));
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
  const device = activeDevice;
  const response = await fetch(apiPath("history", device));
  if (!response.ok) throw new Error("无法读取设备的历史会话");
  const data = await response.json();
  if (activeDevice !== device) return historyCache;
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
    .filter(([key, value]) => !(key === "pid" && row.pid != null) && value != null && typeof value !== "object")
    .slice(0, 3)
    .map(([key, value]) => {
      const unit = key === "cpu_percent" ? "%" : key === "duration_over_80_percent_s" ? " 秒" : "";
      return (fields[key] || key) + " " + asText(value) + unit;
    })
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
    const td = el("td", emptyAlerts(), "event-empty");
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
  if (!incidents.length) list.append(el("p", emptyAlerts(), "event-empty"));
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
  const ai = el("button", "查看 AI 根因分析", "line-btn");
  ai.type = "button";
  ai.addEventListener("click", () => selectView("ai-root"));
  target.append(ai);
}

function renderReportTabs() {
  const showRules = reportTab === "rule";
  const rule = byId("tab-rule-report");
  const ai = byId("tab-ai-review");
  rule.setAttribute("aria-selected", String(showRules));
  ai.setAttribute("aria-selected", String(!showRules));
  rule.tabIndex = showRules ? 0 : -1;
  ai.tabIndex = showRules ? -1 : 0;
  byId("report-rule-panel").hidden = !showRules;
  byId("report-ai-panel").hidden = showRules;
  if (showRules) renderReport();
  else renderDiagnosis();
}

function renderReport() {
  const total = Object.values(state.scenes).reduce((sum, scene) => sum + (scene.alerts || 0), 0);
  byId("download-rule-report").hidden = !state.report_ready;
  const source = state.mode === "replay" ? "历史回放"
    : "实机采集 " + clock(state.started_at) + "–" + clock(state.finished_at);
  byId("rule-report-meta").textContent = state.report_ready
    ? source + " · " + number.format(state.events) + " 条记录 · " + number.format(total) + " 条告警"
    : "等待采集或回放生成规则报告。";
  const incident = renderPicker("rp-list", "rp-count", rpSelected, id => { rpSelected = id; renderReport(); });
  const target = byId("rp-detail");
  target.replaceChildren();
  if (!incident) {
    target.append(el("p", state.report_ready ? "规则报告已生成，本次会话没有告警。"
      : "采集或回放完成后显示规则报告。", "event-empty"));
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
  if (!readOnly) {
    renderRulesPanel(scope);
    renderHistoryPanel(scope);
  }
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
          el("small", (item.archive ? "历史样本" : item.mode === "replay" ? "回放" : "实采") + " · " + info.summary +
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
  }).catch(() => {});
}

function renderIncidents(totalAlerts) {
  const entries = state.incidents.filter(({ row }) => scope === "all" || row.scene === scope);
  const list = byId("event-list");
  byId("event-count").textContent = entries.length < totalAlerts ? "显示最近 " + entries.length + " 条" : entries.length + " 条";
  const selected = entries.find(({ id }) => id === selectedId) || entries[0];
  selectedId = selected?.id;
  const signature = JSON.stringify([state.session, scope, selectedId, state.status, state.detection, entries.map(({ id }) => id)]);
  if (signature !== incidentSignature) {
    const focusedId = list.contains(document.activeElement) ? document.activeElement.dataset.id : null;
    const scroll = list.scrollTop;
    list.replaceChildren(...entries.map(({ id, row, detected_at }) => {
      const item = el("button", undefined, "incident");
      item.type = "button";
      item.dataset.id = id;
      item.setAttribute("aria-pressed", String(id === selectedId));
      item.append(el("strong", types[row.type] || row.type), el("small", sceneInfo[row.scene].name + " · " + (row.comm || "—") + " / PID " + (row.pid ?? "—")),
        el("time", detected_at ? clock(detected_at) + " 检出" : row.window?.end ? clock(row.window.end) : "—"));
      item.addEventListener("click", () => { selectedId = id; renderIncidents(totalAlerts); });
      return item;
    }));
    if (!entries.length) {
      const hint = state.detection && !state.incidents.length ? emptyAlerts() : "当前范围内没有告警。";
      list.append(el("p", hint, "event-empty"));
    }
    list.scrollTop = scroll;
    if (focusedId) Array.from(list.children).find((item) => item.dataset.id === focusedId)?.focus({ preventScroll: true });
    incidentSignature = signature;
  }
  const signature2 = JSON.stringify([state.session, state.status, selected, online, submitting,
    state.followup_running, state.followup_revision]);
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
  const { id, row, source } = incident;
  const tags = [row.type, source === "live" ? "实时窗口 · 暂定"
    : source === "recorded" ? "原记录告警" : "规则报告"];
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
  if (row.scene === "io" || row.scene === "mem") {
    const result = state.followups?.[id];
    const active = activeDevice === "local" && state.mode === "live" && state.status === "running";
    const follow = el("section", undefined, "followup");
    const heading = el("div", undefined, "section-heading");
    heading.append(el("h4", "补采证据"));
    if (active) {
      const button = el("button", state.followup_running === id ? "正在补采…" : "继续排查", "secondary");
      button.type = "button";
      button.disabled = !online || submitting || Boolean(state.followup_running);
      button.addEventListener("click", () => act("followup", { session: state.session, incident: id }));
      heading.append(button);
    }
    follow.append(heading);
    if (result) {
      appendList(follow, "窗口后补采的观测", result.evidence);
      if (result.next_step) follow.append(el("p", result.next_step));
    } else if (active) {
      follow.append(el("p", "按告警补采约 2 秒的内核计数，并写入诊断报告。"));
    }
    if (active || result) target.append(follow);
  }
  const raw = el("details");
  raw.append(el("summary", "查看关联对象和结构化证据"),
    el("pre", JSON.stringify({ 关联对象: row.related_objects, 告警: row }, null, 2)));
  target.append(raw);
}

async function syncViewer(request) {
  const select = byId("viewer-session");
  const query = select.value ? "?session=" + encodeURIComponent(select.value) : "";
  try {
    const response = await fetch("/api/self" + query, {
      headers: { "X-View-Key": sessionStorage.getItem("viewKey") || "" },
    });
    const data = await response.json();
    if (request !== statusRequest) return;
    if (!response.ok) throw new Error(data.error);
    const options = data.sessions.map(item => item.session).join("|");
    if (select.dataset.options !== options) {
      const previous = select.value;
      select.replaceChildren(new Option("最新采集（自动跟随）", ""));
      for (const item of data.sessions) {
        const date = new Date(item.started_at).toLocaleString("zh-CN");
        select.add(new Option(date + " · " + number.format(item.events) + " 条事件", item.session));
      }
      select.value = previous;
      select.dataset.options = options;
    }
    if (state.session !== data.state.session) {
      selectedId = rcSelected = rpSelected = undefined;
      diagnosisSignature = incidentSignature = detailSignature = undefined;
    }
    devices = [{id: "self", name: data.name, online: data.online, ready: data.ready, queued: !select.value && data.queued}];
    state = data.state;
    selfAgent = data.agent;
    viewerAnalysis = data.analysis;
    online = true;
    viewerError = "";
    const note = select.value ? "正在查看历史记录" : statuses[state.status] || "等待主机采集";
    byId("sync-note").textContent = note + " · 最近同步 " + clock(Date.now());
  } catch (error) {
    if (request !== statusRequest) return;
    online = false;
    selfAgent = null;
    viewerError = error.message || "无法同步主机采集结果";
    byId("sync-note").textContent = "同步暂停，正在重试。页面保留上次收到的数据。";
  }
  render();
}

async function refresh() {
  const request = ++statusRequest;
  if (readOnly) return syncViewer(request);
  const device = activeDevice;
  try {
    const response = await fetch("/api/devices");
    if (!response.ok) throw new Error("无法连接中心服务");
    const registry = await response.json();
    if (request !== statusRequest) return;
    devices = registry.devices.sort((a, b) => {
      if (a.id === "local" || b.id === "local") return Number(b.id === "local") - Number(a.id === "local");
      return a.name.localeCompare(b.name, "zh-CN");
    });
    agentAddress = registry.agent_address;
    if (device && !devices.some(item => item.id === device)) {
      location.replace("#devices");
      return;
    }
    const responseState = device ? await fetch(apiPath("state", device)) : null;
    if (responseState && !responseState.ok) throw new Error("无法读取设备的采集会话");
    const next = responseState ? await responseState.json() : emptyState();
    if (request !== statusRequest) return;
    if (state.session !== next.session) selectedId = undefined;
    state = next;
    online = true;
    connectionFailed = false;
  } catch {
    if (request !== statusRequest) return;
    online = false;
    connectionFailed = true;
  }
  render();
}

async function sendCapture(path, device, payload, contentType = "application/json") {
  if (readOnly) throw new Error("本机面板仅可查看");
  const response = await fetch(apiPath(path, device), {
    method: "POST", headers: { "Content-Type": contentType },
    body: contentType === "application/json" ? JSON.stringify(payload) : payload,
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "请求失败");
}

async function act(path, payload, contentType = "application/json") {
  if (submitting || !activeDevice) return;
  const device = activeDevice;
  const route = routeRevision;
  submitting = true;
  actionError = "";
  render();
  try {
    await sendCapture(path, device, payload, contentType);
  } catch (error) {
    if (route === routeRevision) actionError = error.message || "请求失败";
  } finally {
    if (route === routeRevision) {
      submitting = false;
      await refresh();
    }
  }
}

initControls();
initCharts();
byId("viewer-session").addEventListener("change", () => {
  state = emptyState();
  viewerAnalysis = null;
  byId("sync-note").textContent = "正在读取所选记录…";
  render();
  refresh();
});
byId("live-alerts").addEventListener("click", () => selectView("alerts"));
byId("batch-start").addEventListener("click", () => runBatch("start"));
byId("batch-stop").addEventListener("click", () => runBatch("stop"));
byId("start").addEventListener("click", () => {
  const scene = byId("capture-scene").value;
  const duration = Number(byId("capture-duration").value);
  selectScope(scene);
  act("start", { scene, duration });
});
byId("stop").addEventListener("click", () => act("stop", {}));
byId("generate-diagnosis").addEventListener("click", () => act("independent-analysis", { session: state.session }));
byId("generate-diagnosis-overview").addEventListener("click", () => {
  selectReportTab("ai");
  if (state.independent_status !== "complete") act("independent-analysis", { session: state.session });
});
byId("replay").addEventListener("click", () => byId("replay-file").click());
byId("replay-file").addEventListener("change", (event) => {
  const file = event.target.files[0];
  if (file) {
    if (file.size > 512 * 1024 * 1024) {
      actionError = "记录超过 512 MiB，请按采集范围拆分后导入。";
      render();
    } else {
      selectScope("all");
      act("replay", file, "application/octet-stream");
    }
  }
  event.target.value = "";
});
window.addEventListener("resize", renderChart);
byId("show-enroll").addEventListener("click", () => {
  const form = byId("enroll-form");
  form.hidden = !form.hidden;
  byId("show-enroll").setAttribute("aria-expanded", String(!form.hidden));
  if (!form.hidden) byId("device-name").focus();
});
byId("enroll-form").addEventListener("submit", async event => {
  event.preventDefault();
  byId("enroll-error").hidden = true;
  byId("enroll-result").hidden = true;
  byId("enroll-submit").disabled = true;
  try {
    const response = await fetch("/api/enroll", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: byId("device-name").value.trim() }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error);
    byId("enroll-address").value = result.address;
    byId("enroll-code").value = result.code;
    byId("enroll-result").hidden = false;
    byId("enroll-code").focus();
    byId("enroll-code").select();
  } catch (error) {
    byId("enroll-error").textContent = error.message || "无法生成接入码";
    byId("enroll-error").hidden = false;
  } finally {
    byId("enroll-submit").disabled = false;
  }
});
window.addEventListener("hashchange", () => {
  routeDevice();
  refresh();
  byId("page-title").focus();
});
byId("page-title").tabIndex = -1;
routeDevice();
async function poll() {
  await refresh();
  setTimeout(poll, state.status === "running" && (activeDevice || readOnly) ? 500 : 1300);
}
poll();
