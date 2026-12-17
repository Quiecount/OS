"use strict";
const assistantView = (() => {
  const viewer = document.body.dataset.viewer === "true";
  const auth = () => viewer ? {"X-View-Key":sessionStorage.getItem("viewKey") || ""} : {};
  let policy = "";
  const get = name => document.getElementById("a-" + name);
  const scenes = {cpu:"CPU 与调度", io:"I/O 延迟", mem:"内存与 OOM", syscall:"系统调用", lock:"锁竞争", net:"网络"};
  const names = {query_raw_events:"查询原始测量", get_top_processes:"进程峰值",
    get_status:"读取系统状态", get_process_info:"读取进程状态", collect_evidence:"实时补采",
    generate_repair_plan:"生成修复方案", read_repair_result:"读取本对话修复与复测记录"};
  let device, page, capture, data, selected, detail, config, comparison, job, patrol;
  let generation = 0;
  let session = "";
  const stamp = time => new Date(time * 1000).toLocaleString("zh-CN", {hour12:false});
  const option = (label, value) => new Option(label, value);

  function error(message = "") {
    if (get("dialog").open) get("result").textContent = message;
    else {
      get("error").hidden = !message;
      get("error").textContent = message;
    }
  }
  function attempt(action) {
    return async event => {
      event?.preventDefault();
      const epoch = generation;
      error();
      try { await action(event); }
      catch (e) { if (epoch === generation) error(e.message); }
    };
  }
  function button(text, fn, cls = "line-btn") {
    const b = el("button", text, cls);
    b.type = "button";
    b.onclick = attempt(fn);
    return b;
  }
  function open(title, ...children) {
    get("heading").textContent = title;
    get("body").replaceChildren(...children);
    get("result").textContent = "";
    get("dialog").showModal();
  }
  function field(title, value = "", type = "text") {
    const label = el("label", title);
    const input = el("input");
    input.type = type;
    input.value = value;
    input.autocomplete = "off";
    label.append(input);
    return {label, input};
  }
  function fold(title, content) {
    const box = el("details");
    box.append(el("summary", title), el("pre", JSON.stringify(content, null, 2)));
    return box;
  }
  function download(value, name) {
    const a = el("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], {type:"application/json"}));
    a.download = "osmedic-" + name + ".json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }
  function url(op, query) {
    const params = new URLSearchParams(viewer ? query : {device, ...query});
    return "/api/agent/" + op + "?" + params;
  }
  function post(body) {
    return {method:"POST", headers:{"Content-Type":"application/json", ...auth()}, body:JSON.stringify(body)};
  }
  async function api(op, body, query) {
    const epoch = generation;
    const response = await fetch(url(op, query), body ? post(body) : {headers:auth()});
    const value = await response.json();
    if (epoch !== generation) throw new Error("页面已切换");
    if (!response.ok) throw new Error(value.error);
    return value;
  }
  async function readStream(chat, question, write) {
    const response = await fetch(url("chat"), post({chat, question}));
    if (!response.ok) throw new Error((await response.json()).error);
    const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = "";
    for (;;) {
      const {value, done} = await reader.read();
      if (done) throw new Error("连接中断，请重新打开会话查看结果");
      buffer += value;
      const events = buffer.split("\n\n");
      buffer = events.pop();
      for (const packet of events) {
        const [title, payload] = packet.split("\n");
        const event = title.slice(7);
        const content = JSON.parse(payload.slice(6));
        if (event === "error") throw new Error(content);
        if (event === "done") return;
        write(event, content);
      }
    }
  }
  const live = () => device === "local" && capture?.session === session &&
    capture.mode === "live" && capture.status === "running";
  function controls() {
    const active = Boolean(job);
    const reviewing = detail?.chat.blind;
    get("send").disabled = active || !session || !config?.ready || Boolean(reviewing);
    get("prompt").disabled = active || Boolean(reviewing);
    get("session").disabled = get("compare-session").disabled = active;
    get("history").inert = active;
    get("eval").disabled = active || !session || !config?.ready;
    get("download").disabled = !comparison;
    get("new").disabled = active;
    get("delete").disabled = get("rename").disabled = active || !selected;
    get("export").hidden = viewer && !data?.export;
    get("export").disabled = active || !detail?.turns.length;
    get("repair").hidden = get("patrol").hidden = !live() || Boolean(reviewing);
    get("repair").disabled = active;
    get("patrol").textContent = patrol ? "停止巡检" : "开启巡检";
    get("model").textContent = config?.ready ? "模型 · " + config.model : "配置模型";
    const running = live() || (viewer && capture?.session === session && capture?.status === "running");
    get("info").textContent = session ? (running ? "采集中 · 每次提问读取最新测量" : "文件分析") + "\n" + session : "等待采集";
  }
  function stopPatrol() {
    clearInterval(patrol);
    patrol = null;
  }
  function update(next, id, state, access) {
    const nextPolicy = viewer ? JSON.stringify(access || {}) : "";
    const changed = next !== page || device !== id || nextPolicy !== policy;
    if (viewer && policy !== nextPolicy) {
      policy = nextPolicy;
      selected = detail = data = config = null;
      session = "";
      for (const name of ["thread","history","evidence","actions","session"]) get(name).replaceChildren();
      get("prompt").value = "";
    }
    if (viewer && changed && next === "assistant") session = state.session || "";
    const refresh = capture?.session !== state.session || capture?.status !== state.status;
    if (next === "overview" && state.session && capture?.session !== state.session && !job) {
      session = state.session;
      selected = detail = null;
    }
    capture = state;
    if (changed) {
      generation++;
      stopPatrol();
      if (get("dialog").open) get("dialog").close();
      get("error").hidden = true;
      if (device !== id) {
        session = "";
        selected = detail = comparison = data = null;
        get("prompt").value = "";
        for (const name of ["thread","history","evidence","actions","comparison","session","compare-session"]) {
          get(name).replaceChildren();
        }
      }
      device = id;
      page = next;
    }
    if (!["assistant","compare"].includes(page)) return;
    if (!live()) stopPatrol();
    if (viewer && refresh && !job && !access?.history) {
      session = state.session || "";
      selected = detail = null;
    }
    if (changed || (refresh && !job)) attempt(load)();
    else if (refresh) controls();
  }
  async function load() {
    [data, config] = await Promise.all([api("history"), api("config")]);
    const options = data.sessions.filter(item => page === "assistant" || item.complete);
    if (page === "compare" && !session) session = data.chats.find(c => c.blind && c.completed)?.session || "";
    if (!options.some(item => item.name === session)) {
      if (viewer && session && page === "assistant") error("该记录未授权，已切换至可用的本机记录。");
      session = options[0]?.name || "";
    }
    const menu = get(page === "assistant" ? "session" : "compare-session");
    menu.replaceChildren(...options.map(item => option((item.complete ? "" : "采集中 · ") +
        (item.archived ? "历史样本 · " : "") + stamp(item.time) + " · " + item.name.slice(-8), item.name)));
    if (!session) menu.add(option("暂无可用采集", ""));
    menu.value = session;
    if (page === "compare") await showCompare();
    else {
      if (selected && !data.chats.some(c => c.id === selected && c.session === session)) selected = null;
      await showChat(selected);
    }
    controls();
  }
  // Only build known elements. Probe strings and model output never become HTML.
  function measuredText(node, text) {
    const tokens = /(?<![\w.])(?:[ET]\d{1,6}(?!\w)|(?:PID|TID)\s*[=:：]?\s*\d+(?!\w)|[+-]?\d[\d,]*(?:\.\d+)?(?:[–~～至-]\d+(?:\.\d+)?)?\s?(?:[KMGT]?i?B(?:\/s)?|[µμunm]?s|秒钟?|毫秒|微秒|分钟|小时|次\/秒|次\/s|线程|%|％)(?![a-zA-Z]))/gi;
    let offset = 0;
    for (const m of text.matchAll(tokens)) {
      node.append(text.slice(offset, m.index));
      if (/^[ET]\d+$/.test(m[0])) {
        const ref = el("span", m[0], "reply-ref");
        ref.dataset.ref = m[0];
        node.append(ref);
      } else if (/^[pt]id/i.test(m[0])) node.append(el("code", m[0], "reply-pid"));
      else node.append(el("span", m[0], "reply-value"));
      offset = m.index + m[0].length;
    }
    node.append(text.slice(offset));
  }

  function inlineText(node, text) {
    const tokens = /\\([*#\x60\\])|\x60([^\x60\n]+)\x60|\*\*([^\n]+?)\*\*|\*([^\s*](?:[^*\n]*?[^\s*])?)\*/g;
    let offset = 0;
    for (const match of text.matchAll(tokens)) {
      measuredText(node, text.slice(offset, match.index));
      const [, escaped, code, bold, italic] = match;
      if (escaped) node.append(escaped);
      else if (code && /^[ET]\d+$/.test(code)) measuredText(node, code);
      else if (code) node.append(el("code", code));
      else if (bold) inlineText(node.appendChild(el("strong")), bold);
      else node.append(el("em", italic));
      offset = match.index + match[0].length;
    }
    measuredText(node, text.slice(offset));
  }

  // 长篇评测保留原文，按中文句界换段。命令、Markdown 行内格式不拆分。
  function prose(parent, text) {
    let part = "";
    const sentences = text.length > 150 && !/[*\x60]/.test(text) ? text.split(/(?<=[。；])/) : [text];
    for (const sentence of sentences) {
      if (part.length >= 75 || (part && part.length + sentence.length > 150)) {
        inlineText(parent.appendChild(el("p")), part);
        part = "";
      }
      part += sentence;
    }
    if (part) inlineText(parent.appendChild(el("p")), part);
  }

  function sceneBlock(parent, line) {
    const [scene, ...rest] = line.split(" · ");
    const section = parent.appendChild(el("section", undefined, "reply-scene"));
    const heading = section.appendChild(el("h3", scene));
    heading.tabIndex = -1;
    const body = rest.join(" · ").replace(/\s+\[([ET]\d+(?:,\s*[ET]\d+)*)\]$/, (_, refs) => {
      const group = heading.appendChild(el("span", undefined, "reply-refs"));
      for (const ref of refs.split(/,\s*/)) measuredText(group, ref);
      return "";
    });
    const title = body.match(/^([^：。；]{2,24})：(.+)$/);
    if (title) inlineText(section.appendChild(el("h4")), title[1]);
    prose(section, title ? title[2] : body);
  }

  function sceneIndex(body) {
    const sections = body.querySelectorAll(".reply-scene");
    if (sections.length < 2) return;
    const links = el("div", undefined, "reply-index");
    for (const section of sections) {
      const heading = section.querySelector("h3");
      links.append(button(heading.firstChild.textContent, () => {
        heading.focus({preventScroll:true});
        const thread = get("thread");
        thread.scrollTop += heading.getBoundingClientRect().top - thread.getBoundingClientRect().top - 12;
      }, "reply-jump"));
    }
    const lead = body.firstElementChild;
    if (lead?.matches(".reply-lead") && lead.textContent.length > 260 && lead.firstElementChild?.matches("p") && lead.children.length > 2) {
      const more = el("details", undefined, "reply-more");
      more.append(el("summary", "完整摘要与判断依据"), ...Array.from(lead.children).slice(1));
      lead.append(more);
    }
    body.prepend(links);
  }

  function formatReply(target, text) {
    const content = document.createDocumentFragment();
    const lines = text.replace(/\r\n?/g, "\n").split("\n");
    const cells = line => line.trim().replace(/^\||\|$/g, "").split("|").map(s => s.trim());
    const lists = [];
    let paragraph;
    const labels = [...Object.values(scenes), "网络服务延迟"].map(name => name + " · ");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      const item = lines[i].match(/^(\s*)([-+*]|\d{1,6}[.)、])\s+(.+)$/);
      if (item) {
        paragraph = null;
        const indent = item[1].length;
        const tag = item[2].length === 1 ? "ul" : "ol";
        while (lists.length && lists.at(-1).indent > indent) lists.pop();
        if (lists.at(-1)?.indent === indent && lists.at(-1).tag !== tag) lists.pop();
        if (lists.at(-1)?.indent !== indent) {
          const list = el(tag);
          if (tag === "ol") list.start = parseInt(item[2], 10);
          const parent = lists.at(-1)?.list.lastElementChild || content;
          parent.append(list);
          lists.push({list, indent, tag});
        }
        inlineText(lists.at(-1).list.appendChild(el("li")), item[3]);
        continue;
      }
      if (line) lists.length = 0;
      const heading = line.match(/^(#{1,6})\s*(.+)$/);
      const fence = line.match(/^(\x60{3,}|~{3,})/);
      const divider = lines[i + 1] || "";
      if (labels.some(label => line.startsWith(label))) {
        sceneBlock(content, line);
      } else if (/^建议核查[ ：:]/.test(line) && content.lastElementChild?.matches(".reply-scene")) {
        const check = content.lastElementChild.appendChild(el("div", undefined, "reply-check"));
        check.append(el("strong", "建议核查"));
        inlineText(check, line.slice(5).trim());
      } else if (fence) {
        const block = [];
        while (++i < lines.length && !lines[i].trim().startsWith(fence[1])) block.push(lines[i]);
        const pre = el("pre");
        const source = block.join("\n");
        pre.append(el("code", source));
        const box = el("div", undefined, "reply-code");
        const bar = el("div", line.slice(fence[1].length).trim().slice(0, 24) || "代码");
        bar.append(button("复制", async event => {
          const copy = event.currentTarget;
          try {
            await navigator.clipboard.writeText(source);
            copy.textContent = "已复制";
          } catch {
            copy.textContent = "请手动复制";
          }
          setTimeout(() => { copy.textContent = "复制"; }, 2000);
        }, "reply-copy"));
        box.append(bar, pre);
        content.append(box);
      } else if (heading) {
        const title = el(heading[1].length <= 2 ? "h3" : "h4");
        inlineText(title, heading[2].replace(/\s+#+$/, ""));
        content.append(title);
      } else if (line.includes("|") && divider.includes("|") &&
                 cells(divider).every(cell => /^:?-{2,}:?$/.test(cell))) {
        const wrap = el("div", undefined, "reply-table");
        const table = el("table");
        const header = table.createTHead().insertRow();
        for (const label of cells(line)) inlineText(header.appendChild(el("th")), label);
        const body = table.createTBody();
        i++;
        while (lines[i + 1]?.includes("|")) {
          const row = body.insertRow();
          for (const value of cells(lines[++i])) inlineText(row.insertCell(), value);
        }
        wrap.append(table);
        content.append(wrap);
      } else if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(line)) {
        content.append(el("hr"));
      } else if (line.startsWith(">")) {
        inlineText(content.appendChild(el("blockquote")), line.slice(1).trim());
      } else if (/^\*\*[^*]{1,80}\*\*$/.test(line) && content.childElementCount) {
        inlineText(content.appendChild(el("h4")), line.slice(2, -2));
      } else if (/^(?:核心结论|结论|初步判断|关键证据|建议核查|下一步|排查建议|修复建议|根因分析|判断依据|验证方法)[：:]/.test(line)) {
        const split = line.search(/[：:]/);
        const isLead = !content.childElementCount;
        const parent = isLead ? content.appendChild(el("div", undefined, "reply-lead")) : content;
        parent.append(el("h4", line.slice(0, split)));
        prose(parent, line.slice(split + 1).trim());
      } else if (/^(?:注意|风险提示|风险|警告|待核实|证据不足)[：:]/.test(line)) {
        inlineText(content.appendChild(el("blockquote")), line);
      } else if (line && !content.childElementCount && text.length > 150) {
        const lead = content.appendChild(el("div", undefined, "reply-lead"));
        prose(lead, line);
      } else if (line && line.length > 150) {
        prose(content, line);
      } else if (line) {
        if (!paragraph) paragraph = content.appendChild(el("p"));
        else paragraph.append(el("br"));
        inlineText(paragraph, line);
        continue;
      }
      paragraph = null;
    }
    target.replaceChildren(content);
  }

  function bubble(question, text, meta) {
    const row = el("div", undefined, question ? "ask" : "answer");
    const body = el("div");
    if (question) body.textContent = text;
    else formatReply(body, text);
    row.append(el("small", meta), body);
    get("thread").append(row);
    return row.lastChild;
  }
  function activity(body, turn) {
    const box = el("details", undefined, "a-path");
    const title = el("summary");
    const headline = el("span");
    headline.setAttribute("aria-live", "polite");
    const elapsed = el("time");
    const list = el("ol");
    const start = performance.now();
    box.open = !turn;
    title.append(headline, elapsed);
    box.append(title, list);
    body.before(box);
    const seconds = n => n < .01 ? "<0.01 s" : Number(n.toFixed(2)) + " s";
    let latest = [];
    function render(steps, interrupted = false) {
      latest = steps;
      const thread = get("thread");
      const atEnd = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 52;
      const label = step => names[step.label] || step.label;
      const failed = steps.filter(step => step.failed).length;
      box.dataset.state = interrupted ? "failed" : turn ? "done" : "working";
      headline.textContent = interrupted ? "诊断中断" : turn
        ? "诊断过程 · " + steps.length + " 步" + (failed ? " · " + failed + " 项未取得证据" : "")
        : label(steps.at(-1)) + "…";
      list.replaceChildren();
      steps.forEach((step, i) => {
        const last = i === steps.length - 1;
        const pending = !turn && last;
        const bad = step.failed || (pending && interrupted);
        const row = el("li", undefined, bad ? "miss" : pending ? "busy" : "");
        const main = el("div");
        main.append(el("span", label(step)));
        if (step.detail) main.append(el("small", step.detail));
        if (step.ref) main.append(turn ? button(step.ref, () => evidence(turn.id, step.ref), "reply-ref")
                                      : el("small", step.ref));
        const end = last ? turn?.seconds : steps[i+1].at;
        row.append(main, el("time", pending ? (bad ? "中断" : "进行中") : seconds(Math.max(0, end - step.at))));
        list.append(row);
      });
      if (!turn && atEnd) scrollEnd();
    }
    if (turn) {
      elapsed.textContent = seconds(turn.seconds);
      render(turn.steps);
      return;
    }
    render([{label:"读取原始测量", at:0}]);
    const tick = () => { elapsed.textContent = Math.floor((performance.now() - start)/1000) + " s"; };
    tick();
    const timer = setInterval(tick, 1000);
    return {render, finish(failed) {
      clearInterval(timer);
      if (failed) render(latest, true);
      else box.dataset.state = "done";
    }};
  }

  function scrollEnd() {
    get("thread").scrollTop = get("thread").scrollHeight;
  }
  function mechanismCards(items, turn) {
    const box = el("details", undefined, "a-mechanisms");
    const groups = new Map();
    for (const item of items) {
      if (!groups.has(item.name)) groups.set(item.name, []);
      groups.get(item.name).push(item);
    }
    box.append(el("summary", "机制核查与复测建议 · " + groups.size + " 项"));
    for (const group of groups.values()) {
      const m = group[0];
      const row = el("section");
      row.append(el("strong",scenes[m.scene] + " · " + m.name));
      for (const entry of group) {
        const obj = entry.subject || {};
        const target = [obj.major != null && obj.minor != null ? "设备 " + obj.major + ":" + obj.minor : "",
          obj.dport ? "端口 " + obj.dport : "",obj.comm,obj.pid ? "PID " + obj.pid : "",
          obj.line ? entry.scene + ".jsonl 第 " + obj.line + " 行" : ""].filter(Boolean);
        const link = turn == null ? el("code", entry.ref) :
          button(entry.ref, () => evidence(turn, entry.ref), "reply-ref");
        row.appendChild(el("small")).append(link, " " + target.join(" · "));
      }
      for (const [label, text] of [["核查",m.check],["试验",m.trial],["复测",m.verify]]) {
        const p = el("p");
        p.append(el("b", label), text);
        row.append(p);
      }
      box.append(row);
    }
    return box;
  }
  async function showChat(id) {
    if (selected !== id) stopPatrol();
    selected = id;
    const next = id ? await api("detail", null, {chat:id}) : null;
    if (selected !== id) return;
    detail = next;
    get("history").replaceChildren();
    for (const item of data.chats) {
      const label = item.blind && !item.completed ? "未完成评测" : item.title;
      const link = button(label, async () => {
        session = item.session;
        get("session").value = session;
        await showChat(item.id);
      }, "a-link");
      link.append(el("small", stamp(item.updated)));
      if (item.id === id) link.setAttribute("aria-current","true");
      get("history").append(link);
    }
    get("title").textContent = detail?.chat.title || "新对话";
    get("thread").replaceChildren();
    get("actions").replaceChildren();
    get("evidence").replaceChildren();
    get("progress").textContent = job ? "诊断处理中…" : "";
    if (!detail?.turns.length) {
      const welcome = el("div", undefined, "welcome");
      welcome.append(el("h2", session ? "想排查什么问题？" : "先开始一次采集"),
        el("p", session ? "从探针测量出发，按需查阅原始记录。" : "采集结束后也可以回来查看历史数据。"));
      if (detail?.chat.blind) {
        welcome.replaceChildren(el("h2","这次评测未完成"), el("p","可在对比页重新发起独立评测。"),
          button("前往诊断结果对比", () => selectView("compare")));
      }
      else if (!session) welcome.append(button("前往诊断总览", () => selectScope("all")));
      else if (!config.ready) welcome.append(button("配置模型", settings));
      else if (!detail?.chat.blind) {
        for (const q of ["检查六个场景，哪些异常值得关注？","查看 I/O 原始事件，等待发生在哪一层？","结合缺页与 RSS，判断是否存在内存压力。"]) {
          welcome.append(button(q, () => {get("prompt").value = q; get("prompt").focus();}, "suggest"));
        }
      }
      get("thread").append(welcome);
    }
    for (const turn of detail?.turns || []) {
      bubble(true, turn.question, stamp(turn.time));
      const reply = bubble(false, turn.text, turn.model + " · " + turn.seconds + " s" + (Number.isInteger(turn.tokens) ? " · " + turn.tokens + " tokens" : ""));
      if (turn.steps?.length) activity(reply, turn);
      sceneIndex(reply);
      for (const ref of reply.querySelectorAll(".reply-ref")) {
        const id = ref.dataset.ref;
        if (!turn.refs?.includes(id)) {
          ref.replaceWith(id);
          continue;
        }
        const link = button(id, () => evidence(turn.id, id), "reply-ref");
        link.setAttribute("aria-label", "查看本轮" + (id.startsWith("T") ? "工具记录 " : "测量证据 ") + id);
        ref.replaceWith(link);
      }
      if (turn.mechanisms?.length) reply.append(mechanismCards(turn.mechanisms, turn.id));
      reply.parentNode.append(button("查看本轮证据", () => evidence(turn.id)));
    }
    for (const plan of detail?.actions || []) actionCard(plan);
    controls();
    const thread = get("thread");
    const latest = Array.from(thread.querySelectorAll(".ask")).at(-1);
    if (latest) thread.scrollTop += latest.getBoundingClientRect().top - thread.getBoundingClientRect().top;
    if (detail?.turns.length) {
      if (detail.chat.blind) get("thread").append(button("与规则结果对比", () => selectView("compare")));
      await evidence(detail.turns.at(-1).id);
    }
  }
  let evidenceRequest = 0;
  async function evidence(turn, ref) {
    const chat = selected;
    const request = ++evidenceRequest;
    const report = await api("evidence", null, {chat,turn});
    if (chat !== selected || request !== evidenceRequest) return;
    const box = get("evidence");
    box.replaceChildren(el("h3", "工具记录 · " + report.traces.length));
    let match;
    function record(id, title, data) {
      const entry = fold(id + "  " + title, data);
      if (id === ref) match = entry;
      box.append(entry);
    }
    for (const t of report.traces) record(t.id, names[t.tool], t.data);
    box.append(el("h3", "测量指标 · " + report.evidence.length));
    for (const item of report.evidence) {
      record(item.id, scenes[item.scene] + " · " + item.metric + "  " +
        item.peak + " " + item.unit + (item.scope ? " · 对象或区间证据" : ""), item);
    }
    if (!ref) return;
    if (!match) return error("本轮没有 " + ref + " 对应的记录，无法核验此引用。");
    match.open = true;
    match.querySelector("summary").focus({preventScroll:true});
    match.scrollIntoView({block:"nearest"});
  }
  async function ask(blind = false) {
    if (job || !session || !config.ready) return;
    const question = get("prompt").value.trim();
    if (!blind && (!question || detail?.chat.blind)) return;
    const epoch = generation;
    const target = blind ? get("comparison") : get("progress");
    job = {device};
    let path, interrupted = false;
    controls();
    try {
      let id = selected;
      if (!id || blind) id = (await api("new", {session,blind})).chat;
      let reply;
      if (!blind) {
        selected = id;
        if (!detail?.turns.length) get("thread").replaceChildren();
        bubble(true, question, "你");
        reply = bubble(false, "", config.model);
        path = activity(reply);
        get("prompt").value = "";
        scrollEnd();
      }
      let replyText = "";
      let pendingFrame = 0;
      await readStream(id, question, (type, text) => {
        if (epoch !== generation) return;
        if (type === "activity" && path) {
          path.render(text);
          target.textContent = "";
        } else if (type === "step" && !path) target.textContent = (names[text] || text) + " …";
        if (type === "delta" && reply) {
          replyText += text;
          if (pendingFrame) return;
          pendingFrame = requestAnimationFrame(() => {
            pendingFrame = 0;
            if (!reply.isConnected || epoch !== generation) return;
            const thread = get("thread");
            const atEnd = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 40;
            formatReply(reply, replyText);
            if (atEnd) scrollEnd();
          });
        }
      });
      if (blind && epoch === generation) selected = null;
    } catch (e) {
      stopPatrol();
      if (!blind && epoch === generation) {
        interrupted = true;
        get("prompt").value = question;
      }
      throw e;
    } finally {
      path?.finish(interrupted);
      job = null;
      if (page === "assistant" || page === "compare") {
        controls();
        if (!interrupted || !path) await load();
      }
    }
  }

  async function showCompare() {
    comparison = null;
    const box = get("comparison");
    const entries = data.chats.filter(c => c.blind && c.session === session && c.completed);
    box.replaceChildren();
    if (!entries.length) {
      box.append(el("h2","独立评测"),el("p",!session ? "请先完成采集。" :
        "使用固定问题分析本次完整测量，再与规则结果逐场景对照。运行一次将调用当前模型。"));
      return;
    }
    const select = el("select");
    select.ariaLabel = "选择评测";
    entries.forEach(c => select.add(option(stamp(c.updated) + " · " + c.title, c.id)));
    if (entries.some(c => c.id === selected)) select.value = selected;
    const output = el("div");
    box.append(select,output);
    async function draw() {
      const chat = select.value;
      comparison = null;
      controls();
      output.textContent = "正在读取评测…";
      const report = await api("compare", null, {chat});
      if (chat !== select.value) return;
      comparison = report;
      output.replaceChildren(el("h2", report.model + " · " + report.seconds + " s"),
        el("p", report.session + " · PID 重合仅用于定位，根因需逐条核查。"));
      if (report.review === "unavailable") output.append(el("p", "补充复核未完成，当前展示首轮结果。"));
      if (report.review === "complete") output.append(el("p", "已独立复核首轮未覆盖的对象证据。"));
      if (report.unconfirmed) {
        output.append(el("p", "候选需引用同一对象的重复测量、历史区间统计或 OOM 记录。没有候选时仍需检查采集覆盖。"));
        for (const item of report.unconfirmed)
          output.append(fold("待核实 · " + scenes[item.scene] + " · " + item.evidence_ids.join(" / "), item));
      }
      const table = el("div", undefined, "a-matrix");
      for (const header of ["场景","规则引擎","Agent 候选","发现范围"]) table.append(el("strong",header));
      for (const row of report.rows) {
        table.append(el("strong",row.label));
        for (const items of [row.rule,row.agent]) {
          const cell = el("div");
          if (!items.length) cell.textContent = "—";
          for (const item of items) {
            cell.append(el("small",[item.type || item.refs.join(" · "), ...item.pids.map(pid=>"PID "+pid)].join("  ")),
                        el("p",item.text));
          }
          table.append(cell);
        }
        table.append(el("div",row.status));
      }
      output.append(table);
      if (report.mechanisms?.length) output.append(mechanismCards(report.mechanisms));
      output.append(fold("Agent 测量证据",report.evidence));
      controls();
    }
    select.onchange = attempt(draw);
    await draw();
  }

  function settings() {
    const presets = {"阿里云百炼":"https://dashscope.aliyuncs.com/compatible-mode/v1",
      "DeepSeek":"https://api.deepseek.com/v1","OpenAI":"https://api.openai.com/v1",
      "智谱":"https://open.bigmodel.cn/api/paas/v4",
      "火山引擎":"https://ark.cn-beijing.volces.com/api/v3",
      "Ollama（虚拟机）":"http://127.0.0.1:11434/v1","自定义兼容服务":""};
    const provider = el("select");
    provider.ariaLabel = "模型服务";
    Object.entries(presets).forEach(([name,address])=>provider.add(option(name,address)));
    provider.value = Object.values(presets).includes(config.base) ? config.base : "";
    const base = field("服务地址", config.base);
    const model = field("模型名称", config.model);
    const key = field("API Key", "", "password");
    key.input.autocomplete = "new-password";
    key.input.placeholder = config.has_key ? "同地址留空沿用已有密钥" : "本地模型可留空";
    const stream = field("流式回复", "", "checkbox");
    const tools = field("允许工具调用", "", "checkbox");
    const clear = field("移除已保存密钥（本地模型）", "", "checkbox");
    stream.input.checked = config.stream;
    tools.input.checked = config.tools;
    const thinking = el("select");
    thinking.ariaLabel = "深度思考";
    thinking.append(option("思考模式 · 自动","auto"), option("启用 enable_thinking","on"), option("关闭 enable_thinking","off"));
    thinking.value = config.thinking;
    provider.onchange = () => {
      base.input.value = provider.value;
      model.input.value = key.input.value = "";
    };
    base.input.oninput = () => {key.input.value = "";};
    async function configure(save) {
      get("result").textContent = "正在连接…";
      const result = await api(save ? "config" : "test", {base:base.input.value, model:model.input.value,
        key:key.input.value, stream:stream.input.checked, tools:tools.input.checked,
        clear:clear.input.checked, thinking:thinking.value});
      if (save) {
        config = result;
        get("dialog").close();
        controls();
        if (page === "assistant") await showChat(selected);
      } else get("result").textContent = result.called ? "连接成功，已验证工具调用" : "连接成功，本次无工具调用";
    }
    open("Agent 模型配置",el("p",viewer ? "仅用于你的接入端。密钥保存在本机虚拟机，问题、对话上下文和脱敏测量直接发给你选择的模型服务。请勿填写密码等敏感信息。" : "适用于所有设备。发送问题、必要的历史上下文和脱敏测量至所选服务。密钥仅保存在虚拟机。"),
      provider, base.label, model.label, key.label, stream.label, tools.label, thinking, clear.label,
      button("测试连接",()=>configure(false)),button("保存配置",()=>configure(true),"primary"));
  }
  function memories() {
    const note = field("偏好或排查经验");
    const lines = data.notes.map(item => {
      const p = el("p",item.text);
      p.append(button("删除",async () => {
        await api("memory",{remove:item.id});
        await load();
        memories();
      }));
      return p;
    });
    open("设备记忆", el("p",viewer ? "本机独立保存。问答仅使用当前对话和最近八条主动保存的记忆，不导入主机或其他对话的摘要。" : "日常对话参考最近三份会话摘要、修复结果与最近八条记忆。独立评测不读取这些内容。"),
      ...lines,note.label,button("保存记忆",async () => {
        await api("memory",{text:note.input.value});
        await load();
        memories();
      },"primary"));
  }
  const metrics = {cpu_pct:"目标单核占用 (%)", runq_ms_s:"目标排队 (ms/s)", io_mib_s:"目标读写 (MiB/s)",
    peer_cpu_pct:"对照单核占用 (%)", peer_runq_ms_s:"对照排队 (ms/s)", peer_io_mib_s:"对照读写 (MiB/s)"};
  const outcomes = {improved:"观察到改善", unchanged:"无明确收益", worse:"对照指标恶化",
    unverified:"无法验证", restored:"已核对回滚配置", measuring:"复测进行中"};

  function verification(box, name, result, kind) {
    if (!result.outcome) {
      box.append(fold(name + "前后各 1 秒实测（旧版）", result));
      return;
    }
    const panel = box.appendChild(el("section", undefined, "a-verdict"));
    panel.dataset.outcome = result.outcome;
    panel.append(el("strong", name + " · " + outcomes[result.outcome]));
    if (result.before?.windows && result.after?.windows) {
      panel.append(el("small", name === "回滚" ? "调整后 → 回滚后 · 各 3 窗中位数" : "执行前 → 调整后 · 各 3 窗中位数"));
    }
    if (result.before?.windows && result.after) {
      const keys = kind === "nice" ? ["cpu_pct","runq_ms_s","peer_cpu_pct","peer_runq_ms_s"] : ["io_mib_s","peer_io_mib_s"];
      for (const key of keys) {
        if (!(key in result.before) || !(key in result.after)) continue;
        const primary = result.evaluated_metric === key;
        const delta = primary && result.change_pct != null ? " (" + (result.change_pct > 0 ? "+" : "") + result.change_pct + "%)" : "";
        panel.append(el("small", metrics[key]), el(primary ? "strong" : "span",
          result.before[key] + " → " + result.after[key] + delta));
      }
    }
    panel.append(el("p", result.conclusion), fold(name === "回滚" ? "调整后与回滚后样本" : "查看前后各 3 秒样本", result));
  }

  function actionCard(plan) {
    const status = {pending:"待确认",applied:"已执行",restored:"已回滚",failed:"执行失败",
                    applying:"待核验",restoring:"回滚待核验"};
    const box = el("div",undefined,"a-action");
    const comparison = plan.peer ? "对照 · " + (plan.peer.comm || "") + " PID " + plan.peer.pid : "未指定对照进程";
    const expired = plan.status === "pending" && (!plan.preview || !live() || plan.expires*1000 <= Date.now());
    box.append(el("strong",plan.program + " · PID " + plan.target.pid),
      el("p",plan.kind + "  " + plan.before + " → " + plan.after + " · " + (expired ? "已失效" : status[plan.status])));
    if (plan.preview) {
      box.append(el("small", comparison), el("p", plan.goal), fold("方案生成时的实测", plan.preview));
    }
    let results = box;
    if (plan.status === "restored" && plan.verification?.outcome) {
      results = box.appendChild(el("details", undefined, "a-restored"));
      const v = plan.verification;
      const delta = v.change_pct == null ? "" : " (" + v.change_pct + "%)";
      results.append(el("summary", "调整时" + outcomes[v.outcome] + delta + " · 查看复测"));
    }
    if (plan.verification) verification(results, "执行", plan.verification, plan.kind);
    if (plan.rollback) verification(results, "回滚", plan.rollback, plan.kind);
    const rollback = ["applied","applying","restoring"].includes(plan.status);
    if (rollback || (!expired && plan.status === "pending")) {
      const label = rollback ? "回滚" : "确认执行";
      box.append(button(label, () => {
        const chat = selected;
        const order = rollback ? [plan.after,plan.before] : [plan.before,plan.after];
        const confirm = button(label + "并复测",async () => {
          confirm.disabled = true;
          stopPatrol();
          get("result").textContent = rollback ? "正在恢复原设置并复测…" : "正在采集基线、调整并复测，约需 6 秒…";
          try {
            await api(rollback?"rollback":"repair",{chat,id:plan.id,confirm:true});
            get("dialog").close();
            await load();
            get("actions").firstElementChild?.scrollIntoView({block:"nearest"});
          } finally {confirm.disabled = false;}
        },"primary");
        open(label + " · 中心虚拟机",el("p",plan.program+" · PID "+plan.target.pid),
          el("p",comparison), el("p",plan.kind+"  "+order.join(" → ")),
          el("p",rollback?"恢复原有调度设置。":plan.impact),el("p",plan.goal || ""),confirm);
      }));
    }
    get("actions").append(box);
  }
  function init() {
    get("dialog").onclose = () => get("body").replaceChildren();
    get("close").onclick = () => get("dialog").close();
    get("model").onclick = attempt(settings);
    get("usage").hidden = !viewer;
    get("usage").onclick = attempt(async () => {
      const info = await api("usage");
      const titles = {new:"创建对话", chat:"提问", memory:"编辑记忆", rename:"重命名", delete:"删除对话",
        config:"保存模型", test:"测试连接", evidence:"查看证据", detail:"查看对话", report:"导出报告", denied:"未开放操作"};
      const log = el("div", undefined, "audit-list");
      for (const row of info.recent) log.append(el("p", stamp(row.at) + " · " + (titles[row.op] || row.op)
        + (row.ok ? "" : " · 未完成") + (row.session ? " · " + row.session.slice(-8) : "")
        + (Number.isInteger(row.tokens) ? " · " + row.tokens + " tokens" : "")));
      open("本机用量与操作记录", el("h3", "已完成 " + info.turns + " 次问答 · 已知用量 " + info.tokens.toLocaleString() + " tokens"),
        el("p", "共 " + info.metered + " 次有完整用量。未计入模型未回传用量、连接测试和失败请求，费用以提供商账单为准。"),
        el("h3", "最近操作"), log);
    });
    get("memory").onclick = attempt(memories);
    get("new").onclick = attempt(() => {
        session = get("session").value;
      get("session").value = session;
      get("prompt").value = "";
      return showChat(null);
    });
    get("session").onchange = attempt(() => {
      stopPatrol();
      session = get("session").value;
      return showChat(null);
    });
    get("compare-session").onchange = attempt(async () => {
      session = get("compare-session").value;
      await showCompare();
      controls();
    });
    get("rename").onclick = attempt(() => {
      const title = field("对话名称",detail.chat.title);
      open("重命名",title.label,button("保存",async () => {
        await api("rename",{chat:selected,title:title.input.value});
        get("dialog").close();
        await load();
      },"primary"));
    });
    get("delete").onclick = attempt(() => open("删除这段对话？",el("p","删除对话及其分析结果，保留原始采集与操作审计。"),
      button("确认删除",async () => {
        stopPatrol();
        await api("delete",{chat:selected});
        get("dialog").close();
        selected = null;
        await load();
      },"primary")));
    get("form").onsubmit = attempt(()=>ask());
    get("prompt").onkeydown = e => {
      if (e.key==="Enter" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        get("form").requestSubmit();
      }
    };
    get("eval").onclick = attempt(()=>ask(true));
    get("download").onclick = () => download(comparison, "comparison");
    get("export").onclick = attempt(async ()=>download(await api("report", null, {chat:selected}),"diagnosis"));
    get("repair").onclick = attempt(() => {
      const pid = field("调低优先级的后台测试进程 PID","","number");
      const peer = field("受影响的对照进程 PID（可选）","","number");
      const kind = el("select");
      kind.ariaLabel = "操作类型";
      kind.append(option("降低 CPU 调度优先级","nice"),option("降低 I/O 优先级","ionice"));
      open("生成修复方案",el("p","请先核实竞争关系。对照进程只读测量，不修改优先级。"),
        pid.label,kind,peer.label,el("small","前后各测 3 秒。对照指标改善至少 20% 才提示收益，无对照时只核实配置和目标变化。"),
        button("预览", async () => {
        get("result").textContent = "正在核对进程身份与实时负载…";
        if (!selected) selected = (await api("new",{session})).chat;
        await api("plan",{chat:selected,pid:Number(pid.input.value),kind:kind.value,
          peer_pid:peer.input.value ? Number(peer.input.value) : null});
        get("dialog").close();
        await load();
        get("actions").firstElementChild?.scrollIntoView({block:"nearest"});
      },"primary"));
    });
    get("patrol").onclick = attempt(() => {
      if (patrol) stopPatrol();
      else open("开启 15 秒巡检",el("p","采集期间每 15 秒调用一次当前模型。离开页面或采集结束后自动停止。"),
        button("开启",() => {
          get("dialog").close();
          patrol = setInterval(attempt(async () => {
            if (!live()) return stopPatrol();
            if (job || get("prompt").value || get("dialog").open) return;
            get("prompt").value = "巡检最近 15 秒探针测量，指出值得关注的变化与证据。";
            await ask();
          }),15000);
          controls();
        },"primary"));
      controls();
    });
  }
  init();
  return {update};
})();
