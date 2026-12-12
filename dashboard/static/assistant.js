"use strict";
const assistantView = (() => {
  const get = name => document.getElementById("a-" + name);
  const scenes = {cpu:"CPU 与调度", io:"I/O 延迟", mem:"内存与 OOM", syscall:"系统调用", lock:"锁竞争", net:"网络"};
  const names = {query_raw_events:"查询原始测量", get_top_processes:"进程峰值",
    get_status:"读取系统状态", get_process_info:"读取进程状态", collect_evidence:"实时补采",
    generate_repair_plan:"生成修复方案"};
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
    const params = new URLSearchParams({device, ...query});
    return "/api/agent/" + op + "?" + params;
  }
  function post(body) {
    return {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body)};
  }
  async function api(op, body, query) {
    const epoch = generation;
    const response = await fetch(url(op, query), body ? post(body) : {});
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
    get("export").disabled = active || !detail?.turns.length;
    get("repair").hidden = get("patrol").hidden = !live() || Boolean(reviewing);
    get("repair").disabled = active;
    get("patrol").textContent = patrol ? "停止巡检" : "开启巡检";
    get("model").textContent = config?.ready ? "模型 · " + config.model : "配置模型";
    get("info").textContent = session ? (live() ? "实时采集" : "文件分析") + "\n" + session : "等待采集";
  }
  function stopPatrol() {
    clearInterval(patrol);
    patrol = null;
  }
  function update(next, id, state) {
    const changed = next !== page || device !== id;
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
    if (changed || (refresh && !job)) attempt(load)();
    else if (refresh) controls();
  }
  async function load() {
    [data, config] = await Promise.all([api("history"), api("config")]);
    const options = data.sessions.filter(item => page === "assistant" || item.complete);
    if (page === "compare" && !session) session = data.chats.find(c => c.blind && c.completed)?.session || "";
    if (!options.some(item => item.name === session)) session = options[0]?.name || "";
    const menu = get(page === "assistant" ? "session" : "compare-session");
    menu.replaceChildren(...options.map(item => option((item.complete ? "" : "采集中 · ") +
        stamp(item.time) + " · " + item.name.slice(-8), item.name)));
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
  function inlineText(node, text) {
    const tokens = /\\([*#\x60\\])|\x60([^\x60\n]+)\x60|\*\*([^\n]+?)\*\*|\*([^\s*](?:[^*\n]*?[^\s*])?)\*/g;
    let offset = 0;
    for (const match of text.matchAll(tokens)) {
      node.append(text.slice(offset, match.index));
      const [, escaped, code, bold, italic] = match;
      if (escaped) node.append(escaped);
      else if (code) node.append(el("code", code));
      else if (bold) inlineText(node.appendChild(el("strong")), bold);
      else node.append(el("em", italic));
      offset = match.index + match[0].length;
    }
    node.append(text.slice(offset));
  }

  function formatReply(target, text) {
    const content = document.createDocumentFragment();
    const lines = text.replace(/\r\n?/g, "\n").split("\n");
    const cells = line => line.trim().replace(/^\||\|$/g, "").split("|").map(s => s.trim());
    const lists = [];
    let paragraph;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      const item = lines[i].match(/^(\s*)([-+*]|\d{1,6}[.)])\s+(.+)$/);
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
      if (fence) {
        const block = [];
        while (++i < lines.length && !lines[i].trim().startsWith(fence[1])) block.push(lines[i]);
        const pre = el("pre");
        pre.append(el("code", block.join("\n")));
        content.append(pre);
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
  function scrollEnd() {
    get("thread").scrollTop = get("thread").scrollHeight;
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
      const reply = bubble(false, turn.text, turn.model + " · " + turn.seconds + " s");
      reply.parentNode.append(button("查看本轮证据", () => evidence(turn.id)));
    }
    for (const plan of detail?.actions || []) actionCard(plan);
    controls();
    scrollEnd();
    if (detail?.turns.length) {
      if (detail.chat.blind) get("thread").append(button("与规则结果对比", () => selectView("compare")));
      await evidence(detail.turns.at(-1).id);
    }
  }
  async function evidence(turn) {
    const chat = selected;
    const report = await api("evidence", null, {chat,turn});
    if (chat !== selected) return;
    const box = get("evidence");
    box.replaceChildren(el("h3", "工具记录 · " + report.traces.length));
    for (const t of report.traces) box.append(fold(t.id + "  " + names[t.tool], t.data));
    box.append(el("h3", "测量指标 · " + report.evidence.length));
    for (const item of report.evidence) {
      box.append(fold(item.id + "  " + scenes[item.scene] + " · " + item.metric + "  " +
        item.peak + " " + item.unit, item));
    }
  }
  async function ask(blind = false) {
    if (job || !session || !config.ready) return;
    const question = get("prompt").value.trim();
    if (!blind && (!question || detail?.chat.blind)) return;
    const epoch = generation;
    const target = blind ? get("comparison") : get("progress");
    job = {device};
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
        get("prompt").value = "";
        scrollEnd();
      }
      let replyText = "";
      let pendingFrame = 0;
      await readStream(id, question, (type, text) => {
        if (epoch !== generation) return;
        if (type === "step") target.textContent = (names[text] || text) + " …";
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
      if (!blind && epoch === generation) get("prompt").value = question;
      throw e;
    } finally {
      job = null;
      if (page === "assistant" || page === "compare") {
        controls();
        await load();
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
      output.append(table, fold("Agent 测量证据",report.evidence));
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
    open("Agent 模型配置",el("p","适用于所有设备。发送问题、必要的历史上下文和脱敏测量至所选服务。密钥仅保存在虚拟机。"),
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
    open("设备记忆", el("p","日常对话参考最近三份会话摘要、修复结果与最近八条记忆。独立评测不读取这些内容。"),
      ...lines,note.label,button("保存记忆",async () => {
        await api("memory",{text:note.input.value});
        await load();
        memories();
      },"primary"));
  }
  function actionCard(plan) {
    const status = {pending:"待确认",applied:"已执行",restored:"已回滚",failed:"执行失败",
                    applying:"待核验",restoring:"回滚待核验"};
    const box = el("div",undefined,"a-action");
    box.append(el("strong",plan.program + " · PID " + plan.target.pid),
      el("p",plan.kind + "  " + plan.before + " → " + plan.after + " · " + status[plan.status]));
    for (const [name, result] of [["执行",plan.verification],["回滚",plan.rollback]]) {
      if (!result) continue;
      if (result.after) {
        const metric = result.evaluated_metric;
        const label = metric === "runq_ms" ? "调度等待 ms" : "读取字节";
        const delta = result.change_pct == null ? "" : "（变化 " + result.change_pct + "%）";
        box.append(el("p",name + "前后 · " + label + " " + (result.before[metric] ?? "—") +
          " → " + (result.after[metric] ?? "—") + delta));
      } else box.append(el("p",result.error));
      box.append(fold(name+"前后各 1 秒实测",result));
    }
    const rollback = ["applied","applying","restoring"].includes(plan.status);
    if (rollback || (live() && plan.status === "pending" && plan.expires*1000 > Date.now())) {
      const label = rollback ? "回滚" : "确认执行";
      box.append(button(label, () => {
        const order = rollback ? [plan.after,plan.before] : [plan.before,plan.after];
        const confirm = button(label + "并复测",async () => {
          confirm.disabled = true;
          try {
            await api(rollback?"rollback":"repair",{chat:selected,id:plan.id,confirm:true});
            get("dialog").close();
            await load();
          } finally {confirm.disabled = false;}
        },"primary");
        open(label + " · 中心虚拟机",el("p",plan.program+" · PID "+plan.target.pid),
          el("p",plan.kind+"  "+order.join(" → ")),el("p",rollback?"恢复原有调度设置。":plan.impact),confirm);
      }));
    }
    get("actions").append(box);
  }
  function init() {
    get("dialog").onclose = () => get("body").replaceChildren();
    get("close").onclick = () => get("dialog").close();
    get("model").onclick = attempt(settings);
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
      const pid = field("已观测测试进程 PID","","number");
      const kind = el("select");
      kind.ariaLabel = "操作类型";
      kind.append(option("降低 CPU 调度优先级","nice"),option("降低 I/O 优先级","ionice"));
      open("生成修复方案",pid.label,kind,button("预览", async () => {
        if (!selected) selected = (await api("new",{session})).chat;
        await api("plan",{chat:selected,pid:Number(pid.input.value),kind:kind.value});
        get("dialog").close();
        await load();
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
