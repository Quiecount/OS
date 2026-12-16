"""OpenAI-compatible chat transport, including local servers and streamed tool calls."""
import json
import re
import threading
import time
import urllib.request
from urllib.error import HTTPError
from urllib.parse import urlsplit

from .llm_review import _NoRedirect, _check_url, _config

DEFAULT_BASE = "https://dashscope.aliyuncs.com/compatible-mode/v1"


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


class Models:
    def __init__(self, path):
        self.lock = threading.Lock()
        self.path = path
        base, model, key = _config()
        self.current = dict(base=base if model else DEFAULT_BASE, model=model or "qwen-plus",
                            key=key if model else "", stream=True, tools=True, thinking="auto")
        if path.is_file():
            self.current = json.loads(path.read_text())

    def public(self):
        return {**{k: v for k, v in self.current.items() if k != "key"},
                "has_key": bool(self.current["key"]), "ready": ready(self.current)}

    def configure(self, data, save):
        from dashboard.devices import write_private
        with self.lock:
            base = data.get("base", "").strip().rstrip("/")
            model = data.get("model", "").strip()
            key = data.get("key", "").strip()
            _check_url(base)
            if (not re.fullmatch(r"[A-Za-z0-9_./:@+-]{1,128}", model) or len(base) > 512
                    or any(c.isspace() for c in base) or len(key) > 1024
                    or (key and not re.fullmatch(r"[!-~]+", key))):
                raise ValueError("检查模型名称、地址及密钥格式")
            if not key and base == self.current["base"] and not data.get("clear"):
                key = self.current["key"]
            choice = dict(base=base, model=model, key=key, stream=data.get("stream") is True,
                          tools=data.get("tools") is True, thinking=data.get("thinking", "auto"))
            if choice["thinking"] not in ("auto", "off", "on") or not ready(choice):
                raise ValueError("请为此服务填写密钥，本机模型可免密")
            if save:
                write_private(self.path, choice)
                self.current = choice
                return self.public()
        deadline = time.monotonic() + 45
        messages = [{"role": "user", "content": "Call ping once if available, then reply OK."}]
        message, _ = complete(choice, messages, [tool("ping", "Test connection", {})],
                              lambda *_: None, deadline)
        calls = message.get("tool_calls", [])
        if calls:
            if not choice["tools"] or len(calls) != 1 or calls[0]["function"]["name"] != "ping":
                raise ValueError("模型未按要求调用连接测试工具")
            messages.extend([message, {"role":"tool", "tool_call_id":calls[0]["id"], "content":"pong"}])
            final, _ = complete(choice, messages, [], lambda *_: None, deadline)
            if final.get("tool_calls") or not final.get("content", "").strip():
                raise ValueError("模型未能在工具调用后返回文字答复")
        return {"ok": True, "called": bool(calls)}


def ready(config):
    return bool(config["model"] and (config["key"] or urlsplit(config["base"]).hostname
                                     in ("localhost", "127.0.0.1", "::1")))


def tool(name, description, properties, required=()):
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": properties, "required": list(required),
                       "additionalProperties": False}}}


def supports_thinking(base, model):
    host = urlsplit(base).hostname
    return host == "api.deepseek.com" or (host == "open.bigmodel.cn" and model.lower().startswith("glm-5"))


def configure_output(payload, base, thinking, schema):
    bailian = (urlsplit(base).hostname or "").endswith(".aliyuncs.com")
    if schema and bailian and payload["model"].startswith("deepseek-v4.1-flash"):
        payload["response_format"] = {"type": "json_schema", "json_schema": {
            "name": "diagnosis", "strict": True, "schema": schema}}
    if supports_thinking(base, payload.get("model", "")):
        if thinking != "auto":
            payload["thinking"] = {"type": "enabled" if thinking == "on" else "disabled"}
        if thinking != "off":
            payload["max_tokens"] = 8192
    elif thinking != "auto" or bailian:
        payload["enable_thinking"] = thinking == "on"


def complete(config, messages, tools, emit, deadline, schema=None):
    if not ready(config):
        raise ValueError("请先配置模型")
    payload = {"model": config["model"], "messages": messages,
               "stream": config["stream"], "max_tokens": 2800}
    if config["tools"] and tools:
        payload["tools"] = tools
    configure_output(payload, config["base"], config["thinking"], schema)
    headers = {"Content-Type": "application/json"}
    if config["key"]:
        headers["Authorization"] = "Bearer " + config["key"]
    body = encode(payload).encode()
    if len(body) > 120000:
        raise ValueError("本轮证据已超出上下文预算，请缩小排查范围")
    request = urllib.request.Request(config["base"] + "/chat/completions", body, headers)
    _check_url(config["base"])
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ValueError("本轮分析已超时")
    try:
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(request, timeout=min(85, remaining)) as response:
            return decode(response, emit, deadline, supports_thinking(config["base"], config["model"]))
    except OverflowError:
        raise ValueError("模型用完输出额度，答复未完成。可关闭深度思考或缩小排查范围。") from None
    except HTTPError as error:
        raise ValueError(f"模型服务返回 HTTP {error.code}，请核对模型、密钥和工具设置") from None
    except OSError:
        raise ValueError("模型服务连接失败或超时，请检查地址与虚拟机网络") from None
    except (TypeError, ValueError, IndexError, KeyError, AttributeError):
        raise ValueError("模型返回格式异常或响应中断，可尝试关闭流式或工具调用") from None


def decode(response, emit, deadline, thinking_model=False):
    streaming = response.headers.get_content_type() == "text/event-stream"
    # 流式回复逐片重复元数据。分别限制传输字节和实际答复，避免长思考误触普通 JSON 上限。
    wire_limit = 8 * 1024 * 1024 if streaming and thinking_model else 512000
    chunks = response if streaming else [response.read(512001)]
    calls = {}
    continuation = []
    text = ""
    size = 0
    tokens = None
    finished = not streaming
    for raw in chunks:
        size += len(raw)
        if size > wire_limit or time.monotonic() > deadline:
            raise ValueError
        if streaming:
            if not raw.startswith(b"data:"):
                continue
            raw = raw[5:].strip()
            if raw == b"[DONE]":
                finished = True
                break
        part = json.loads(raw)
        if part.get("usage"):
            tokens = part["usage"].get("total_tokens")
        if not part.get("choices"):
            continue
        choice = part["choices"][0]
        if choice.get("finish_reason") in ("stop", "tool_calls"):
            finished = True
        if choice.get("finish_reason") == "length":
            raise OverflowError
        if choice.get("finish_reason") == "content_filter":
            raise ValueError
        delta = choice.get("delta") or choice.get("message") or {}
        if thinking_model and delta.get("reasoning_content"):
            continuation.append(delta["reasoning_content"])
        content = delta.get("content") or ""
        if content:
            text += content
            if len(text) > 24000:
                raise ValueError
            emit("delta", content)
        for index, call in enumerate(delta.get("tool_calls") or []):
            slot = calls.setdefault(call.get("index", index),
                                    {"id": "", "type": "function", "function": {"name": "", "arguments": ""}})
            slot["id"] += call.get("id") or ""
            for key in ("name", "arguments"):
                slot["function"][key] += call.get("function", {}).get(key) or ""
    if not finished or (not text.strip() and not calls):
        raise ValueError
    result = {"role": "assistant", "content": text}
    if calls:
        result["tool_calls"] = list(calls.values())
        # 工具续调所需字段仅在本次请求链中传递，不进入页面、历史记录或报告。
        if continuation:
            result["reasoning_content"] = "".join(continuation)
    if len(encode(result).encode()) > 512000:
        raise ValueError
    return result, tokens
