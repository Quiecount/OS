"""Agent、独立分析和规则复核共用的模型校验与输出选项。"""
from urllib.parse import urlsplit


def ready(config):
    return bool(config["model"] and (config["key"] or urlsplit(config["base"]).hostname
                                     in ("localhost", "127.0.0.1", "::1")))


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
