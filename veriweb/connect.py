"""生成把 veriweb 接进各家 agent 的 MCP 配置片段（零依赖、纯 JSON/TOML 文本）。"""
from __future__ import annotations

import json

CLIENTS = (
    "generic", "claude-desktop", "claude-code", "cursor", "vscode", "codex", "dsh", "trae-cn",
)


def server_entry(name: str = "veriweb") -> dict:
    """stdio MCP server 条目（客户端启动已安装的 veriweb-mcp 命令）。"""
    return {"command": "veriweb-mcp", "args": []}


def render_config(client: str = "generic", name: str = "veriweb") -> str:
    """返回可直接粘贴的配置文本；未知客户端按 generic 处理。"""
    client = (client or "generic").lower()
    entry = server_entry(name)
    if client == "claude-code":
        return f"claude mcp add {name} -- veriweb-mcp"
    if client == "codex":
        return f'[mcp_servers.{name}]\ncommand = "veriweb-mcp"\nargs = []'
    if client == "vscode":
        return json.dumps({"servers": {name: entry}}, indent=2, ensure_ascii=False)
    return json.dumps({"mcpServers": {name: entry}}, indent=2, ensure_ascii=False)
