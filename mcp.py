#!/usr/bin/env python3
"""ctfpy MCP server —— 以 stdio 方式启动，供 Claude Desktop / Cursor / Cline 等 agent 调用。

    python mcp.py

Claude Desktop 配置（claude_desktop_config.json）：
    {
      "mcpServers": {
        "ctfpy": {"command": "python", "args": ["F:/path/to/ctfpy/mcp.py"]}
      }
    }

Cursor / Cline：新增 MCP server，command 填 python，args 填本文件绝对路径。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ctfpy.mcp_server import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
