#!/usr/bin/env python3
"""本地靶场 1 启动器 —— 等价于 `python -m ctfpy.labs.mock_lab --port 8080`。"""
import sys

from ctfpy.labs.mock_lab import main

if __name__ == "__main__":
    sys.exit(main())
