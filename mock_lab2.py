#!/usr/bin/env python3
"""本地靶场 2 启动器 —— 等价于 `python -m ctfpy.labs.mock_lab2 --port 8085`。"""
import sys

from ctfpy.labs.mock_lab2 import main

if __name__ == "__main__":
    sys.exit(main())
