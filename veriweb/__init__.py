"""veriweb —— 纯 Python 的 CTF Web 自动化工具箱（Windows/PyCharm 可直接跑）。

设计目标：
1. 零第三方依赖：只用标准库 urllib，装了 requests 也不强制用。
2. 每个检测器是一个独立模块，能在 PyCharm 里单击运行（都带 __main__ 演示）。
3. 规则数据化：patterns.json 描述「页面信号 -> 动作」，加题型不用改代码。
"""

__version__ = "1.3.0"
