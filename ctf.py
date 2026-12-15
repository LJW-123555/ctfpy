"""入口脚本：PyCharm 里直接右键 Run 也行，命令行也行。

    python ctf.py go   http://127.0.0.1:8080/
    python ctf.py sqlx http://127.0.0.1:8080/check.php -p username,password
    python ctf.py solve http://127.0.0.1:8099/?file=index.php
    python ctf.py lab --port 8080

在 PyCharm 里没有参数时，改下面的 DEFAULT 即可一键跑。
"""
from __future__ import annotations

import sys

from veriweb.cli import main

# ---- PyCharm 直跑用：改这里 ----
DEFAULT = ["go", "http://127.0.0.1:8080/"]

if __name__ == "__main__":
    argv = sys.argv[1:] or DEFAULT
    raise SystemExit(main(argv))
