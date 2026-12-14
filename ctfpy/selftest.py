"""自检：进程内起两个内置靶场，逐个模块跑一遍，打印 PASS/FAIL 表。

用法：
    python ctf.py selftest

任何一行 FAIL 都说明对应模块坏了 —— 不用等比赛现场踩坑。
"""
from __future__ import annotations

import os
import sys
import threading
import traceback
from http.server import ThreadingHTTPServer

from .util import Budget, Run, say

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_lab(name: str):
    """把项目根目录的 mock_lab*.py 当模块导入。"""
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    import importlib

    return importlib.import_module(name)


def _serve(handler, port: int = 0) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def selftest() -> int:
    lab1 = _load_lab("mock_lab")
    lab2 = _load_lab("mock_lab2")
    s1 = _serve(lab1.H)
    s2 = _serve(lab2.H)
    u1 = f"http://127.0.0.1:{s1.server_address[1]}"
    u2 = f"http://127.0.0.1:{s2.server_address[1]}"
    say(f"靶场1 {u1}   靶场2 {u2}")

    from .cmdi import Cmdi
    from .csrf import CSRF
    from .download import Download
    from .formsql import FormSQL
    from .lfi import LFI
    from .shop import Shop
    from .sqlx import SQLi
    from .upload import Upload
    from .urlnav import UrlNav
    from .xss import XSS

    rows: list[tuple[str, bool, str]] = []

    def case(name: str, fn, want_flag: bool = True):
        run = Run(name)
        note = ""
        try:
            got = fn(run)
            ok = bool(run.flags) if want_flag else bool(got)
            if run.flags:
                note = run.flags[0][:46]
        except Exception as e:  # noqa: BLE001
            ok = False
            note = f"{type(e).__name__}: {e}"
            traceback.print_exc()
        rows.append((name, ok, note))

    case("SQL 注入 GET", lambda r: SQLi(f"{u1}/check.php", "username", "password",
                                        budget=60, out=r, method="GET").run_all())
    case("SQL 注入 POST", lambda r: SQLi(f"{u1}/check.php", "username", "password",
                                         budget=60, out=r, method="POST").run_all())
    case("表单拼接注入", lambda r: FormSQL(f"{u1}/query.php", "query", "GET",
                                          budget=60, out=r).run_all())
    case("SQL 注入(关键字过滤)", lambda r: SQLi(f"{u1}/filter.php", "username", "password",
                                               budget=60, out=r).run_all())
    case("商城单字符", lambda r: Shop(f"{u1}/shop.php", budget=60, out=r).run_all())
    case("文件包含 iconv", lambda r: LFI(f"{u1}/lfi.php?file=index.php", "file",
                                        budget=40, out=r).run_all())
    case("XSS 反射", lambda r: XSS(f"{u2}/xss.php", "q", budget=30, out=r).run_all(),
         want_flag=False)
    case("命令注入", lambda r: Cmdi(f"{u2}/ping.php", "ip", budget=40, out=r).run_all(),
         want_flag=False)
    case("开放重定向", lambda r: UrlNav(f"{u2}/go.php", "url", budget=30, out=r).redirect(),
         want_flag=False)
    case("SSRF", lambda r: UrlNav(f"{u2}/fetch.php", "url", budget=40, out=r).ssrf(),
         want_flag=False)
    case("任意文件下载", lambda r: Download(f"{u2}/download.php", "file", budget=40,
                                            out=r).run_all(), want_flag=False)
    case("文件上传绕过", lambda r: Upload(f"{u2}/upload.php", budget=80, out=r).run_all().get("ok"),
         want_flag=False)
    case("CSRF", lambda r: CSRF(f"{u2}/profile.php", budget=30, out=r).run_all(),
         want_flag=False)

    s1.shutdown()
    s2.shutdown()

    print("\n  模块                 结果   说明")
    print("  " + "-" * 62)
    bad = 0
    for name, ok, note in rows:
        if not ok:
            bad += 1
        print(f"  {name:<18} {'PASS' if ok else 'FAIL':<6} {note}")
    print("  " + "-" * 62)
    print(f"  合计 {len(rows) - bad}/{len(rows)} 通过")
    return 0 if bad == 0 else 1
