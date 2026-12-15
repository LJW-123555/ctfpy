"""命令行入口：python ctf.py <子命令> ...

子命令：
  go       全流程（recon -> sqlx -> shop -> lfi -> webx），命中即停
  solve    模式库驱动（patterns.json）
  sqlx     指定参数做 UNION 注入
  lfi      文件包含
  shop     商城单字符
  webx     命令注入/SSTI/重定向/XSS/上传/弱口令/泄露
  formsql  表单拼接注入
  recon    指纹与线索
  lab      起本地靶场（PyCharm 里单独运行 mock_lab.py 也行）
"""
from __future__ import annotations

import argparse
import sys

from .lfi import LFI
from .recon import Recon
from .shop import Shop
from .solve import solve
from .sqlx import SQLi
from .util import Budget, Run, say, step, warn
from .web import Session
from .webx import WebX


def _split_params(text: str) -> tuple[str, str]:
    if not text:
        return "", ""
    parts = [x.strip() for x in text.replace("/", ",").split(",") if x.strip()]
    return (parts + ["", ""])[0], (parts + ["", ""])[1]


def _entry(url: str, html: str) -> str:
    """从表单 action 推出真正的入口地址。"""
    import re
    m = re.search(r"<form[^>]*action=['\"]?([^'\" >]+)", html or "", re.I)
    if not m:
        return url
    act = m.group(1)
    root = re.match(r"(https?://[^/]+)", url).group(1)
    if act.startswith("http"):
        return act
    if act.startswith("/"):
        return root + act
    return url.rsplit("/", 1)[0] + "/" + act


def cmd_go(url: str, budget: float) -> int:
    import re
    run = Run("go")
    bud = Budget(budget)
    sess = Session(timeout=8)
    step(f"全流程 {url}  预算 {int(budget)}s")
    info = Recon(url, out=run, sess=sess).run_all()
    if run.flags:
        run.report()
        return 0
    if info.get("dead"):
        warn("目标不可达/实例已过期，停止全流程")
        return 2
    page = info.get("page", "")
    params = info.get("params") or []
    entry = _entry(url, page)
    say(f"  入口 {entry}")

    p1 = next((p for p in params if p.lower() in ("username", "user", "uname", "name", "account")), "")
    p2 = next((p for p in params if "pass" in p.lower()), "")
    if p1 and bud.left() > 30:
        for method in ("get", "post"):
            SQLi(entry, p1, p2, method=method, budget=bud.left(), out=run, sess=sess).run_all()
            if run.flags:
                run.report()
                return 0
    # 商城：只有真的出现「数字.数字」价格表才跑
    if re.search(r"<td[^>]*>\s*\d+(?:\.\d+)?\s*</td>", page) and re.search(r"price|charge|购买|价格", page, re.I):
        if bud.left() > 40:
            Shop(entry if "/charge" in page else url, budget=min(90, bud.left()), out=run, sess=sess).run_all()
            if run.flags:
                run.report()
                return 0
    # 文件包含：参数名像包含点才跑
    lfi_param = next((p for p in params if re.search(r"file|path|page|include|tpl|view|src", p, re.I)), "")
    if lfi_param and bud.left() > 40:
        LFI(url, lfi_param, budget=min(120, bud.left()), out=run, sess=sess).run_all()
        if run.flags:
            run.report()
            return 0
    # —— 深度阶段：CMD / URL 类 / 下载 / XSS / CSRF / 上传 ——
    from .cmdi import Cmdi
    from .urlnav import UrlNav
    from .download import Download
    from .xss import XSS
    from .csrf import CSRF
    from .upload import Upload

    if bud.left() > 30:
        Cmdi(entry, budget=min(50, bud.left()), out=run, sess=sess).run_all()
        if run.flags:
            run.report(); return 0
    if bud.left() > 30:
        nav = UrlNav(entry, budget=min(40, bud.left()), out=run, sess=sess)
        nav.redirect(params)
        if run.flags:
            run.report(); return 0
        nav.ssrf(params)
        if run.flags:
            run.report(); return 0
    if bud.left() > 30:
        Download(url, budget=min(40, bud.left()), out=run, sess=sess).run_all()
        if run.flags:
            run.report(); return 0
    if bud.left() > 30:
        XSS(entry, budget=min(40, bud.left()), out=run, sess=sess).run_all()
        if run.flags:
            run.report(); return 0
    if bud.left() > 20:
        CSRF(url, budget=min(25, bud.left()), out=run, sess=sess).run_all()
        if run.flags:
            run.report(); return 0
    if re.search(r"type=['\"]?file", page, re.I) and bud.left() > 40:
        Upload(entry, budget=min(60, bud.left()), out=run, sess=sess).run_all()
        if run.flags:
            run.report(); return 0
    if bud.left() > 40:
        WebX(url, budget=min(150, bud.left()), out=run, sess=sess).run_all()
    run.report()
    return 0 if run.flags else 1


def main(argv: list[str] | None = None) -> int:
    from . import __version__
    ap = argparse.ArgumentParser(prog="ctfpy", description="CTF Web 自动化（纯 Python）")
    ap.add_argument("--version", action="version", version=f"ctfpy {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    p_go = sub.add_parser("go", help="全流程")
    p_go.add_argument("url")
    p_go.add_argument("--budget", type=float, default=300)

    p_solve = sub.add_parser("solve", help="模式库解题")
    p_solve.add_argument("url")
    p_solve.add_argument("--only", nargs="*", default=None, help="只跑这些模式名")
    p_solve.add_argument("--list", action="store_true")
    p_solve.add_argument("--budget", type=float, default=240)

    p_sql = sub.add_parser("sqlx", help="SQL 注入")
    p_sql.add_argument("url")
    p_sql.add_argument("-p", "--params", default="", help="用户参数,口令参数")
    p_sql.add_argument("-m", "--method", default="get", choices=["get", "post"])
    p_sql.add_argument("--budget", type=float, default=300)
    p_sql.add_argument("--extra", action="append", default=[],
                       help="额外固定字段，如 --extra submit=submit（表单按钮）")

    p_lfi = sub.add_parser("lfi", help="文件包含")
    p_lfi.add_argument("url")
    p_lfi.add_argument("-p", "--param", default="file")
    p_lfi.add_argument("--budget", type=float, default=200)

    p_shop = sub.add_parser("shop", help="商城单字符")
    p_shop.add_argument("url")
    p_shop.add_argument("--budget", type=float, default=120)

    p_webx = sub.add_parser("webx", help="Web 杂项")
    p_webx.add_argument("url")
    p_webx.add_argument("--budget", type=float, default=200)

    p_fs = sub.add_parser("formsql", help="表单拼接注入")
    p_fs.add_argument("url")
    p_fs.add_argument("-p", "--param", default="query")
    p_fs.add_argument("-m", "--method", default="post", choices=["get", "post"])
    p_fs.add_argument("--budget", type=float, default=120)

    p_re = sub.add_parser("recon", help="信息收集")
    p_re.add_argument("url")

    p_xss = sub.add_parser("xss", help="XSS 反射探测")
    p_xss.add_argument("url")
    p_xss.add_argument("-p", "--param", default="")
    p_xss.add_argument("-m", "--method", default="get", choices=["get", "post"])
    p_xss.add_argument("-d", "--data", default="", help="POST 体，如 a=1&b=2")
    p_xss.add_argument("--budget", type=float, default=90)

    p_csrf = sub.add_parser("csrf", help="CSRF / 会话校验")
    p_csrf.add_argument("url")
    p_csrf.add_argument("--budget", type=float, default=60)

    p_cmd = sub.add_parser("cmdi", help="命令注入")
    p_cmd.add_argument("url")
    p_cmd.add_argument("-p", "--param", default="")
    p_cmd.add_argument("-m", "--method", default="get", choices=["get", "post"])
    p_cmd.add_argument("-d", "--data", default="")
    p_cmd.add_argument("--budget", type=float, default=150)

    p_redir = sub.add_parser("redir", help="开放重定向")
    p_redir.add_argument("url")
    p_redir.add_argument("-p", "--param", default="")
    p_redir.add_argument("--budget", type=float, default=60)

    p_ssrf = sub.add_parser("ssrf", help="SSRF")
    p_ssrf.add_argument("url")
    p_ssrf.add_argument("-p", "--param", default="")
    p_ssrf.add_argument("--budget", type=float, default=90)

    p_up = sub.add_parser("upload", help="文件上传绕过")
    p_up.add_argument("url")
    p_up.add_argument("--field", default="")
    p_up.add_argument("--action", default="")
    p_up.add_argument("--budget", type=float, default=150)

    p_dl = sub.add_parser("download", help="任意文件下载 / 路径穿越")
    p_dl.add_argument("url")
    p_dl.add_argument("-p", "--param", default="")
    p_dl.add_argument("--budget", type=float, default=80)

    p_doc = sub.add_parser("doctor", help="连通性诊断（DNS/TCP/代理/HTTP）")
    p_doc.add_argument("url")

    sub.add_parser("selftest", help="自检：内置靶场跑全部模块")

    p_pk = sub.add_parser("pikachu", help="pikachu 靶场逐模块跑测")
    p_pk.add_argument("url")

    p_hub = sub.add_parser("hub", help="通用漏洞面探测（不认路径，认原理）")
    p_hub.add_argument("url")
    p_hub.add_argument("--budget", type=float, default=240)
    p_hub.add_argument("--pages", type=int, default=150)

    p_pl = sub.add_parser("plant", help="往靶场种 flag 再用漏洞取回（自证链路）")
    p_pl.add_argument("url")
    p_pl.add_argument("--flag", default=None, help="不填则随机生成 CTF2{p1kachu_demo_xxx}")
    p_pl.add_argument("--budget", type=float, default=300)
    p_pl.add_argument("--all", action="store_true", help="每种漏洞各植入/取回一个独立 flag")
    p_pl.add_argument("--pages", type=int, default=150)

    p_lab = sub.add_parser("lab", help="本地靶场说明")
    p_lab.add_argument("--port", type=int, default=8080)

    sub.add_parser("mcp", help="启动 MCP stdio server（给 agent 用）")
    p_sk = sub.add_parser("skills", help="列出 / 查看技能手册")
    p_sk.add_argument("name", nargs="?", default=None, help="技能名，省略则列出全部")
    p_cn = sub.add_parser("connect", help="打印把 ctfpy 接进 agent 的 MCP 配置")
    p_cn.add_argument("--client", default="generic",
                      choices=["generic", "claude-desktop", "claude-code",
                               "cursor", "vscode", "codex", "dsh", "trae-cn"])

    p_ars = sub.add_parser("arsenal", help="HexStrike 反向提取的外部工具目录（150 个工具）")
    p_ars.add_argument("query", nargs="?", default="", help="名称/分类/二进制/描述关键字；精确工具名会显示参数表")
    p_ars.add_argument("-c", "--category", default="", help="按分类过滤，如 web-vuln / network / binary")
    p_ars.add_argument("--available", action="store_true", help="只显示本机 PATH 上已有二进制的工具")
    p_ars.add_argument("--json", action="store_true", help="输出 JSON")

    p_ext = sub.add_parser("ext", help="在本地运行目录里的外部 CLI 工具（不经 shell）")
    p_ext.add_argument("--timeout", type=float, default=120)
    p_ext.add_argument("--target", default="", help="追加到 argv 末尾的目标")
    p_ext.add_argument("tool", help="工具目录名（如 nmap_scan）或唯一的 CLI 二进制名（如 nmap）")
    p_ext.add_argument("args", nargs=argparse.REMAINDER, help="传给工具的原始 CLI 参数（建议放在 -- 之后）")

    ap.add_argument("--proxy", default=None, help="强制走代理，如 http://127.0.0.1:7890")
    args = ap.parse_args(argv)
    if getattr(args, "proxy", None):
        import os as _os
        _os.environ["CTF_PROXY"] = args.proxy
        say(f"代理已启用: {args.proxy}")
    if not args.cmd:
        ap.print_help()
        return 2

    if args.cmd == "mcp":
        from .mcp_server import main as mcp_main
        return mcp_main([])

    if args.cmd == "skills":
        from .skills import get_skill, list_skills
        if args.name:
            sk = get_skill(args.name)
            if not sk:
                warn(f"未知技能: {args.name}")
                print("可用: " + ", ".join(x["name"] for x in list_skills()))
                return 1
            print(f"# {sk['title']} ({sk['name']})")
            print(sk["body"])
            return 0
        for sk in list_skills():
            print(f"{sk['name']:<18} {sk['description']}")
        return 0

    if args.cmd == "connect":
        from .connect import render_config
        print(render_config(args.client))
        return 0

    if args.cmd == "arsenal":
        import json
        from .arsenal import catalog_summary, list_tools
        rows, total = list_tools(query=args.query or "", category=args.category or "",
                                  available_only=bool(args.available))
        if args.json:
            print(json.dumps({"summary": catalog_summary(), "total": total, "matched": len(rows), "tools": rows},
                             ensure_ascii=False, indent=2))
            return 0
        summary = catalog_summary()
        say(f"HexStrike arsenal: {summary['total']} tools | CLI binaries: {summary['with_binary']} | "
            f"available here: {summary['available_now']} | matched: {len(rows)}")
        for r in rows:
            mark = "✓" if r.get("available") else "·"
            print(f"{mark} {r['name']:<34} {r['category']:<14} {(r.get('binary') or '-'):<20} {r['description'][:80]}")
        if not rows:
            warn("没有匹配的工具")
            return 1
        if len(rows) == 1 and rows[0].get("params") is not None:
            print("\nparams:")
            for p in rows[0]["params"]:
                print(f"  {p['name']} ({p.get('type')}, default={p.get('default')!r}): {p.get('description', '')}")
            print(f"\nendpoint: {rows[0].get('endpoint') or '-'}   binary: {rows[0].get('binary') or '-'}")
        return 0

    if args.cmd == "ext":
        import json
        from .arsenal import run_external
        arglist = list(args.args or [])
        if arglist and arglist[0] == "--":
            arglist = arglist[1:]
        verdict = run_external(args.tool, args=arglist, target=args.target or "", timeout=args.timeout)
        print(json.dumps(verdict, ensure_ascii=False, indent=2))
        return 0 if not verdict.get("error") else 1

    if args.cmd == "lab":
        import subprocess
        say(f"启动本地靶场: python -m ctfpy.labs.mock_lab --port {args.port}")
        return subprocess.call([sys.executable, "-m", "ctfpy.labs.mock_lab", "--port", str(args.port)])

    if args.cmd == "pikachu":
        from .pikachu import run_pikachu
        return run_pikachu(args.url)

    if args.cmd == "hub":
        from .hub import run_hub
        return 0 if run_hub(args.url, args.budget, args.pages) else 1

    if args.cmd == "plant" and getattr(args, "all", False):
        from .plant import run_plant_all
        return 0 if run_plant_all(args.url, args.budget, args.pages) else 1
    if args.cmd == "plant":
        from .plant import run_plant
        return 0 if run_plant(args.url, args.flag, args.budget) else 1

    if args.cmd == "selftest":
        from .selftest import selftest
        return selftest()

    url = args.url if args.url.startswith("http") else "http://" + args.url

    if args.cmd == "go":
        return cmd_go(url, args.budget)
    if args.cmd == "solve":
        if args.list:
            from .solve import load_patterns
            for p in load_patterns():
                print(f"{p['name']:<16} {p.get('desc','')}  <- {p.get('signal','') or '(总是)'}")
            return 0
        return 0 if solve(url, args.budget, args.only) else 1
    if args.cmd == "sqlx":
        p1, p2 = _split_params(args.params)
        extra = dict(x.split("=", 1) for x in args.extra if "=" in x)
        o = SQLi(url, p1, p2, method=args.method, budget=args.budget)
        o.extra = extra
        return 0 if o.run_all() else 1
    if args.cmd == "lfi":
        return 0 if LFI(url, args.param, budget=args.budget).run_all() else 1
    if args.cmd == "shop":
        return 0 if Shop(url, budget=args.budget).run_all() else 1
    if args.cmd == "webx":
        return 0 if WebX(url, budget=args.budget).run_all() else 1
    if args.cmd == "formsql":
        from .formsql import FormSQL
        return 0 if FormSQL(url, args.param, args.method, budget=args.budget).run_all() else 1
    if args.cmd == "xss":
        from .xss import XSS
        from .util import Run
        data = {kv.split("=", 1)[0]: kv.split("=", 1)[1] for kv in args.data.split("&") if "=" in kv}
        got = XSS(url, args.param, budget=args.budget, out=Run("xss"),
                  method=args.method, data=data).run_all()
        return 0 if got else 1
    if args.cmd == "csrf":
        from .csrf import CSRF
        from .util import Run
        CSRF(url, budget=args.budget, out=Run("csrf")).run_all()
        return 0
    if args.cmd == "cmdi":
        from .cmdi import Cmdi
        from .util import Run
        data = {kv.split("=", 1)[0]: kv.split("=", 1)[1] for kv in args.data.split("&") if "=" in kv}
        got = Cmdi(url, args.param, budget=args.budget, out=Run("cmdi"),
                   method=args.method, data=data).run_all()
        return 0 if got else 1
    if args.cmd == "redir":
        from .urlnav import UrlNav
        from .util import Run
        return 0 if UrlNav(url, args.param, budget=args.budget, out=Run("redir")).redirect() else 1
    if args.cmd == "ssrf":
        from .urlnav import UrlNav
        from .util import Run
        return 0 if UrlNav(url, args.param, budget=args.budget, out=Run("ssrf")).ssrf() else 1
    if args.cmd == "upload":
        from .upload import Upload
        from .util import Run
        return 0 if Upload(url, budget=args.budget, out=Run("upload"),
                           field=args.field, action=args.action).run_all().get("ok") else 1
    if args.cmd == "download":
        from .download import Download
        from .util import Run
        return 0 if Download(url, args.param, budget=args.budget, out=Run("download")).run_all().get("ok") else 1
    if args.cmd == "doctor":
        from .doctor import Doctor
        return 0 if Doctor(url).check() else 1
    if args.cmd == "recon":
        Recon(url).run_all()
        return 0
    warn("未知子命令")
    return 2
