"""模式库驱动：patterns.json 里每条 = 名字 / 信号正则 / 动作。

加题型只改 JSON，不改代码：

    {"name": "my-type", "signal": "<input name=.id.>", "action": "custom",
     "cmd": "curl ..."}   # action=custom 时走 shell（Windows 上用 cmd /c）

内置动作：recon / sqlx / lfi / shop / webx / formsql / xss / cmdi / redir / ssrf /
         upload / download / csrf
"""
from __future__ import annotations

import json
import os
import re
import subprocess

from .util import Budget, Run, hit, say, step, warn
from .web import Session


def default_patterns_path() -> str:
    """解析模式库位置：VERIWEB_PATTERNS 环境变量 > 包内 data/patterns.json > 仓库根。"""
    env = os.environ.get("VERIWEB_PATTERNS")
    if env:
        return env
    pkg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "patterns.json")
    if os.path.exists(pkg):
        return pkg
    legacy = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "patterns.json")
    return legacy if os.path.exists(legacy) else pkg


def load_patterns(path: str | None = None) -> list[dict]:
    path = path or default_patterns_path()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data.get("patterns", [])


def _signals_text(sess: Session, url: str) -> str:
    r = sess.get(url)
    head = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
    return f"URL: {url}\n{head}\n\n{r.text}"


def _guess_params(sess: Session, url: str) -> tuple[str, str, str]:
    """返回 (entry, p1, p2)：优先表单 action，其次 URL 自带参数，其次空。"""
    page = sess.get(url).text
    form = sess.form(page)
    fields = [f for f in form["fields"] if f.lower() not in ("submit", "button", "csrf", "token")]
    if not fields:
        fields = re.findall(r"[?&]([A-Za-z_][A-Za-z0-9_]{0,20})=", url)
    p1 = next((f for f in fields if re.search(r"user|name|account|id", f, re.I)), fields[0] if fields else "")
    p2 = next((f for f in fields if re.search(r"pass|pwd", f, re.I)),
              fields[1] if len(fields) > 1 else "")
    act = form["action"]
    entry = url
    if act:
        root = re.match(r"(https?://[^/]+)", url).group(1)
        entry = act if act.startswith("http") else (root + act if act.startswith("/") else url.rsplit("/", 1)[0] + "/" + act)
    elif "?" in url:
        entry = url.split("?", 1)[0]
    return entry, p1, p2


def run_action(pat: dict, url: str, sess: Session, run: Run, budget: Budget) -> list[str]:
    action = pat.get("action", "")
    entry, p1, p2 = _guess_params(sess, url)
    left = max(30.0, budget.left())

    if action == "recon":
        from .recon import Recon
        Recon(url, out=run, sess=sess).run_all()
        return []
    if action == "sqlx":
        from .sqlx import SQLi
        method = pat.get("method", "post" if "password" in (p1 + p2).lower() else "get")
        return SQLi(entry, p1, p2, method=method, budget=left, out=run, sess=sess).run_all()
    if action == "lfi":
        from .lfi import LFI
        return LFI(url, p1 or "file", budget=left, out=run, sess=sess).run_all()
    if action == "shop":
        from .shop import Shop
        return Shop(url, budget=left, out=run, sess=sess).run_all()
    if action == "webx":
        from .webx import WebX
        return WebX(url, budget=left, out=run, sess=sess).run_all()
    if action == "formsql":
        from .formsql import FormSQL
        return FormSQL(entry, p1 or "query", budget=left, out=run, sess=sess).run_all()
    if action == "xss":
        from .xss import XSS
        got = XSS(url, p1, budget=left, out=run, sess=sess).run_all()
        return [g["payload"] for g in got]
    if action == "cmdi":
        from .cmdi import Cmdi
        Cmdi(entry, p1, budget=left, out=run, sess=sess).run_all()
        return list(run.flags)
    if action == "redir":
        from .urlnav import UrlNav
        UrlNav(entry, p1, budget=left, out=run, sess=sess).redirect()
        return []
    if action == "ssrf":
        from .urlnav import UrlNav
        UrlNav(entry, p1, budget=left, out=run, sess=sess).ssrf()
        return list(run.flags)
    if action == "upload":
        from .upload import Upload
        Upload(entry, budget=left, out=run, sess=sess).run_all()
        return list(run.flags)
    if action == "download":
        from .download import Download
        Download(entry, p1, budget=left, out=run, sess=sess).run_all()
        return list(run.flags)
    if action == "csrf":
        from .csrf import CSRF
        CSRF(url, budget=left, out=run, sess=sess).run_all()
        return []
    if action == "custom":
        cmd = pat.get("cmd", "")
        if not cmd:
            return []
        say(f"  执行自定义命令: {cmd}")
        shell = True
        out = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=left)
        print(out.stdout[-2000:])
        run.harvest(out.stdout)
        return list(run.flags)
    warn(f"未知动作 {action}")
    return []


def solve(url: str, budget: float = 240, only: list[str] | None = None,
          patterns_path: str | None = None, run: Run | None = None) -> list[str]:
    if not url.startswith("http"):
        url = "http://" + url
    run = run or Run("solve")
    bud = Budget(budget)
    sess = Session(timeout=8)
    pats = load_patterns(patterns_path)
    if only:
        want = {x.strip() for x in only}
        pats = [p for p in pats if p["name"] in want]

    step(f"模式库解题 {url}   共 {len(pats)} 条规则   预算 {int(budget)}s")
    text = _signals_text(sess, url)
    run.save("page.html", text)

    for p in pats:
        if bud.over(6):
            warn("预算用尽，停止")
            break
        sig = p.get("signal", "")
        if sig and not re.search(sig, text, re.I):
            continue
        say()
        print(f"-- [{p['name']}]  {p.get('desc', '')}（剩 {int(bud.left())}s）")
        try:
            got = run_action(p, url, sess, run, bud)
        except Exception as e:  # 单个模式失败不影响后面
            warn(f"{p['name']} 执行出错: {type(e).__name__}: {e}")
            continue
        if run.flags:
            hit(f"命中断点: {p['name']}")
            break
    run.report()
    return list(run.flags)
