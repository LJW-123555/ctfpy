"""信息收集：指纹、响应头、表单/参数、HTML 注释里的源码、robots、软 404 基线。"""
from __future__ import annotations

import hashlib
import re
import time

from .util import Run, hit, say, step, trim, warn
from .web import Session


class Recon:
    def __init__(self, url: str, out: Run | None = None, sess: Session | None = None):
        self.url = url
        self.run = out or Run("recon")
        self.s = sess or Session(timeout=8, follow=False)

    def run_all(self) -> dict:
        step(f"信息收集 {self.url}")
        r = self.s.get(self.url)
        for _ in range(2):
            if r.status != 0:
                break
            say("  ! 首次连接失败，1 秒后重试（实例刚起时常见）…")
            time.sleep(1.0)
            r = self.s.get(self.url)
            if r.status:
                hit(f"  重试成功 HTTP {r.status}  {r.len}B")
        say(f"  HTTP {r.status}  {r.len}B")
        if r.status == 0:
            warn(f"连接失败：{r.error}")
            warn("实例过期 / 地址错 / 网络不通 / WAF 拦 UA —— 换地址再试，不再往下空跑")
            return {"page": "", "form": {"action": "", "method": "get", "fields": []},
                    "params": [], "baseline": (0, 0), "dead": True}
        for k in ("Server", "X-Powered-By", "Set-Cookie", "Content-Type", "Location"):
            v = r.header(k)
            if v:
                say(f"  {k}: {trim(v, 120)}")
        title = re.search(r"<title>([^<]*)", r.text, re.I)
        say(f"  标题: {title.group(1).strip() if title else '无'}")
        form = self.s.form(r.text)
        say(f"  表单: {form['method'].upper()} {form['action'] or '(本页)'}  字段 {form['fields'] or '无'}")
        params = sorted(set(form["fields"]) | set(re.findall(r"[?&]([A-Za-z_][A-Za-z0-9_]{0,20})=", self.url)))
        say(f"  参数: {' '.join(params) or '无'}")

        # HTML 注释（很多题把源码/提示塞注释里）
        notes = re.findall(r"<!--(.*?)-->", r.text, re.S)
        if notes:
            blob = "\n".join(n.strip() for n in notes)
            self.run.save("comments.txt", blob)
            say(f"  HTML 注释 {len(notes)} 段 -> comments.txt")
            if re.search(r"\$_GET|\$_POST|include|system|exec|flag", blob):
                say("  ! 注释里像有源码/提示，重点看 comments.txt")

        # 页面里出现的 PHP 变量名
        vars_ = sorted(set(re.findall(r"\$_(\w+)\[['\"]?(\w+)", r.text)))
        if vars_:
            say("  页面内 $_x[y]: " + " ".join(f"${a}[{b}]" for a, b in vars_))

        # 软 404 基线
        code, length = self.s.baseline(self.url)
        say(f"  软404基线: {code} {length}B（以下判定都以此为参照）")

        # robots / 常见文件
        root = re.match(r"(https?://[^/]+)", self.url).group(1)
        for c in ("robots.txt", "flag.php", "flag.txt", ".git/HEAD"):
            rr = self.s.get(f"{root}/{c}")
            if rr.status == 200 and rr.len and rr.len != length:
                say(f"  可达: {root}/{c}  {rr.len}B")
                self.run.save(c.replace("/", "_"), rr.text)

        self.run.save("page.html", r.text)
        say(f"  页面 md5: {hashlib.md5(r.text.encode('utf-8', 'replace')).hexdigest()[:12]}")
        say(f"  产物 {self.run.dir}")
        return {"page": r.text, "form": form, "params": params, "baseline": (code, length)}
