"""CSRF 检测：表单 token / SameSite / Referer 校验 / 一次性 nonce，并直接生成可自提交的 PoC。

判据（任一成立即视为"可能可利用"）：
  1) 有状态变更表单（method=post，或含 password/email/money/role 之类字段）但没有任何 token 字段
  2) 全站 Cookie 没有 SameSite=Strict/Lax（缺省在老浏览器等同 None）
  3) 去掉 Referer/Origin 后请求仍然成功（说明没做来源校验）
"""
from __future__ import annotations

import html as htmllib
import re
import urllib.parse

from .util import hit, say, step, trim, warn
from .web import Session, strip_param

TOKEN_RE = re.compile(r"(csrf|xsrf|token|authenticity|nonce|_token|formhash|verify)", re.I)
SENSITIVE_RE = re.compile(
    r"(pass|pwd|email|mail|phone|mobile|money|amount|price|role|admin|delete|remove|transfer|"
    r"update|edit|avatar|upload|comment|post|send|invite|bind|pay|order|address)", re.I
)
FORMS_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
INPUT_RE = re.compile(r"<(input|textarea|select)\b([^>]*)>", re.I)
ATTR_RE = re.compile(r"([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))")


def parse_forms(page: str, base: str) -> list[dict]:
    forms = []
    for m in FORMS_RE.finditer(page):
        tag = m.group(0)[:m.group(0).find(">") + 1]
        action = ""
        am = re.search(r"action\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", tag, re.I)
        if am:
            action = next(g for g in am.groups() if g is not None)
        method = "get"
        mm = re.search(r"method\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", tag, re.I)
        if mm:
            method = (next(g for g in mm.groups() if g is not None) or "get").lower()
        action = urllib.parse.urljoin(base, action or base)
        fields = []
        for im in INPUT_RE.finditer(m.group(1)):
            attrs = {k.lower(): (a or b or c) for k, a, b, c in ATTR_RE.findall(im.group(2))}
            name = attrs.get("name", "")
            if not name:
                continue
            fields.append({"name": name, "type": (attrs.get("type") or "text").lower(),
                           "value": attrs.get("value", "")})
        forms.append({"action": action, "method": method, "fields": fields,
                      "html": m.group(0)})
    return forms


class CSRF:
    def __init__(self, url: str, budget: float = 40, out=None, sess: Session | None = None):
        self.url = url
        self.sess = sess or Session(follow=False)
        self.out = out

    def run_all(self) -> dict:
        step(f"CSRF / 会话校验 {self.url}")
        r = self.sess.get(self.url)
        page = r.text
        forms = parse_forms(page, r.url or self.url)
        say(f"  表单 {len(forms)} 个")
        findings = []
        for f in forms:
            names = [x["name"] for x in f["fields"]]
            tokens = [n for n in names if TOKEN_RE.search(n)]
            sens = [n for n in names if SENSITIVE_RE.search(n)]
            state_change = f["method"] == "post" or bool(sens) or "password" in " ".join(names).lower()
            risk = state_change and not tokens
            say(f"  - {f['method'].upper()} {trim(f['action'], 70)}  字段 {names[:8]}")
            if tokens:
                say(f"    有 token 字段 {tokens}")
            elif state_change:
                warn(f"    无 token 的状态变更表单（敏感字段 {sens[:4]}）")
                findings.append({"type": "no-token", "form": f})
                self._write_poc(f)
            # 值回填：hidden 之外留空，PoC 才是活的
        # cookie SameSite
        sc = r.header("set-cookie")
        if sc:
            ss = re.search(r"(?i)samesite\s*=\s*([a-z]+)", sc)
            say(f"  Set-Cookie SameSite: {ss.group(1) if ss else '未设置'}")
            if not ss or ss.group(1).lower() not in ("strict", "lax"):
                warn("Cookie 未限制 SameSite，跨站请求会带上会话")
                findings.append({"type": "samesite", "value": ss.group(1) if ss else ""})
        # Referer 校验
        for f in forms[:3]:
            if f["method"] != "post":
                continue
            data = {x["name"]: (x["value"] or "1") for x in f["fields"] if x["type"] != "submit"}
            a = self.sess.post(f["action"], data=data, headers={"Referer": self.url})
            b = self.sess.post(f["action"], data=data, headers={"Referer": "http://evil.example/"})
            if a.status and a.status == b.status and abs(a.len - b.len) < 32:
                warn(f"    去掉/伪造 Referer 无差异（{f['action']} 可能没做来源校验）")
                findings.append({"type": "referer", "action": f["action"]})
            break
        if findings:
            hit(f"CSRF 可疑点 {len(findings)} 处，PoC 已写入 csrf_poc.html")
        else:
            say("  未发现明显 CSRF 缺陷（也许有 token / SameSite / 来源校验）")
        return {"findings": findings, "forms": len(forms)}

    def _write_poc(self, f: dict) -> None:
        if not self.out:
            return
        rows = []
        for x in f["fields"]:
            if x["type"] == "submit":
                continue
            val = x["value"] or ("newpass123" if "pass" in x["name"].lower() else "1")
            rows.append(f'<input type="hidden" name="{htmllib.escape(x["name"])}" '
                        f'value="{htmllib.escape(val)}">')
        poc = f"""<!doctype html>
<meta charset="utf-8">
<title>CSRF PoC</title>
<body onload="document.f.submit()">
<form name="f" action="{htmllib.escape(f['action'])}" method="{f['method']}">
{chr(10).join('  ' + r for r in rows)}
</form>
</body>
"""
        self.out.save("csrf_poc.html", poc)
