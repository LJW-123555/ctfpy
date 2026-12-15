"""mcp_server.py —— 把 ctfpy 的检测器暴露成 MCP tools（stdio 传输，零第三方依赖）。

为什么需要这一层
----------------
LLM 打 Web 题的通病是「看着像成功就报成功」。ctfpy 的每个检测器都有硬判据：
  · CMDi   必须回显里出现 `uid=33(www-data)` 之类真实命令输出
  · SSRF   必须出现 `meta-data` / `redis_version` / `SSH-2.0`
  · 上传   必须访问落地文件并拿回自己塞的 `CTFXOK9`
  · 时间盲 必须实测延迟 >= 0.96s
本模块把这些判据从一屏 stdout 里抽成结构化结果，让 agent 拿到的是
`{"hit": true, "evidence": "uid=33(www-data)"}`，而不是一段需要它自己解读的文字。

协议
----
JSON-RPC 2.0 over stdio，每行一条消息（MCP stdio transport，禁用 Content-Length 帧）。
支持：
  initialize / notifications/initialized / ping
  tools/list / tools/call（带 annotations / outputSchema / structuredContent）
  prompts/list / prompts/get（技能手册，每个技能一条 prompt）
  resources/list / resources/templates/list / resources/read（patterns.json + 技能文档）
协议版本协商：2025-06-18 / 2025-03-26 / 2024-11-05。

用法
----
  ctfpy-mcp                           # 安装后直接跑（pipx / uvx / pip install）
  python -m ctfpy.mcp_server          # 免安装
  python mcp.py                       # 仓库根目录兼容入口
  {
    "mcpServers": {
      "ctfpy": {"command": "ctfpy-mcp", "args": []}
    }
  }
"""
from __future__ import annotations

import io
import json
import re
import sys
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor

from . import __version__

SERVER_NAME = "ctfpy"
SERVER_VERSION = __version__
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]
INSTRUCTIONS = (
    "ctfpy returns verifiable CTF web-testing verdicts. Call ctf_selftest once to prove the "
    "toolchain, then ctf_recon on the target, then the focused detector for the parameter family "
    "you found (ctf_sqlx / ctf_formsql / ctf_lfi / ctf_cmdi / ctf_xss / ctf_ssrf / ctf_redir / "
    "ctf_upload / ctf_download / ctf_csrf / ctf_shop / ctf_webx) or the orchestrators ctf_go / "
    "ctf_hub / ctf_solve. Every result carries a boolean `hit`, an `evidence` list and any `flags`: "
    "report a finding only when hit=true and evidence is non-empty. Load the matching playbook via "
    "prompts/get (or the ctf_skill tool): ctf-workflow, ctf-sqli, ctf-lfi, ctf-cmdi, ctf-xss, "
    "ctf-ssrf-redirect, ctf-upload, ctf-csrf, ctf-verdict. "
    "For external CLI weapons, call ctf_arsenal to search the HexStrike-derived 150-tool catalog, "
    "ctf_ext_run to run a local CLI tool, or ctf_ext_forward to POST to a HexStrike server (HEXSTRIKE_URL)."
)

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
HIT_RE = re.compile(r"^\s*★\s*(.+?)\s*$", re.M)
WARN_RE = re.compile(r"^\s*!\s*(.+?)\s*$", re.M)
FLAG_RE = re.compile(r"(?:flag|ctf|CTF|NSSCTF|DASCTF|CTF2|SYC|HFCTF|hgame|FLAG)\{[^}]{2,200}\}", re.I)


# --------------------------------------------------------------------------- #
# 执行与结构化
# --------------------------------------------------------------------------- #
def _norm_url(url: str) -> str:
    url = (url or "").strip()
    return url if url.startswith(("http://", "https://")) else "http://" + url


_EXEC_LOCK = threading.Lock()


def _run_captured(fn) -> tuple[object, str]:
    """执行 fn，把一切 print 到 stdout 的内容收进字符串（MCP 的 stdout 只能走 JSON-RPC）。

    sys.stdout 是进程级全局对象，所以检测器执行必须串行化（_EXEC_LOCK），
    否则并发 tools/call 的日志会串进别人的 buffer —— 读线程仍可即时响应 ping。
    """
    with _EXEC_LOCK:
        buf = io.StringIO()
        old = sys.stdout
        sys.stdout = buf
        try:
            ret = fn()
        except Exception:
            ret = {"error": traceback.format_exc(limit=4)}
        finally:
            sys.stdout = old
        return ret, buf.getvalue()


def _verdict(tool: str, ret, log: str) -> dict:
    """把检测器输出整理成 agent 可直接采信的结论。"""
    clean = ANSI_RE.sub("", log)
    hits = [h for h in HIT_RE.findall(clean)]
    warns = [w for w in WARN_RE.findall(clean)]
    flags, seen = [], set()
    for f in FLAG_RE.findall(clean):
        if f not in seen:
            seen.add(f)
            flags.append(f)

    if isinstance(ret, dict) and "error" in ret:
        ok, error = False, ret["error"]
    else:
        ok = bool(ret) if not isinstance(ret, dict) else bool(ret.get("ok")) or bool(hits)
        error = None

    return {
        "tool": tool,
        "hit": ok,
        "evidence": hits,          # 每条都是一条可复现的判据，不是"看起来像"
        "flags": flags,
        "warnings": warns,
        "returned": ret if not isinstance(ret, dict) else {k: v for k, v in ret.items() if k != "error"},
        "error": error,
        "stdout": clean[-8000:],
    }


# --------------------------------------------------------------------------- #
# Tool 实现
# --------------------------------------------------------------------------- #
def t_recon(a: dict) -> dict:
    from .recon import Recon
    url = _norm_url(a["url"])
    ret, log = _run_captured(lambda: Recon(url).run_all())
    return _verdict("recon", ret, log)


def t_go(a: dict) -> dict:
    from .cli import cmd_go
    url = _norm_url(a["url"])
    ret, log = _run_captured(lambda: cmd_go(url, float(a.get("budget", 240))))
    return _verdict("go", ret if ret == 0 else False, log)


def t_sqlx(a: dict) -> dict:
    from .sqlx import SQLi
    url = _norm_url(a["url"])
    p1 = a.get("user_param", "")
    p2 = a.get("pass_param", "")
    ret, log = _run_captured(
        lambda: SQLi(url, p1, p2, method=a.get("method", "get"),
                     budget=float(a.get("budget", 300))).run_all()
    )
    return _verdict("sqlx", ret, log)


def t_lfi(a: dict) -> dict:
    from .lfi import LFI
    url = _norm_url(a["url"])
    ret, log = _run_captured(
        lambda: LFI(url, a.get("param", "file"), budget=float(a.get("budget", 200))).run_all()
    )
    return _verdict("lfi", ret, log)


def t_cmdi(a: dict) -> dict:
    from .cmdi import Cmdi
    from .util import Run
    url = _norm_url(a["url"])
    data = {kv.split("=", 1)[0]: kv.split("=", 1)[1] for kv in (a.get("data") or "").split("&") if "=" in kv}
    ret, log = _run_captured(
        lambda: Cmdi(url, a.get("param", ""), budget=float(a.get("budget", 150)),
                     out=Run("cmdi"), method=a.get("method", "get"), data=data).run_all()
    )
    return _verdict("cmdi", ret, log)


def t_xss(a: dict) -> dict:
    from .xss import XSS
    from .util import Run
    url = _norm_url(a["url"])
    data = {kv.split("=", 1)[0]: kv.split("=", 1)[1] for kv in (a.get("data") or "").split("&") if "=" in kv}
    ret, log = _run_captured(
        lambda: XSS(url, a.get("param", ""), budget=float(a.get("budget", 90)),
                    out=Run("xss"), method=a.get("method", "get"), data=data).run_all()
    )
    return _verdict("xss", ret, log)


def t_ssrf(a: dict) -> dict:
    from .urlnav import UrlNav
    from .util import Run
    url = _norm_url(a["url"])
    ret, log = _run_captured(
        lambda: UrlNav(url, a.get("param", ""), budget=float(a.get("budget", 90)),
                       out=Run("ssrf")).ssrf()
    )
    return _verdict("ssrf", ret, log)


def t_redir(a: dict) -> dict:
    from .urlnav import UrlNav
    from .util import Run
    url = _norm_url(a["url"])
    ret, log = _run_captured(
        lambda: UrlNav(url, a.get("param", ""), budget=float(a.get("budget", 60)),
                       out=Run("redir")).redirect()
    )
    return _verdict("redir", ret, log)


def t_upload(a: dict) -> dict:
    from .upload import Upload
    from .util import Run
    url = _norm_url(a["url"])
    ret, log = _run_captured(
        lambda: Upload(url, budget=float(a.get("budget", 150)), out=Run("upload"),
                       field=a.get("field", ""), action=a.get("action", "")).run_all()
    )
    return _verdict("upload", ret, log)


def t_download(a: dict) -> dict:
    from .download import Download
    from .util import Run
    url = _norm_url(a["url"])
    ret, log = _run_captured(
        lambda: Download(url, a.get("param", ""), budget=float(a.get("budget", 80)),
                         out=Run("download")).run_all()
    )
    return _verdict("download", ret, log)


def t_csrf(a: dict) -> dict:
    from .csrf import CSRF
    from .util import Run
    url = _norm_url(a["url"])
    _, log = _run_captured(
        lambda: CSRF(url, budget=float(a.get("budget", 60)), out=Run("csrf")).run_all()
    )
    # CSRF 的结论是"可疑点"，有 ★ 就算命中
    return _verdict("csrf", bool(HIT_RE.search(ANSI_RE.sub("", log))), log)


def t_shop(a: dict) -> dict:
    from .shop import Shop
    url = _norm_url(a["url"])
    ret, log = _run_captured(lambda: Shop(url, budget=float(a.get("budget", 120))).run_all())
    return _verdict("shop", ret, log)


def t_webx(a: dict) -> dict:
    from .webx import WebX
    url = _norm_url(a["url"])
    ret, log = _run_captured(lambda: WebX(url, budget=float(a.get("budget", 200))).run_all())
    return _verdict("webx", ret, log)


def t_formsql(a: dict) -> dict:
    from .formsql import FormSQL
    url = _norm_url(a["url"])
    ret, log = _run_captured(
        lambda: FormSQL(url, a.get("param", "query"), a.get("method", "post"),
                        budget=float(a.get("budget", 120))).run_all()
    )
    return _verdict("formsql", ret, log)


def t_hub(a: dict) -> dict:
    from .hub import run_hub
    url = _norm_url(a["url"])
    ret, log = _run_captured(
        lambda: run_hub(url, float(a.get("budget", 240)), int(a.get("pages", 150)))
    )
    return _verdict("hub", ret, log)


def t_solve(a: dict) -> dict:
    from .solve import solve
    url = _norm_url(a["url"])
    only = a.get("only") or None
    ret, log = _run_captured(lambda: solve(url, float(a.get("budget", 240)), only))
    return _verdict("solve", ret, log)


def t_doctor(a: dict) -> dict:
    from .doctor import Doctor
    url = _norm_url(a["url"])
    ret, log = _run_captured(lambda: Doctor(url).check())
    return _verdict("doctor", ret, log)


def t_selftest(a: dict) -> dict:
    """让 agent 先证明工具本身没坏——13 项内置回归。"""
    from .selftest import selftest
    ret, log = _run_captured(selftest)
    clean = ANSI_RE.sub("", log)
    m = re.search(r"合计\s+(\d+)/(\d+)\s+通过", clean)
    if m:
        passed, total = int(m.group(1)), int(m.group(2))
        failed = total - passed
    else:
        passed = len(re.findall(r"\bPASS\b", clean))
        failed = len(re.findall(r"\bFAIL\b", clean))
    v = _verdict("selftest", failed == 0 and passed > 0, log)
    v.update({"passed": passed, "failed": failed})
    return v


def t_pikachu(a: dict) -> dict:
    from .pikachu import run_pikachu
    url = _norm_url(a["url"])
    ret, log = _run_captured(lambda: run_pikachu(url))
    clean = ANSI_RE.sub("", log)
    v = _verdict("pikachu", ret, log)
    v.update({
        "pass": len(re.findall(r"\bPASS\b", clean)),
        "partial": len(re.findall(r"\bPART\b", clean)),
        "fail": len(re.findall(r"\bFAIL\b", clean)),
    })
    return v


def _plain_verdict(tool: str, hit: bool, returned, error: str | None = None,
                   evidence: list[str] | None = None) -> dict:
    return {
        "tool": tool,
        "hit": bool(hit),
        "evidence": evidence or [],
        "flags": [],
        "warnings": [],
        "returned": returned,
        "error": error,
        "stdout": "",
    }


def t_skill(a: dict) -> dict:
    """加载技能手册：不带 name 返回目录，带 name 返回该技能全文与推荐工具。"""
    from .skills import get_skill, list_skills
    name = (a.get("name") or "").strip()
    if not name:
        skills = [
            {"name": s["name"], "title": s["title"], "description": s["description"],
             "tools": s["tools"]}
            for s in list_skills()
        ]
        return _plain_verdict(
            "skill", bool(skills),
            {"skills": skills},
            error=None if skills else "no skill playbooks found",
            evidence=[f"{len(skills)} skill playbooks available"],
        )
    s = get_skill(name)
    if not s:
        available = [x["name"] for x in list_skills()]
        return _plain_verdict("skill", False, {"available": available},
                              error=f"unknown skill: {name}")
    return _plain_verdict(
        "skill", True,
        {"name": s["name"], "title": s["title"], "description": s["description"],
         "tools": s["tools"], "body": s["body"]},
        evidence=[s["description"] or s["name"]],
    )


def t_patterns(a: dict) -> dict:
    """列出模式库（patterns.json）里所有 signal -> action 规则。"""
    from .solve import load_patterns
    try:
        pats = load_patterns()
    except Exception as e:  # noqa: BLE001
        return _plain_verdict("patterns", False, {}, error=f"{type(e).__name__}: {e}")
    slim = [{k: p.get(k) for k in ("name", "desc", "signal", "action", "method") if p.get(k) is not None}
            for p in pats]
    return _plain_verdict("patterns", bool(slim), {"patterns": slim},
                          evidence=[f"{len(slim)} pattern rules"],
                          error=None if slim else "empty pattern library")


def t_arsenal(a: dict) -> dict:
    """搜索 HexStrike 反向提取的外部工具目录，并报告本机可用性与端点。"""
    from .arsenal import ArsenalError, catalog_summary, list_tools
    try:
        rows, total = list_tools(
            query=str(a.get("query") or ""),
            category=str(a.get("category") or ""),
            available_only=bool(a.get("available_only")),
        )
    except ArsenalError as e:
        return _plain_verdict("arsenal", False, {}, error=str(e))
    try:
        limit = int(a.get("limit") if a.get("limit") is not None else 50)
    except (TypeError, ValueError):
        limit = 50
    shown = rows if limit <= 0 else rows[:limit]
    summary = catalog_summary()
    return _plain_verdict(
        "arsenal", bool(rows),
        {
            "total": total,
            "matched": len(rows),
            "shown": len(shown),
            "with_binary": summary["with_binary"],
            "available_now": summary["available_now"],
            "categories": summary["categories"],
            "hexstrike_url": summary["hexstrike_url"],
            "tools": shown,
        },
        evidence=[f"{len(rows)} of {total} arsenal tools matched"] if rows else [],
        error=None if rows else "no arsenal tools matched",
    )


def t_ext_run(a: dict) -> dict:
    """在本地运行目录里的外部 CLI 工具（不经 shell，FLAG 命中才算 hit）。"""
    from .arsenal import run_external
    return run_external(
        str(a.get("tool") or ""),
        args=a.get("args"),
        target=str(a.get("target") or ""),
        timeout=float(a.get("timeout") or 120),
    )


def t_ext_forward(a: dict) -> dict:
    """把结构化参数转发到运行中的 HexStrike server 对应端点。"""
    from .arsenal import forward_tool
    return forward_tool(
        str(a.get("tool") or ""),
        params=a.get("params") if isinstance(a.get("params"), dict) else a.get("params"),
        timeout=float(a.get("timeout") or 180),
    )


TOOLS: dict[str, dict] = {
    "ctf_selftest": {
        "fn": t_selftest,
        "desc": "Run the 13-case built-in regression suite against two in-process lab targets. "
                "Call this FIRST to prove the toolchain works before trusting any later verdict.",
        "schema": {"type": "object", "properties": {}},
    },
    "ctf_recon": {
        "fn": t_recon,
        "desc": "Fingerprint a target: forms, parameter names, HTML comments that leak source, "
                "backup/leak paths, dead-target detection. Always the first step on an unknown URL.",
        "schema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "Target URL"}},
            "required": ["url"],
        },
    },
    "ctf_go": {
        "fn": t_go,
        "desc": "Full pipeline: recon -> SQLi -> shop -> LFI -> CMDi -> redirect/SSRF -> download "
                "-> XSS -> CSRF -> upload -> misc. Stops at the first verified hit.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "budget": {"type": "number", "description": "Total seconds, default 240"},
            },
            "required": ["url"],
        },
    },
    "ctf_sqlx": {
        "fn": t_sqlx,
        "desc": "SQL injection: UNION full chain (comment style -> column count -> echo column -> "
                "schema -> tables -> columns -> dump) with error-based and time-blind fallback, "
                "plus double-write bypass when the server strips keywords instead of blocking them.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "user_param": {"type": "string", "description": "e.g. username"},
                "pass_param": {"type": "string", "description": "e.g. password"},
                "method": {"type": "string", "enum": ["get", "post"], "default": "get"},
                "budget": {"type": "number", "default": 300},
            },
            "required": ["url"],
        },
    },
    "ctf_lfi": {
        "fn": t_lfi,
        "desc": "Local file inclusion: traversal, php://filter, base64 source read, iconv chain to "
                "bypass a base64 blacklist, then sensitive files and /flag.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string", "default": "file"},
                "budget": {"type": "number", "default": 200},
            },
            "required": ["url"],
        },
    },
    "ctf_cmdi": {
        "fn": t_cmdi,
        "desc": "Command injection: echo-based proof (uid=/root:x), encoding bypass, time-blind "
                "fallback with a measured >=2.5s delta. Verdict requires real command output.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "method": {"type": "string", "enum": ["get", "post"], "default": "get"},
                "data": {"type": "string", "description": "POST body, e.g. a=1&b=2"},
                "budget": {"type": "number", "default": 150},
            },
            "required": ["url"],
        },
    },
    "ctf_xss": {
        "fn": t_xss,
        "desc": "Reflected/stored XSS: locate the reflection with a marker, classify context "
                "(text / attr_d / attr_s / script / comment), send a context-specific payload, and "
                "only confirm if the payload survives unescaped.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "method": {"type": "string", "enum": ["get", "post"], "default": "get"},
                "data": {"type": "string"},
                "budget": {"type": "number", "default": 90},
            },
            "required": ["url"],
        },
    },
    "ctf_ssrf": {
        "fn": t_ssrf,
        "desc": "SSRF: internal hosts, cloud metadata (169.254.169.254), and protocol wrappers. "
                "Confirms only on internal evidence: meta-data / redis_version / SSH-2.0 / root:x.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "budget": {"type": "number", "default": 90},
            },
            "required": ["url"],
        },
    },
    "ctf_redir": {
        "fn": t_redir,
        "desc": "Open redirect: 302 whose Location leaves the origin, or a followed final URL on an "
                "external domain.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "budget": {"type": "number", "default": 60},
            },
            "required": ["url"],
        },
    },
    "ctf_upload": {
        "fn": t_upload,
        "desc": "File upload bypass: 12 variants (double extension, Content-Type, magic bytes, "
                ".htaccess, ADS) then FETCH the landed path and require our own CTFXOK9 echo back. "
                "No fetch, no verdict.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "field": {"type": "string", "description": "file input name"},
                "action": {"type": "string", "description": "upload endpoint"},
                "budget": {"type": "number", "default": 150},
            },
            "required": ["url"],
        },
    },
    "ctf_download": {
        "fn": t_download,
        "desc": "Arbitrary file download / path traversal, Windows and Linux, with truncation tricks. "
                "Confirms on passwd / win.ini / environ signatures, then auto-reads /flag.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "budget": {"type": "number", "default": 80},
            },
            "required": ["url"],
        },
    },
    "ctf_csrf": {
        "fn": t_csrf,
        "desc": "CSRF: finds state-changing forms without a token, checks SameSite, re-tests with "
                "Referer stripped, and writes a ready csrf_poc.html.",
        "schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}, "budget": {"type": "number", "default": 60}},
            "required": ["url"],
        },
    },
    "ctf_shop": {
        "fn": t_shop,
        "desc": "Numeric-logic shop challenge: single-character input with float() parsing is bypassed "
                "with a single Unicode numeral (ↈ = 100000, ↁ = 5000, 𐄳 = 100000).",
        "schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}, "budget": {"type": "number", "default": 120}},
            "required": ["url"],
        },
    },
    "ctf_webx": {
        "fn": t_webx,
        "desc": "Misc web: SSTI, weak credentials, backup/VCS leaks, phpinfo, and sensitive files.",
        "schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}, "budget": {"type": "number", "default": 200}},
            "required": ["url"],
        },
    },
    "ctf_formsql": {
        "fn": t_formsql,
        "desc": "Form-field concatenation injection (query=*,1 style, EasySQL family): carries the "
                "flag out through an extra column.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string", "default": "query"},
                "method": {"type": "string", "enum": ["get", "post"], "default": "post"},
                "budget": {"type": "number", "default": 120},
            },
            "required": ["url"],
        },
    },
    "ctf_hub": {
        "fn": t_hub,
        "desc": "Path-agnostic vulnerability surface sweep: crawl every entry with a parameter, then "
                "probe by EVIDENCE (SQL error, marker echo, root:x, our own HTTP callback) instead of "
                "recognising a known lab path. Works on pikachu / DVWA / bWAPP / custom ranges alike.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "budget": {"type": "number", "default": 240},
                "pages": {"type": "integer", "default": 150},
            },
            "required": ["url"],
        },
    },
    "ctf_solve": {
        "fn": t_solve,
        "desc": "Pattern-library driven solving: match page signals against patterns.json rules and "
                "run the matching action. Add new challenge types without touching code.",
        "schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "only": {"type": "array", "items": {"type": "string"}, "description": "Restrict to these rule names"},
                "budget": {"type": "number", "default": 240},
            },
            "required": ["url"],
        },
    },
    "ctf_doctor": {
        "fn": t_doctor,
        "desc": "Connectivity triage in 5s: DNS -> TCP -> proxy env vars -> HTTP. Use when a target "
                "looks dead, to tell 'instance expired' apart from 'our request is wrong'.",
        "schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    "ctf_pikachu": {
        "fn": t_pikachu,
        "desc": "Run all 15 pikachu modules and return a PASS / PART / FAIL scorecard. Use as a "
                "benchmark scoreboard rather than a single verdict.",
        "schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    "ctf_skill": {
        "fn": t_skill,
        "desc": "Load a ctfpy skill playbook. Call with no name to list every skill "
                "(name, description, recommended tools); call with a name to get the full "
                "step-by-step playbook (e.g. ctf-sqli, ctf-lfi, ctf-workflow, ctf-verdict).",
        "schema": {
            "type": "object",
            "properties": {"name": {"type": "string", "description": "Skill name, e.g. ctf-sqli"}},
        },
    },
    "ctf_patterns": {
        "fn": t_patterns,
        "desc": "List the pattern library (patterns.json): each rule maps a page signal regex "
                "to an action (recon / sqlx / lfi / ...), used by ctf_solve.",
        "schema": {"type": "object", "properties": {}},
    },
    "ctf_arsenal": {
        "fn": t_arsenal,
        "desc": "Search the HexStrike AI v6.0 derived external tool catalog (150 tools: nmap_scan, "
                "sqlmap_scan, nuclei_scan, ffuf_scan, hydra_attack, ...). Returns category, CLI binary, "
                "whether the binary exists on local PATH, the HexStrike HTTP endpoint, and — for an "
                "exact-name query — the parameter list. Supports category filter and available_only.",
        "schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Substring filter on name/category/binary/description; an exact tool name also returns its params"},
                "category": {"type": "string", "enum": ["network", "web-discovery", "web-vuln", "password", "exploit", "cloud", "binary", "system", "intelligence", "bugbounty", "http-framework"]},
                "available_only": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 50, "description": "Max rows returned (0 = all)"},
            },
        },
    },
    "ctf_ext_run": {
        "fn": t_ext_run,
        "desc": "Execute a catalog external CLI tool locally without a shell (binary must be on PATH). "
                "args are verbatim argv items; target is appended if absent. Returns structured verdict: "
                "hit/evidence/flags plus returncode, argv, stdout, stderr. hit=true only when a "
                "FLAG_RE flag is found — hit=false means no flag evidence, not 'no vulnerability'.",
        "schema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string", "description": "Catalog tool name (e.g. nmap_scan) or unique CLI binary name (e.g. nmap)"},
                "args": {"type": "array", "items": {"type": "string"}, "description": "Verbatim CLI arguments (argv list), e.g. [\"-sV\", \"-p\", \"80\", \"127.0.0.1\"]"},
                "target": {"type": "string", "description": "Optional target appended to argv if not already present"},
                "timeout": {"type": "number", "default": 120},
            },
            "required": ["tool"],
        },
    },
    "ctf_ext_forward": {
        "fn": t_ext_forward,
        "desc": "Forward structured params to a running HexStrike server endpoint (HEXSTRIKE_URL, default "
                "http://127.0.0.1:8888). Covers all 150 catalog wrappers including the 65 server-side "
                "native/AI ones. Path placeholders like {pid} are filled from params.",
        "schema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string", "description": "Catalog tool name, e.g. nmap_scan"},
                "params": {"type": "object", "description": "Structured params sent as JSON body (see ctf_arsenal exact-name query for the parameter list)"},
                "timeout": {"type": "number", "default": 180},
            },
            "required": ["tool"],
        },
    },
}


TITLES = {
    "ctf_selftest": "Self-test (13 cases)",
    "ctf_recon": "Recon",
    "ctf_go": "Full pipeline (go)",
    "ctf_sqlx": "SQL injection (UNION / error / blind)",
    "ctf_formsql": "Form concatenation SQL injection",
    "ctf_lfi": "Local file inclusion",
    "ctf_cmdi": "Command injection",
    "ctf_xss": "Cross-site scripting (reflected)",
    "ctf_ssrf": "Server-side request forgery",
    "ctf_redir": "Open redirect",
    "ctf_upload": "File upload bypass",
    "ctf_download": "Arbitrary file download / traversal",
    "ctf_csrf": "CSRF check",
    "ctf_shop": "Numeric logic bypass (shop)",
    "ctf_webx": "Misc web checks (SSTI / leaks / weak creds)",
    "ctf_hub": "Path-agnostic surface sweep (hub)",
    "ctf_solve": "Pattern-driven solve",
    "ctf_doctor": "Connectivity triage",
    "ctf_pikachu": "Pikachu benchmark scorecard",
    "ctf_skill": "Load a skill playbook",
    "ctf_patterns": "List the pattern library",
    "ctf_arsenal": "External tool catalog (HexStrike 150 tools)",
    "ctf_ext_run": "Run an external CLI tool locally",
    "ctf_ext_forward": "Forward params to HexStrike server",
}

READ_ONLY_TOOLS = {"ctf_selftest", "ctf_skill", "ctf_patterns", "ctf_arsenal"}
READ_ONLY_NET_TOOLS = {"ctf_recon", "ctf_doctor"}

VERDICT_SCHEMA = {
    "type": "object",
    "properties": {
        "tool": {"type": "string"},
        "hit": {"type": "boolean"},
        "evidence": {"type": "array", "items": {"type": "string"}},
        "flags": {"type": "array", "items": {"type": "string"}},
        "warnings": {"type": "array", "items": {"type": "string"}},
        "error": {"type": ["string", "null"]},
        "stdout": {"type": "string"},
        "returned": {},
        "passed": {"type": "integer"},
        "failed": {"type": "integer"},
        "pass": {"type": "integer"},
        "partial": {"type": "integer"},
        "fail": {"type": "integer"},
    },
    "required": ["tool", "hit", "evidence", "flags", "warnings", "error", "stdout"],
}


def _annotations(name: str) -> dict:
    if name in READ_ONLY_TOOLS:
        return {"readOnlyHint": True, "destructiveHint": False,
                "idempotentHint": True, "openWorldHint": False}
    if name in READ_ONLY_NET_TOOLS:
        return {"readOnlyHint": True, "destructiveHint": False,
                "idempotentHint": True, "openWorldHint": True}
    return {"readOnlyHint": False, "destructiveHint": False,
            "idempotentHint": False, "openWorldHint": True}


# --------------------------------------------------------------------------- #
# JSON-RPC 传输（MCP stdio：每行一条 JSON，stdout 只写协议消息）
# --------------------------------------------------------------------------- #
_WRITE_LOCK = threading.Lock()
_OUT = None


def _send(obj: dict) -> None:
    """线程安全地写一条 JSON-RPC 消息。始终写启动时捕获的真实 stdout：
    检测器执行期间 sys.stdout 被临时替换成 StringIO，不能把响应写进那个 buffer。"""
    out = _OUT if _OUT is not None else sys.stdout
    line = json.dumps(obj, ensure_ascii=False) + "\n"
    with _WRITE_LOCK:
        out.write(line)
        out.flush()


def _ok(msg_id, result) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _err(msg_id, code: int, message: str, data=None) -> dict:
    err: dict = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": msg_id, "error": err}


def _tool_list() -> list[dict]:
    return [
        {
            "name": name,
            "title": TITLES.get(name, name),
            "description": spec["desc"],
            "inputSchema": spec["schema"],
            "outputSchema": VERDICT_SCHEMA,
            "annotations": spec.get("annotations") or _annotations(name),
        }
        for name, spec in TOOLS.items()
    ]


def _coerce_args(spec: dict, args: dict) -> tuple[dict, str | None]:
    """按 inputSchema 做最小校验与类型归一，返回 (归一后参数, 错误信息)。"""
    schema = spec.get("schema") or {}
    props = schema.get("properties") or {}
    out = dict(args)
    missing = [k for k in schema.get("required", []) if out.get(k) is None or out.get(k) == ""]
    if missing:
        return out, f"missing required argument(s): {', '.join(missing)}"
    for key, value in list(out.items()):
        ps = props.get(key)
        if not ps or value is None:
            continue
        want = ps.get("type")
        try:
            if want == "number" and not isinstance(value, (int, float)):
                out[key] = float(value)
            elif want == "integer" and not isinstance(value, bool):
                out[key] = int(float(value))
            elif want == "string" and not isinstance(value, str):
                if isinstance(value, (dict, list)):
                    return out, f"argument '{key}' must be a string"
                out[key] = str(value)
            elif want == "boolean" and not isinstance(value, bool):
                out[key] = str(value).strip().lower() in ("1", "true", "yes")
            elif want == "array" and isinstance(value, str):
                out[key] = [x.strip() for x in value.split(",") if x.strip()]
        except (TypeError, ValueError):
            return out, f"argument '{key}' has invalid type for {want}"
        enum = ps.get("enum")
        if enum and out.get(key) not in enum:
            return out, f"argument '{key}' must be one of: {', '.join(map(str, enum))}"
    return out, None


def _tool_call(params: dict) -> tuple[dict | None, str | None]:
    """执行 tools/call，返回 (result, protocol_error)。
    未知工具 / 参数非法 → protocol_error（JSON-RPC -32602）；工具执行出错自带 isError。"""
    name = params.get("name", "")
    args = params.get("arguments")
    if args is None:
        args = {}
    spec = TOOLS.get(name)
    if not spec:
        return None, f"unknown tool: {name}"
    if not isinstance(args, dict):
        return None, "tools/call arguments must be an object"
    coerced, problem = _coerce_args(spec, args)
    if problem:
        return None, problem
    try:
        verdict = spec["fn"](coerced)
    except Exception as e:  # noqa: BLE001
        verdict = _plain_verdict(name, False, {}, error=f"{type(e).__name__}: {e}")
    if not isinstance(verdict, dict):
        verdict = _plain_verdict(name, bool(verdict), verdict)
    return {
        "content": [{"type": "text", "text": json.dumps(verdict, ensure_ascii=False, indent=2)}],
        "structuredContent": verdict,
        "isError": bool(verdict.get("error")),
    }, None


def _prompts() -> list[dict]:
    from .skills import list_skills
    return [
        {"name": s["name"], "title": s["title"], "description": s["description"], "arguments": []}
        for s in list_skills()
    ]


def _prompt_get(params: dict) -> dict | None:
    from .skills import get_skill, render_prompt
    name = params.get("name", "")
    text = render_prompt(name)
    if text is None:
        return None
    skill = get_skill(name) or {}
    return {
        "description": skill.get("description") or name,
        "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
    }


def _resources() -> list[dict]:
    from .skills import list_skills
    out = [
        {
            "uri": "ctfpy://patterns",
            "name": "patterns",
            "title": "ctfpy pattern library (signal -> action)",
            "description": "patterns.json: regex signals that map page features to detector actions",
            "mimeType": "application/json",
        },
        {
            "uri": "ctfpy://arsenal",
            "name": "arsenal",
            "title": "ctfpy external tool catalog (HexStrike AI v6.0, 150 tools)",
            "description": "Reverse-extracted external tool catalog: name, category, CLI binary, HexStrike endpoint, availability",
            "mimeType": "application/json",
        },
        {
            "uri": "ctfpy://skills",
            "name": "skills-index",
            "title": "ctfpy skill playbooks index",
            "description": "Every skill playbook with its recommended tools",
            "mimeType": "text/markdown",
        },
    ]
    for s in list_skills():
        out.append({
            "uri": f"ctfpy://skills/{s['name']}",
            "name": s["name"],
            "title": s["title"],
            "description": s["description"],
            "mimeType": "text/markdown",
        })
    return out


def _resource_templates() -> list[dict]:
    return [{
        "uriTemplate": "ctfpy://skills/{name}",
        "name": "skill-playbook",
        "title": "ctfpy skill playbook",
        "description": "A single skill playbook by name, e.g. ctfpy://skills/ctf-sqli",
        "mimeType": "text/markdown",
    }]


def _read_resource(uri: str) -> dict | None:
    from .skills import get_skill, list_skills
    if uri == "ctfpy://patterns":
        from .solve import default_patterns_path
        with open(default_patterns_path(), encoding="utf-8") as f:
            text = f.read()
        return {"uri": uri, "mimeType": "application/json", "text": text}
    if uri == "ctfpy://arsenal":
        from .arsenal import catalog_summary, list_tools
        rows, total = list_tools()
        text = json.dumps({"summary": catalog_summary(), "total": total, "tools": rows},
                          ensure_ascii=False, indent=2)
        return {"uri": uri, "mimeType": "application/json", "text": text}
    if uri == "ctfpy://skills":
        rows = [
            f"- **{s['name']}** — {s['description']}  (tools: {', '.join(s['tools']) or '—'})"
            for s in list_skills()
        ]
        return {"uri": uri, "mimeType": "text/markdown",
                "text": "# ctfpy skill playbooks\n\n" + "\n".join(rows) + "\n"}
    prefix = "ctfpy://skills/"
    if uri.startswith(prefix):
        s = get_skill(uri[len(prefix):])
        if s:
            return {"uri": uri, "mimeType": "text/markdown",
                    "text": f"# {s['title'] or s['name']}\n\n{s['body']}\n"}
    return None


def handle(msg: dict) -> dict | None:
    """处理一条 JSON-RPC 请求，返回响应对象（通知返回 None）。"""
    method = msg.get("method", "")
    msg_id = msg.get("id")
    is_notification = "id" not in msg
    params = msg.get("params") or {}

    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        return _ok(msg_id, {
            "protocolVersion": version,
            "capabilities": {
                "tools": {"listChanged": False},
                "prompts": {"listChanged": False},
                "resources": {"subscribe": False, "listChanged": False},
                "logging": {},
            },
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": INSTRUCTIONS,
        })
    if method.startswith("notifications/"):
        return None
    if method == "echo":
        return _ok(msg_id, msg)
    if method == "ping":
        return _ok(msg_id, {})
    if method == "tools/list":
        return _ok(msg_id, {"tools": _tool_list()})
    if method == "tools/call":
        result, problem = _tool_call(params if isinstance(params, dict) else {})
        if problem:
            return _err(msg_id, -32602, problem)
        return _ok(msg_id, result)
    if method == "prompts/list":
        return _ok(msg_id, {"prompts": _prompts()})
    if method == "prompts/get":
        result = _prompt_get(params if isinstance(params, dict) else {})
        if result is None:
            name = params.get("name") if isinstance(params, dict) else ""
            return _err(msg_id, -32602, f"unknown prompt: {name}")
        return _ok(msg_id, result)
    if method == "resources/list":
        return _ok(msg_id, {"resources": _resources()})
    if method == "resources/templates/list":
        return _ok(msg_id, {"resourceTemplates": _resource_templates()})
    if method == "resources/read":
        uri = params.get("uri", "") if isinstance(params, dict) else ""
        content = _read_resource(uri)
        if content is None:
            return _err(msg_id, -32002, f"resource not found: {uri}")
        return _ok(msg_id, {"contents": [content]})
    if method in ("logging/setLevel", "shutdown"):
        return _ok(msg_id, {})
    if is_notification:
        return None
    return _err(msg_id, -32601, f"method not found: {method}")


def _process_message(msg) -> None:
    if not isinstance(msg, dict):
        _send(_err(None, -32600, "invalid request: expected a JSON object"))
        return
    try:
        resp = handle(msg)
    except Exception as e:  # noqa: BLE001
        resp = _err(msg.get("id"), -32603, f"internal error: {type(e).__name__}: {e}")
    if resp is not None:
        _send(resp)


def main(argv: list[str] | None = None) -> int:
    global _OUT
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv or "-V" in argv:
        print(f"{SERVER_NAME} {SERVER_VERSION}")
        return 0
    if "--help" in argv or "-h" in argv:
        print("usage: ctfpy-mcp   (MCP stdio server: JSON-RPC 2.0, one message per line)")
        return 0

    _OUT = sys.stdout
    from .skills import list_skills
    print(f"[{SERVER_NAME} mcp] {SERVER_VERSION} | {len(TOOLS)} tools | {len(list_skills())} skills | "
          f"protocols {', '.join(SUPPORTED_PROTOCOL_VERSIONS)} | stdio", file=sys.stderr, flush=True)

    executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ctfpy-tool")
    stream = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    try:
        for line in stream:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as e:
                _send(_err(None, -32700, f"parse error: {e}"))
                continue
            if isinstance(msg, list):
                # JSON-RPC batch: answer with one array (spec 2024-11-05 / 2025-03-26)
                if not msg:
                    _send(_err(None, -32600, "invalid request: empty batch"))
                    continue
                batch_responses = []
                for m in msg:
                    if not isinstance(m, dict):
                        batch_responses.append(_err(None, -32600, "invalid request: expected a JSON object"))
                        continue
                    try:
                        r = handle(m)
                    except Exception as e:  # noqa: BLE001
                        r = _err(m.get("id"), -32603, f"internal error: {type(e).__name__}: {e}")
                    if r is not None:
                        batch_responses.append(r)
                if batch_responses:
                    _send(batch_responses)
                continue
            if isinstance(msg, dict) and msg.get("method") == "tools/call":
                # 慢工具放线程池：读线程继续响应 ping / tools/list
                executor.submit(_process_message, msg)
            else:
                _process_message(msg)
    except KeyboardInterrupt:
        pass
    finally:
        executor.shutdown(wait=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
