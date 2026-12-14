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
JSON-RPC 2.0 over stdio，每行一条消息。支持：
  initialize / notifications/initialized / tools/list / tools/call / ping

用法
----
  python mcp.py                       # 直接跑（Claude Desktop / Cursor 的 stdio server）
  {
    "mcpServers": {
      "ctfpy": {"command": "python", "args": ["F:/path/to/ctfpy/mcp.py"]}
    }
  }
"""
from __future__ import annotations

import io
import json
import re
import sys
import traceback

SERVER_NAME = "ctfpy"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2024-11-05"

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


def _run_captured(fn) -> tuple[object, str]:
    """执行 fn，把一切 print 到 stdout 的内容收进字符串（MCP 的 stdout 只能走 JSON-RPC）。"""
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
}


# --------------------------------------------------------------------------- #
# JSON-RPC 传输
# --------------------------------------------------------------------------- #
def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _ok(msg_id, result) -> None:
    _send({"jsonrpc": "2.0", "id": msg_id, "result": result})


def _err(msg_id, code: int, message: str) -> None:
    _send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}})


def _tool_list() -> list[dict]:
    return [
        {"name": name, "description": spec["desc"], "inputSchema": spec["schema"]}
        for name, spec in TOOLS.items()
    ]


def _tool_call(params: dict) -> dict:
    name = params.get("name", "")
    args = params.get("arguments") or {}
    spec = TOOLS.get(name)
    if not spec:
        return {"content": [{"type": "text", "text": json.dumps(
            {"error": f"unknown tool: {name}", "available": sorted(TOOLS)})}], "isError": True}
    verdict = spec["fn"](args)
    return {
        "content": [{"type": "text", "text": json.dumps(verdict, ensure_ascii=False, indent=2)}],
        "isError": not verdict.get("hit", False) and bool(verdict.get("error")),
    }


def handle(msg: dict):
    method = msg.get("method", "")
    msg_id = msg.get("id")
    if method == "initialize":
        return _ok(msg_id, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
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
        return _ok(msg_id, _tool_call(msg.get("params") or {}))
    if method == "shutdown":
        return _ok(msg_id, {})
    return _err(msg_id, -32601, f"method not found: {method}")


def main() -> int:
    # 日志一律走 stderr，stdout 只留给 JSON-RPC
    print(f"[{SERVER_NAME} mcp] {len(TOOLS)} tools ready on stdio", file=sys.stderr, flush=True)
    stream = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    for line in stream:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            _err(None, -32700, f"parse error: {e}")
            continue
        if isinstance(msg, list):
            for m in msg:
                handle(m)
        else:
            handle(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
