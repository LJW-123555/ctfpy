"""arsenal.py —— HexStrike AI v6.0 工具目录（143 个工具）与外部工具执行层。

数据来源
--------
veriweb/data/arsenal.json 由 HexStrike AI 的 hexstrike_mcp.py 反向提取得到：
原始 151 个 @mcp.tool 定义（150 个唯一名字，httpx_probe 重复两次）。
清理掉 7 个既没有本地二进制也没有 HTTP 端点的死条目后，剩下 143 个可调用工具，
字段包括名称、分类、描述、对应的 HTTP 端点（/api/...）、参数表，以及服务端会调用的
本地 CLI 二进制名（nmap / sqlmap / nuclei / ...）。

两种复用方式
------------
1. 本地直跑（ctf_ext_run）
   二进制在 PATH 中时，把 args 原样作为 argv 传给 subprocess（不经 shell），
   超时可控、stdout/stderr 全量回收、FLAG_RE 命中即作为 evidence。
2. HexStrike 转发（ctf_ext_forward）
   设置环境变量 HEXSTRIKE_URL（默认 http://127.0.0.1:8888）后，按目录里的
   endpoint 发 JSON POST，直接复用 HexStrike server 的 143 个包装器，包括
   没有本地二进制的 AI/编排类端点。

边界
----
veriweb 核心的 21 个检测器保持零依赖、自带硬证据判据；arsenal 是附加层。
外部工具的 stdout 只有命中 FLAG_RE 才算 evidence —— 没命中时 hit=false，
并把原始输出交回给调用方，由 warnings 明确提示「hit=false 不等于没有漏洞」。
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .util import find_flags

CATALOG_PATH = Path(__file__).resolve().parent / "data" / "arsenal.json"
DEFAULT_HEXSTRIKE_URL = "http://127.0.0.1:8888"
MAX_STDOUT = 200_000
MAX_STDERR = 20_000

_BINARY_ALIASES = {
    "nmap": ["nmap"],
    "zap": ["zap", "zaproxy", "zap.sh", "zap.bat"],
    "burpsuite": ["burpsuite", "BurpSuite"],
    "volatility": ["volatility", "volatility3", "vol.py"],
    "vol": ["vol", "volatility3", "volatility", "vol.py"],
    "ROPgadget": ["ROPgadget", "ropgadget"],
    "arp-scan": ["arp-scan"],
    "enum4linux-ng": ["enum4linux-ng"],
    "kube-hunter": ["kube-hunter"],
    "kube-bench": ["kube-bench"],
    "docker-bench-security": ["docker-bench-security"],
}

_CACHE: dict | None = None


class ArsenalError(ValueError):
    """目录查询 / 执行时的可预期错误。"""


# --------------------------------------------------------------------------- #
# 目录
# --------------------------------------------------------------------------- #
def load_meta() -> dict:
    """加载完整目录元数据（带内存缓存）。"""
    global _CACHE
    if _CACHE is None:
        try:
            with open(CATALOG_PATH, encoding="utf-8") as f:
                _CACHE = json.load(f)
        except FileNotFoundError as e:
            raise ArsenalError(f"arsenal catalog not found: {CATALOG_PATH}") from e
        except json.JSONDecodeError as e:
            raise ArsenalError(f"arsenal catalog is not valid JSON: {e}") from e
    return _CACHE


def load_catalog() -> list[dict]:
    return list(load_meta().get("tools") or [])


def catalog_summary() -> dict:
    meta = load_meta()
    tools = meta.get("tools") or []
    available = sum(1 for t in tools if binary_path(t))
    return {
        "total": len(tools),
        "with_binary": sum(1 for t in tools if t.get("binary")),
        "available_now": available,
        "categories": meta.get("categories") or {},
        "source": meta.get("source") or "",
        "source_manager": meta.get("source_manager") or "",
        "hexstrike_url": os.environ.get("HEXSTRIKE_URL") or DEFAULT_HEXSTRIKE_URL,
    }


def resolve_tool(name: str) -> dict | None:
    """按工具名精确匹配（大小写不敏感）；再按 CLI 二进制名兜底（唯一时）。"""
    key = (name or "").strip().lower()
    if not key:
        return None
    tools = load_catalog()
    for t in tools:
        if t["name"].lower() == key:
            return t
    matches = [t for t in tools if (t.get("binary") or "").lower() == key]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        names = ", ".join(t["name"] for t in matches)
        raise ArsenalError(f"ambiguous binary '{name}' matches several tools: {names} — pass the tool name instead")
    return None


def _binary_candidates(binary: str) -> list[str]:
    return _BINARY_ALIASES.get(binary, [binary])


def binary_path(spec: dict) -> str | None:
    """返回本机 PATH 上的可执行文件绝对路径（不存在则为 None）。"""
    binary = spec.get("binary")
    if not binary:
        return None
    for cand in _binary_candidates(binary):
        found = shutil.which(cand)
        if found:
            return found
    return None


def list_tools(query: str = "", category: str = "", available_only: bool = False) -> tuple[list[dict], int]:
    """过滤目录，返回 (rows, total_before_filters)。"""
    tools = load_catalog()
    total = len(tools)
    q = (query or "").strip().lower()
    cat = (category or "").strip().lower()
    rows: list[dict] = []
    for t in tools:
        if cat and cat != (t.get("category") or "").lower():
            continue
        hay = " ".join([
            t["name"], t.get("category") or "", t.get("description") or "",
            t.get("binary") or "", t.get("endpoint") or "",
        ]).lower()
        if q and not all(part in hay for part in q.split()):
            continue
        row = {
            "name": t["name"],
            "category": t.get("category") or "",
            "description": t.get("description") or "",
            "binary": t.get("binary"),
            "endpoint": t.get("endpoint"),
        }
        row["available"] = bool(binary_path(t))
        if available_only and not row["available"]:
            continue
        if q and t["name"].lower() == q:
            row["params"] = t.get("params") or []
        rows.append(row)
    return rows, total


def find_tool_pair(name: str) -> tuple[dict | None, list[str]]:
    """名字不存在但二进制有多个候选时，返回候选工具名供报错。"""
    key = (name or "").strip().lower()
    return None, [t["name"] for t in load_catalog() if (t.get("binary") or "").lower() == key]


# --------------------------------------------------------------------------- #
# 执行：本地 CLI
# --------------------------------------------------------------------------- #
def _split_args(args) -> list[str]:
    if args is None:
        return []
    if isinstance(args, str):
        text = args.strip()
        if not text:
            return []
        try:
            return shlex.split(text, posix=True)
        except ValueError as e:
            raise ArsenalError(f"cannot parse args string: {e}") from e
    if isinstance(args, (list, tuple)):
        out = []
        for x in args:
            if isinstance(x, (dict, list, tuple)):
                raise ArsenalError("args items must be strings")
            out.append(str(x))
        return out
    raise ArsenalError("args must be an array of strings or a command-line string")


def _base_verdict(tool: str) -> dict:
    return {
        "tool": tool,
        "hit": False,
        "evidence": [],
        "flags": [],
        "warnings": [],
        "error": None,
        "stdout": "",
        "returned": {},
    }


def _fail(tool: str, error: str, returned: dict | None = None, warnings: list[str] | None = None) -> dict:
    v = _base_verdict(tool)
    v["error"] = error
    v["returned"] = returned or {}
    v["warnings"] = warnings or []
    return v


def run_external(tool: str, args=None, target: str = "", timeout: float = 120.0,
                 cwd: str | None = None) -> dict:
    """运行 arsenal 目录里的本地 CLI 工具，返回 veriweb 统一 verdict 结构。"""
    verdict_name = "ctf_ext_run"
    try:
        spec = resolve_tool(tool)
    except ArsenalError as e:
        return _fail(verdict_name, str(e))
    if not spec:
        _, cands = find_tool_pair(tool)
        extra = f" (candidates: {', '.join(cands)})" if cands else ""
        return _fail(verdict_name, f"unknown tool: {tool}{extra} — call ctf_arsenal to search the catalog")
    binary = spec.get("binary")
    if not binary:
        return _fail(
            verdict_name,
            f"tool '{spec['name']}' has no local CLI binary" +
            (" — use ctf_ext_forward to call its HexStrike endpoint" if spec.get("endpoint") else
             " — it is server-side native orchestration logic in HexStrike"),
            returned={"tool": spec["name"], "category": spec.get("category"), "endpoint": spec.get("endpoint")},
        )
    exe = binary_path(spec)
    if not exe:
        return _fail(
            verdict_name,
            f"binary not available: {binary} — install it on PATH, or set HEXSTRIKE_URL and use ctf_ext_forward",
            returned={"tool": spec["name"], "binary": binary, "available": False,
                      "category": spec.get("category"), "endpoint": spec.get("endpoint")},
        )
    try:
        arglist = _split_args(args)
    except ArsenalError as e:
        return _fail(verdict_name, str(e), returned={"tool": spec["name"], "binary": binary})
    target = (target or "").strip()
    if target and target not in arglist:
        arglist.append(target)
    if not arglist:
        # 有些工具（比如 --version / --help）允许空参；不强制要求，但提醒调用方
        pass
    argv = [exe] + arglist
    timeout_s = max(1.0, float(timeout or 120.0))
    started = time.monotonic()
    popen_kwargs: dict = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "stdin": subprocess.DEVNULL,
        "timeout": timeout_s,
    }
    if cwd:
        popen_kwargs["cwd"] = cwd
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    error = None
    returncode: int | None = None
    stdout = ""
    stderr = ""
    timed_out = False
    try:
        proc = subprocess.run(argv, **popen_kwargs)
        returncode = proc.returncode
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
    except subprocess.TimeoutExpired as e:
        timed_out = True
        error = f"timeout after {timeout_s:g}s"
        if isinstance(e.stdout, bytes):
            stdout = e.stdout.decode("utf-8", "replace")
        else:
            stdout = e.stdout or ""
        if isinstance(e.stderr, bytes):
            stderr = e.stderr.decode("utf-8", "replace")
        else:
            stderr = e.stderr or ""
        returncode = None
    except FileNotFoundError:
        error = f"binary disappeared before launch: {exe}"
    except OSError as e:
        error = f"failed to launch {binary}: {e}"

    duration_ms = int((time.monotonic() - started) * 1000)
    full_len = len(stdout) + len(stderr)
    flags = find_flags(stdout + "\n" + stderr)
    out_trunc = len(stdout) > MAX_STDOUT
    err_trunc = len(stderr) > MAX_STDERR
    verdict = _base_verdict(verdict_name)
    verdict["hit"] = bool(flags)
    verdict["evidence"] = list(flags)
    verdict["flags"] = list(flags)
    verdict["error"] = error
    verdict["stdout"] = stdout[:MAX_STDOUT]
    verdict["returned"] = {
        "tool": spec["name"],
        "category": spec.get("category"),
        "binary": binary,
        "resolved_binary": exe,
        "argv": argv,
        "args": arglist,
        "target": target or None,
        "returncode": returncode,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "output_chars": full_len,
        "stdout_truncated": out_trunc,
        "stderr_truncated": err_trunc,
        "stderr": stderr[:MAX_STDERR],
    }
    warnings = []
    if not flags and not error:
        warnings.append("no flag pattern matched — hit=false means no flag evidence, inspect stdout/returned output before concluding anything")
    if timed_out:
        warnings.append(f"process killed after {timeout_s:g}s; output is partial")
    if returncode not in (None, 0):
        warnings.append(f"tool exited with returncode {returncode}; inspect stderr")
    verdict["warnings"] = warnings
    return verdict


# --------------------------------------------------------------------------- #
# 执行：转发到 HexStrike server
# --------------------------------------------------------------------------- #
def hexstrike_base() -> str:
    return (os.environ.get("HEXSTRIKE_URL") or DEFAULT_HEXSTRIKE_URL).rstrip("/")


def _cap_payload(obj):
    """把过大的响应压到可传回 MCP 的大小，保留 JSON 结构优先。"""
    try:
        text = json.dumps(obj, ensure_ascii=False)
    except (TypeError, ValueError):
        text = str(obj)
    if len(text) <= 200_000:
        return obj
    return {"truncated": True, "original_chars": len(text), "text": text[:200_000]}


def forward_tool(tool: str, params: dict | None = None, timeout: float = 180.0) -> dict:
    """按目录里的 endpoint 把结构化参数 POST 到 HexStrike server（默认 :8888）。"""
    verdict_name = "ctf_ext_forward"
    try:
        spec = resolve_tool(tool)
    except ArsenalError as e:
        return _fail(verdict_name, str(e))
    if not spec:
        return _fail(verdict_name, f"unknown tool: {tool} — call ctf_arsenal to search the catalog")
    endpoint = spec.get("endpoint")
    if not endpoint:
        return _fail(verdict_name, f"tool '{spec['name']}' has no HexStrike HTTP endpoint (client-side native orchestration only)")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return _fail(verdict_name, "params must be an object")
    params = dict(params)
    path = endpoint
    for placeholder in list({seg[1:-1] for seg in endpoint.split("/") if seg.startswith("{") and seg.endswith("}")}):
        val = params.get(placeholder)
        if val is None:
            return _fail(verdict_name, f"endpoint {endpoint} requires param '{placeholder}' for URL substitution")
        path = path.replace("{" + placeholder + "}", urllib.parse.quote(str(val), safe=""))
    url = f"{hexstrike_base()}/{path.lstrip('/')}"
    timeout_s = max(1.0, float(timeout or 180.0))
    body = json.dumps(params, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "veriweb-arsenal/1.0",
    })
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    opener = (urllib.request.build_opener(urllib.request.ProxyHandler({}))
              if host in ("localhost", "127.0.0.1", "::1") else urllib.request.build_opener())
    started = time.monotonic()
    status = None
    payload = None
    raw_text = ""
    error = None
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = resp.status
            raw_text = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            raw_text = e.read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            raw_text = ""
        error = f"HTTP {e.code} from {url}: {raw_text[:300] or e.reason}"
    except urllib.error.URLError as e:
        error = f"cannot reach HexStrike server at {url}: {e.reason} — start the server or set HEXSTRIKE_URL"
    except (TimeoutError, OSError) as e:
        error = f"request to {url} failed: {e}"
    duration_ms = int((time.monotonic() - started) * 1000)
    if raw_text:
        try:
            payload = json.loads(raw_text)
        except json.JSONDecodeError:
            payload = raw_text
    if isinstance(payload, dict) and error is None:
        if payload.get("success") is False:
            err_val = payload.get("error") or payload.get("message") or "HexStrike reported success=false"
            error = str(err_val)[:1000]
        elif payload.get("error") and payload.get("success") is not True:
            error = str(payload.get("error"))[:1000]
    flags = find_flags(raw_text) if raw_text else []
    verdict = _base_verdict(verdict_name)
    verdict["hit"] = bool(flags)
    verdict["evidence"] = list(flags)
    verdict["flags"] = list(flags)
    verdict["error"] = error
    verdict["stdout"] = raw_text[:MAX_STDOUT]
    verdict["returned"] = {
        "tool": spec["name"],
        "endpoint": url,
        "status": status,
        "duration_ms": duration_ms,
        "request_params": params,
        "response": _cap_payload(payload) if payload is not None else None,
    }
    warnings = []
    if not flags and error is None:
        warnings.append("no flag pattern matched — hit=false means no flag evidence, inspect returned.response before concluding anything")
    verdict["warnings"] = warnings
    return verdict


__all__ = [
    "ArsenalError",
    "CATALOG_PATH",
    "DEFAULT_HEXSTRIKE_URL",
    "binary_path",
    "catalog_summary",
    "forward_tool",
    "hexstrike_base",
    "list_tools",
    "load_catalog",
    "load_meta",
    "resolve_tool",
    "run_external",
]
