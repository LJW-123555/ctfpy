"""End-to-end tests for the veriweb MCP server (stdlib only, also runs under pytest).

Launch the real server as a subprocess from a temp directory (so nothing depends on
the repo cwd), speak newline-delimited JSON-RPC, and check protocol + tools +
prompts + resources end to end.

Run:  python tests/test_mcp.py
      pytest tests/test_mcp.py -q
"""
from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PYTHON = sys.executable
TIMEOUT = 30.0


class MCPClient:
    def __init__(self, cwd: str | None = None):
        env = dict(os.environ)
        env["PYTHONPATH"] = ROOT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        env["PYTHONIOENCODING"] = "utf-8"
        self.proc = subprocess.Popen(
            [PYTHON, "-m", "veriweb.mcp_server"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd or tempfile.gettempdir(),
            env=env,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        self._q: queue.Queue = queue.Queue()
        self._stderr: list[str] = []
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()
        self._id = 0

    def _read_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if line:
                self._q.put(line)

    def _read_stderr(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            self._stderr.append(line.rstrip())

    def send(self, obj) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(obj, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def notify(self, method: str, params: dict | None = None) -> None:
        msg: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)

    def _next_message(self, timeout: float = TIMEOUT):
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("no MCP response in %.0fs; stderr=%r" % (timeout, self._stderr[-5:]))
            try:
                line = self._q.get(timeout=left)
            except queue.Empty:
                raise TimeoutError("no MCP response; stderr=%r" % (self._stderr[-5:],))
            return json.loads(line)

    def request(self, method: str, params: dict | None = None, timeout: float = TIMEOUT) -> dict:
        self._id += 1
        rid = self._id
        self.send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        deadline = time.monotonic() + timeout
        while True:
            msg = self._next_message(max(0.1, deadline - time.monotonic()))
            if isinstance(msg, dict) and msg.get("id") == rid:
                return msg

    def batch(self, requests: list[dict], timeout: float = TIMEOUT) -> list[dict]:
        """Send a JSON-RPC batch and expect one JSON array back (JSON-RPC 2.0)."""
        payload = []
        expected = set()
        for req in requests:
            self._id += 1
            rid = self._id
            expected.add(rid)
            payload.append(dict(req, jsonrpc="2.0", id=rid))
        self.send(payload)
        deadline = time.monotonic() + timeout
        while True:
            msg = self._next_message(max(0.1, deadline - time.monotonic()))
            if isinstance(msg, list) and {m.get("id") for m in msg if isinstance(m, dict)} >= expected:
                return msg

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=10)


def _initialize(client: MCPClient, version: str = "2025-06-18") -> dict:
    msg = client.request("initialize", {
        "protocolVersion": version,
        "capabilities": {},
        "clientInfo": {"name": "veriweb-test", "version": "0.1"},
    })
    assert "result" in msg, msg
    client.notify("notifications/initialized")
    return msg["result"]


def test_handshake_and_protocol_negotiation():
    c = MCPClient()
    try:
        res = _initialize(c)
        assert res["serverInfo"]["name"] == "veriweb", res
        assert res["serverInfo"]["version"], res
        assert res["protocolVersion"] == "2025-06-18", res
        caps = res["capabilities"]
        assert {"tools", "resources", "prompts"} <= set(caps), caps
        assert res.get("instructions"), "instructions missing"

        # unknown client protocol -> server answers with its newest version
        old = c.request("initialize", {
            "protocolVersion": "2023-01-01", "capabilities": {},
            "clientInfo": {"name": "old", "version": "0"},
        })
        assert old["result"]["protocolVersion"] in {"2024-11-05", "2025-03-26", "2025-06-18"}, old
        # older known client protocol -> echoed back
        old2 = c.request("initialize", {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "old", "version": "0"},
        })
        assert old2["result"]["protocolVersion"] == "2024-11-05", old2
    finally:
        c.close()


def test_tool_manifest_and_annotations():
    c = MCPClient()
    try:
        _initialize(c)
        res = c.request("tools/list", {})
        tools = res["result"]["tools"]
        names = {t["name"] for t in tools}
        assert len(tools) == 23, names
        assert "ctf_pikachu" not in names, "pikachu scorecard should be removed"
        for must in ("ctf_selftest", "ctf_recon", "ctf_skill", "ctf_patterns",
                     "ctf_sqlx", "ctf_lfi", "ctf_cmdi", "ctf_xss", "ctf_ssrf",
                     "ctf_redir", "ctf_upload", "ctf_download", "ctf_csrf",
                     "ctf_arsenal", "ctf_ext_run", "ctf_ext_forward"):
            assert must in names, must
        for t in tools:
            assert t.get("title"), t["name"]
            assert t.get("description"), t["name"]
            assert t["inputSchema"]["type"] == "object", t["name"]
            ann = t.get("annotations")
            assert ann and "readOnlyHint" in ann, t["name"]
        by_name = {t["name"]: t for t in tools}
        assert by_name["ctf_selftest"]["annotations"]["readOnlyHint"] is True
        assert by_name["ctf_sqlx"]["annotations"]["openWorldHint"] is True
    finally:
        c.close()


def test_arsenal_catalog_and_external_errors():
    c = MCPClient()
    try:
        _initialize(c)
        res = c.request("tools/call", {"name": "ctf_arsenal", "arguments": {"limit": 0}})
        sc = res["result"]["structuredContent"]
        assert sc["hit"] is True and sc["returned"]["total"] == 143, sc
        assert sc["returned"]["matched"] == 143
        assert len(sc["returned"]["tools"]) == 143
        assert sc["returned"]["categories"]["web-vuln"] == 15
        nm = c.request("tools/call", {"name": "ctf_arsenal", "arguments": {"query": "nmap_scan"}})
        one = nm["result"]["structuredContent"]["returned"]["tools"][0]
        assert one["name"] == "nmap_scan" and one["params"], one
        wv = c.request("tools/call", {"name": "ctf_arsenal", "arguments": {"category": "web-vuln"}})
        assert wv["result"]["structuredContent"]["returned"]["matched"] == 15
        bad = c.request("tools/call", {"name": "ctf_ext_run", "arguments": {"tool": "no_such_tool"}})
        assert bad["result"]["isError"] is True
        assert "unknown tool" in bad["result"]["structuredContent"]["error"]
        bf = c.request("tools/call", {"name": "ctf_ext_forward", "arguments": {"tool": "no_such_tool"}})
        assert bf["result"]["isError"] is True
        rr = c.request("resources/read", {"uri": "veriweb://arsenal"})
        data = json.loads(rr["result"]["contents"][0]["text"])
        assert data["total"] == 143 and len(data["tools"]) == 143
    finally:
        c.close()


def test_skill_and_pattern_resources():
    c = MCPClient()
    try:
        _initialize(c)
        # prompts
        pl = c.request("prompts/list", {})
        prompts = {p["name"] for p in pl["result"]["prompts"]}
        assert {"ctf-workflow", "ctf-sqli", "ctf-verdict"} <= prompts, prompts
        assert len(prompts) == 9, prompts
        pg = c.request("prompts/get", {"name": "ctf-sqli"})
        text = pg["result"]["messages"][0]["content"]["text"]
        assert "ctf_sqlx" in text and "SQL" in text, text[:200]
        bad = c.request("prompts/get", {"name": "nope"})
        assert bad.get("error", {}).get("code") == -32602, bad

        # resources
        rl = c.request("resources/list", {})
        uris = {x["uri"] for x in rl["result"]["resources"]}
        assert "veriweb://patterns" in uris and "veriweb://skills" in uris, uris
        assert "veriweb://arsenal" in uris, uris
        rt = c.request("resources/templates/list", {})
        templates = {t["uriTemplate"] for t in rt["result"]["resourceTemplates"]}
        assert "veriweb://skills/{name}" in templates, templates

        pat = c.request("resources/read", {"uri": "veriweb://patterns"})
        pats = json.loads(pat["result"]["contents"][0]["text"])["patterns"]
        assert len(pats) == 13, len(pats)
        sk = c.request("resources/read", {"uri": "veriweb://skills/ctf-lfi"})
        assert "php://filter" in sk["result"]["contents"][0]["text"]
        miss = c.request("resources/read", {"uri": "veriweb://skills/nope"})
        assert miss.get("error", {}).get("code") == -32002, miss

        # tools that expose the same content
        tk = c.request("tools/call", {"name": "ctf_skill", "arguments": {"name": "ctf-upload"}})
        sc = tk["result"]["structuredContent"]
        assert sc["hit"] is True and "CTFXOK9" in sc["returned"]["body"], sc
        assert tk["result"]["isError"] is False, tk
        ls = c.request("tools/call", {"name": "ctf_skill", "arguments": {}})
        assert len(ls["result"]["structuredContent"]["returned"]["skills"]) == 9
        tp = c.request("tools/call", {"name": "ctf_patterns", "arguments": {}})
        assert len(tp["result"]["structuredContent"]["returned"]["patterns"]) == 13
    finally:
        c.close()


def test_error_paths_and_batch():
    c = MCPClient()
    try:
        _initialize(c)
        unknown = c.request("tools/call", {"name": "ctf_nope", "arguments": {}})
        assert unknown.get("error", {}).get("code") == -32602, unknown
        missing = c.request("tools/call", {"name": "ctf_recon", "arguments": {}})
        assert missing.get("error", {}).get("code") == -32602, missing
        unknown_method = c.request("no/such_method", {})
        assert unknown_method.get("error", {}).get("code") == -32601, unknown_method
        ping = c.request("ping")
        assert ping["result"] == {}, ping
        res = c.batch([
            {"method": "ping", "params": {}},
            {"method": "prompts/list", "params": {}},
            {"method": "tools/call", "params": {"name": "ctf_patterns", "arguments": {}}},
        ])
        assert len(res) == 3, res
    finally:
        c.close()


def test_doctor_on_closed_port_returns_structured_verdict():
    """A network tool must come back as a structured verdict (hit=false), not a crash."""
    c = MCPClient()
    try:
        _initialize(c)
        # port 1 on loopback refuses immediately -> doctor should finish in ~5-10s
        msg = c.request("tools/call", {"name": "ctf_doctor", "arguments": {"url": "http://127.0.0.1:1"}},
                        timeout=30)
        res = msg["result"]
        sc = res["structuredContent"]
        assert sc["tool"] == "doctor" or sc["tool"] == "ctf_doctor", sc
        assert sc["hit"] is False, sc
        assert isinstance(sc["evidence"], list) and sc["evidence"], sc
        assert isinstance(sc["warnings"], list), sc
        assert res["content"][0]["type"] == "text"
        assert json.loads(res["content"][0]["text"])["hit"] is False
    finally:
        c.close()


def test_concurrent_tool_calls():
    """Two tool calls in flight must both get answers (thread-pool path, lock on stdout)."""
    c = MCPClient()
    try:
        _initialize(c)
        c.send({"jsonrpc": "2.0", "id": 9001, "method": "tools/call",
                "params": {"name": "ctf_patterns", "arguments": {}}})
        c.send({"jsonrpc": "2.0", "id": 9002, "method": "tools/call",
                "params": {"name": "ctf_skill", "arguments": {"name": "ctf-workflow"}}})
        seen = {}
        deadline = time.monotonic() + TIMEOUT
        while len(seen) < 2 and time.monotonic() < deadline:
            msg = c._next_message(max(0.1, deadline - time.monotonic()))
            if isinstance(msg, dict) and msg.get("id") in (9001, 9002):
                seen[msg["id"]] = msg
        assert set(seen) == {9001, 9002}, seen
        assert "result" in seen[9001] and "result" in seen[9002]
    finally:
        c.close()


def test_clean_exit_on_eof_and_version_flag():
    c = MCPClient()
    _initialize(c)
    c.close()
    assert c.proc.returncode == 0, (c.proc.returncode, c._stderr[-5:])

    out = subprocess.run([PYTHON, "-m", "veriweb.mcp_server", "--version"],
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0 and out.stdout.strip().startswith("veriweb"), out
    assert "1.3.0" in out.stdout, out


def test_cli_connect_and_skills():
    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONIOENCODING"] = "utf-8"
    out = subprocess.run([PYTHON, "-m", "veriweb", "connect", "--client", "claude-desktop"],
                         capture_output=True, text=True, timeout=30, env=env)
    assert out.returncode == 0, out.stderr
    cfg = json.loads(out.stdout)
    assert cfg["mcpServers"]["veriweb"]["command"] == "veriweb-mcp", cfg
    codex = subprocess.run([PYTHON, "-m", "veriweb", "connect", "--client", "codex"],
                           capture_output=True, text=True, timeout=30, env=env)
    assert "[mcp_servers.veriweb]" in codex.stdout and 'command = "veriweb-mcp"' in codex.stdout
    trae = subprocess.run([PYTHON, "-m", "veriweb", "connect", "--client", "trae-cn"],
                          capture_output=True, text=True, timeout=30, env=env)
    assert trae.returncode == 0, trae.stderr
    assert json.loads(trae.stdout)["mcpServers"]["veriweb"]["command"] == "veriweb-mcp", trae.stdout
    skills = subprocess.run([PYTHON, "-m", "veriweb", "skills"],
                            capture_output=True, text=True, timeout=30, env=env)
    assert skills.returncode == 0 and "ctf-sqli" in skills.stdout, skills.stdout

    # `python -m veriweb mcp` is the same stdio server as `python -m veriweb.mcp_server`
    proc = subprocess.Popen([PYTHON, "-m", "veriweb", "mcp"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8", env=env)
    try:
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "cli-test", "version": "0"}}}
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(json.dumps(init) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, proc.stderr.read() if proc.stderr else ""
        assert json.loads(line)["result"]["serverInfo"]["name"] == "veriweb"
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=10)


TESTS = [
    test_handshake_and_protocol_negotiation,
    test_tool_manifest_and_annotations,
    test_arsenal_catalog_and_external_errors,
    test_skill_and_pattern_resources,
    test_error_paths_and_batch,
    test_doctor_on_closed_port_returns_structured_verdict,
    test_concurrent_tool_calls,
    test_clean_exit_on_eof_and_version_flag,
    test_cli_connect_and_skills,
]


def main() -> int:
    failed = 0
    for fn in TESTS:
        t0 = time.monotonic()
        try:
            fn()
        except AssertionError as e:
            failed += 1
            print(f"FAIL {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"ERR  {fn.__name__}: {type(e).__name__}: {e}")
        else:
            print(f"ok   {fn.__name__} ({time.monotonic() - t0:.1f}s)")
    print(f"\n{len(TESTS) - failed}/{len(TESTS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
