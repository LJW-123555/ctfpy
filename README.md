<div align="center">

# ctfpy

**Verifiable CTF web automation for AI agents.**

<sub>English · [简体中文](README.zh.md)</sub>

19 MCP tools · zero dependencies · every verdict backed by a hard evidence predicate

[![MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![deps](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](requirements.txt)
[![MCP](https://img.shields.io/badge/MCP-stdio-8A2BE2.svg)](https://modelcontextprotocol.io)
[![selftest](https://img.shields.io/badge/selftest-13%2F13%20PASS-success.svg)](#self-test)
[![Glama](https://glama.ai/mcp/servers/LJW-123555/ctfpy/badges/score.svg)](https://glama.ai/mcp/servers/LJW-123555/ctfpy)

<br>

<img src="docs/demo.gif" width="900" alt="python ctf.py selftest - every hit is backed by a hard oracle, 13/13 checks pass">

<br>

**[Why AI pentest agents lie about success](docs/why-agents-lie.md)** — the design note behind every check in this repo.

</div>

---

## The problem

Ask an LLM agent to attack a web challenge and you get this:

> *"I injected `' OR 1=1--` and the page returned a different response, so the login is bypassed. ✅"*

It wasn't. The page returned a 200 with a 30-byte different error page. The agent guessed, and you found out during the competition.

`ctfpy` exists to remove the guessing. It is not another payload generator — it's the **verification layer** underneath an agent. Every detector has a predicate that must hold in the response before it reports anything:

| Detector | What must be true to call it a hit |
|---|---|
| Command injection | The response contains real command output: `uid=33(www-data)`, `root:x:0:0`, `Linux host 5.x` |
| SSRF | The response contains internal evidence: `meta-data`, `redis_version`, `SSH-2.0`, `instance-id` |
| Blind injection | The measured delay exceeds the threshold: `sleep(1.2)` → **≥0.96s** observed |
| File upload | The landed path is **fetched back** and returns our own `CTFXOK9` echo |
| XSS | The payload survives byte-for-byte: no `&lt;` entity, no strip |
| Path traversal | `root:x:0:0` in the body, not a 403 that *looks* like a leak |

No predicate, no verdict. An agent that cannot verify cannot lie to you.

## What an agent actually receives

Call the tool, get structured data — not a screen of stdout to interpret:

```json
{
  "tool": "cmdi",
  "hit": true,
  "evidence": [
    "回显命中 127.0.0.1;id  ->  uid=33(www-data)",
    "命令注入 -> CTF2{pylab2-xss-cmdi-upload-dl-9f3a}"
  ],
  "flags": ["CTF2{pylab2-xss-cmdi-upload-dl-9f3a}"],
  "warnings": [],
  "stdout": "...full log for audit..."
}
```

`hit` is a boolean the agent can branch on. `evidence` is the reason, quotable in a writeup. `stdout` keeps the full trace for audit.

## Quick start

```bash
git clone https://github.com/OWNER/ctfpy && cd ctfpy
python ctf.py selftest            # 13/13 PASS in ~30s, no network needed
```

That's the whole install. No `pip install`, no Kali, no shell scripts — stdlib only, Python 3.10+.

Then point it at something:

```bash
python ctf.py go    http://target:8080/            # full pipeline, stops at first verified hit
python ctf.py sqlx  http://target/check.php -p username,password
python ctf.py hub   http://target/                 # path-agnostic surface sweep
python ctf.py doctor http://target/                # DNS → TCP → proxy → HTTP triage
```

## Use it as an MCP server

This is the point. Register `ctfpy` as a tool provider and your agent stops guessing:

```json
{
  "mcpServers": {
    "ctfpy": {
      "command": "python",
      "args": ["/absolute/path/to/ctfpy/mcp.py"]
    }
  }
}
```

Same block works for **Claude Desktop** (`claude_desktop_config.json`), **Cursor**, **Cline**, **Continue**, and any other stdio MCP client. Pass `--proxy http://127.0.0.1:7890` style env via `CTF_PROXY` if you need an egress proxy.

A minimal agent loop then looks like:

```
agent: ctf_recon(url)                        → {"forms": 3, "params": ["id","file","url"]}
agent: ctf_sqlx(url, user_param="username")  → {"hit": false}          # no injection here, move on
agent: ctf_lfi(url, param="file")            → {"hit": true, "evidence": ["root:x:0:0"]}
agent: ctf_download(url, param="file")       → reads /flag on the confirmed primitive
```

Note the second line: `hit: false` is as useful as `hit: true`. Most automation tools never tell you "clean" — they just keep firing payloads.

## The 19 tools

| Tool | Covers |
|---|---|
| `ctf_selftest` | 13-case in-process regression — call first, prove the tool isn't broken |
| `ctf_recon` | Forms, parameters, source-leaking HTML comments, backup/VCS paths, dead-target detection |
| `ctf_go` | Full pipeline in one call, budgeted, stops at the first verified hit |
| `ctf_sqlx` | UNION full chain + error-based + time-blind + **double-write bypass** for keyword-stripping filters |
| `ctf_lfi` | Traversal, `php://filter`, base64 source read, `iconv` chain to beat a base64 blacklist |
| `ctf_cmdi` | Echo proof, encoding bypass, time-blind fallback with a measured delta |
| `ctf_xss` | Marker → context classification (`text`/`attr_d`/`attr_s`/`script`/`comment`) → per-context payload → unescaped check |
| `ctf_ssrf` | Internal hosts, cloud metadata, protocol wrappers — internal evidence only |
| `ctf_redir` | 302 `Location` leaving origin, or followed final URL on an external domain |
| `ctf_upload` | 12 variants (double extension, Content-Type, magic bytes, `.htaccess`, ADS) → **fetch back** → RCE |
| `ctf_download` | Arbitrary read / traversal, Windows + Linux + truncation, auto-reads `/flag` |
| `ctf_csrf` | Token-less state-changing forms, SameSite, Referer strip → emits `csrf_poc.html` |
| `ctf_shop` | Single-character float bypass with Unicode numerals (`ↈ` = 100 000, `ↁ` = 5 000, `𐄳` = 100 000) |
| `ctf_webx` | SSTI, weak credentials, backup/VCS leaks, `phpinfo`, sensitive files |
| `ctf_formsql` | Form concatenation injection (`query=*,1`, EasySQL family) |
| `ctf_hub` | Path-agnostic sweep: crawl every parameterised endpoint, probe by evidence, not by path |
| `ctf_solve` | Pattern-library driven (`patterns.json`) — add challenge types without touching code |
| `ctf_doctor` | Connectivity triage: DNS → TCP → proxy env → HTTP, 5s |
| `ctf_pikachu` | All 15 pikachu modules → PASS / PART / FAIL scorecard |

## Why `hub` matters more than the rest

Every other module assumes you know *which* parameter is injectable. Real challenges don't tell you, and a fixed path list (`/check.php`, `/lfi.php`) only works on the lab it was written on.

`ctf_hub` crawls the site for parameterised endpoints and then probes each one **by evidence**:

```
SQL injection  → SQL error text, or 1=1 vs 1=2 length/content divergence
XSS            → our marker appears verbatim, unescaped
Command inject → `; echo MARK` / `| echo MARK` / `$(echo MARK)` produces MARK
File inclusion → ../../../etc/passwd or php://filter produces root:x / <?php
Open redirect  → 302 Location contains the host we supplied
SSRF           → server fetches our own HTTP listener and returns our unique token
```

It works on pikachu, DVWA, bWAPP, and hand-rolled ranges without knowing any of their paths.

## Self-test

The reason to trust the verdicts is that the tool proves itself. `selftest` spins up two lab targets **in-process** on random ports and runs every detector:

```
  SQL 注入 GET         PASS   CTF2{py-mock-5a1b-...}
  表单拼接注入          PASS
  商城单字符            PASS   U+2188 'ↈ' (numeric=100000.0)
  SQL 注入(关键字过滤)   PASS   双写绕过 or/union/select
  命令注入              PASS   uid=33(www-data)
  文件上传              PASS   /upload/a.php → CTFXOK9
  ...
  合计 13/13 通过
```

No network, no fixtures to download, no flaky external lab. Any `FAIL` means the module is genuinely broken — you find out at commit time, not during a competition.

And against a real target (pikachu, 15 modules):

```
  模块                    结果   证据
  SQL 字符型 GET           PASS   列数 2 回显 1 库 popover
  SQL 盲注(布尔)            PASS   1=1/33290B vs 1=2/33264B
  命令注入 ping            PASS   ping 回显
  SSRF curl               PASS   回显自身首页 66865B（基线 32943B）
  文件上传(clientcheck)     PART   落地 uploads/pk.php，访问 500（靶场 PHP 未解析）
  ----------------------------------------------------------
  通过 12 / 部分 3 / 共 15
```

`PART` is deliberate: the primitive was controllable, the environment blocked it. That distinction is what a report needs and what an LLM will never tell you.

## Why not just sqlmap + nuclei?

Use them too. They're excellent at what they do, and `ctfpy` is not trying to replace a ten-year mature scanner.

`ctfpy` targets the gap those tools leave in a **CTF or agent** context:

- **Budgets, not hangs.** `CTF_BUDGET` is checked before every stage. An expired instance exits in one second instead of firing payloads for five minutes.
- **Debuggable per module.** Each detector is a class you can import and step through in a debugger. No 40k-line codebase to trace.
- **Structured verdicts.** sqlmap tells you it found something in prose. `ctfpy` returns `{"hit": true, "evidence": [...]}` — directly consumable by an agent or a report generator.
- **The double-write trick.** When a challenge *strips* `or`/`union`/`select` from your input instead of blocking it (`str_replace`, not a WAF), standard tools fail. `ctfpy` detects the strip and self-wraps every keyword: `ununionion` → `union`.
- **No installation.** Drop the folder anywhere Python runs. Windows, macOS, Linux, offline exam VM.

## Architecture

```
ctf.py / mcp.py              entry points (CLI / MCP stdio)
└── ctfpy/
    ├── mcp_server.py        19 MCP tools + JSON-RPC transport + verdict shaping
    ├── cli.py               CLI dispatch
    ├── web.py               HTTP session: cookies, soft-404 baseline, strip_param, proxy control
    ├── util.py              flag extraction, budget, run artefacts, colour
    ├── recon.py             fingerprint → forms → params → comment leaks → dead check
    ├── sqlx.py              UNION / error / time-blind / double-write bypass
    ├── hub.py               path-agnostic crawl → per-parameter evidence probing
    ├── selftest.py          in-process lab + 13-case regression
    └── ...                  15 more detectors
```

Zero third-party imports. `requirements.txt` is intentionally empty.

## Design notes

Things that cost real debugging time and are baked in now:

- **Comment style isn't always `#`.** `pick_comment()` verifies `#`, `-- -`, `--+-`, `/*` with a UNION probe and falls back.
- **Metadata error text is not a table name.** Failed `information_schema` queries echo `check` / `manual` / `MariaDB` back; a baseline word list filters them out.
- **Soft 404s exist.** A random path is fetched first to record `(status, length)` as the baseline.
- **Don't append a duplicate parameter.** `strip_param()` removes the same key before injecting.
- **`action="/upload.php"` is relative.** `urljoin` everywhere, or urllib raises `unknown url type`.
- **A login form is not an LFI point.** LFI only fires when the parameter name looks like `file`/`path`/`page`/`include`.
- **Windows proxy env vars break direct requests.** Clash-style `http_proxy=127.0.0.1:7890` makes every request fail with 10061. Direct connection is explicit; opt into a proxy with `CTF_PROXY`.

## Adding a challenge type without code

`patterns.json` maps a page signal to an action:

```json
{
  "name": "my-type",
  "desc": "what it looks like",
  "signal": "regex found in the page",
  "action": "sqlx | lfi | shop | webx | formsql | xss | cmdi | redir | ssrf | upload | download | csrf | recon | custom",
  "method": "post",
  "cmd": "only for action=custom"
}
```

A new type is one JSON object. No fork, no rebuild.

## Roadmap

- [ ] Blind SSRF / blind CMDi via built-in DNS+HTTP OAST listener (currently echo and timing only)
- [ ] Authenticated scan mode (cookie import, CSRF token rotation)
- [ ] `pytest` wrapper around `selftest` for CI
- [ ] HTTP/2 and request-smuggling probes

## Scope

`ctfpy` is a tool for CTF competitions, your own labs, and authorised assessments. Point it at systems you own or have written permission to test. The bundled `mock_lab.py` / `mock_lab2.py` / pikachu harness exist so you can exercise every detector without touching anyone else's infrastructure.

## License

MIT — see [LICENSE](LICENSE).

---

<div align="center">

如果这个项目帮你少调了半小时 payload，给个 ⭐ 就是最好的回报。

**[中文文档](README.zh.md)**

</div>
