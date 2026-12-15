<div align="center">

# ctfpy

**Verifiable CTF web automation for AI agents.**

<sub>English · [简体中文](README.zh.md)</sub>

24 MCP tools · 9 skill playbooks · 150-tool external arsenal · zero Python dependencies · every verdict backed by a hard evidence predicate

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
# install it (stdlib only — pulls in nothing else)
pip install ctfpy

# or straight from the repo
git clone https://github.com/LJW-123555/ctfpy && cd ctfpy
python -m ctfpy selftest            # 13/13 PASS in ~30s, no network needed
```

That's the whole install. No Kali, no shell scripts, no third-party packages — stdlib only, Python 3.10+.

Then point it at something:

```bash
ctfpy go    http://target:8080/            # full pipeline, stops at first verified hit
ctfpy sqlx  http://target/check.php -p username,password
ctfpy hub   http://target/                 # path-agnostic surface sweep
ctfpy doctor http://target/                # DNS → TCP → proxy → HTTP triage
```

## Use it as an MCP server

This is the point. Register `ctfpy` as a tool provider and your agent stops guessing:

```json
{
  "mcpServers": {
    "ctfpy": {
      "command": "ctfpy-mcp",
      "args": []
    }
  }
}
```

`ctfpy-mcp` is installed with the package. `python -m ctfpy mcp` runs the same server without installing.

Let `ctfpy` write the config block for your client:

```bash
ctfpy connect --client claude-desktop   # JSON for claude_desktop_config.json
ctfpy connect --client cursor           # JSON for .cursor/mcp.json
ctfpy connect --client codex            # TOML for config.toml
ctfpy connect --client claude-code      # claude mcp add ctfpy -- ctfpy-mcp
```

The same block works for **Claude Desktop**, **Cursor**, **VS Code**, **Cline**, **Continue**, and any other stdio MCP client. Pass `--proxy` or env `CTF_PROXY` if you need an egress proxy.

**Trae CN** users: see [docs/trae-cn.md](docs/trae-cn.md) for the `mcp.json` location, the Windows absolute-path config, and a ready-made custom agent prompt (`ctfpy-pentest`).

Beyond tools, the server also exposes:

- **Prompts (`prompts/list` / `prompts/get`)** — 9 skill playbooks, one per challenge class (`ctf-workflow`, `ctf-sqli`, `ctf-lfi`, `ctf-cmdi`, `ctf-xss`, `ctf-ssrf-redirect`, `ctf-upload`, `ctf-csrf`, `ctf-verdict`), each listing the tools and predicates for that class.
- **Resources (`resources/list` / `resources/read`)** — `ctfpy://patterns`, `ctfpy://skills`, `ctfpy://skills/<name>`.
- **`ctf_skill`** — the same playbooks as a tool, so clients that only support tools can load them too.
- **Protocol negotiation** — 2025-06-18 / 2025-03-26 / 2024-11-05, tool annotations (`readOnlyHint` / `openWorldHint`), per-tool `outputSchema`, and `structuredContent` + JSON text on every tool call.

A minimal agent loop then looks like:

```
agent: ctf_recon(url)                        → {"forms": 3, "params": ["id","file","url"]}
agent: ctf_sqlx(url, user_param="username")  → {"hit": false}          # no injection here, move on
agent: ctf_lfi(url, param="file")            → {"hit": true, "evidence": ["root:x:0:0"]}
agent: ctf_download(url, param="file")       → reads /flag on the confirmed primitive
```

Note the second line: `hit: false` is as useful as `hit: true`. Most automation tools never tell you "clean" — they just keep firing payloads.

## The 24 tools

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
| `ctf_skill` | Load a skill playbook (e.g. `ctf_sqli` workflow) — same content as the prompts |
| `ctf_patterns` | Inspect the pattern library (`ctfpy/data/patterns.json`) used by `ctf_solve` |
| `ctf_arsenal` | Search the 150-tool HexStrike-derived external arsenal (`query` / `category` / `available_only`) |
| `ctf_ext_run` | Run a catalogued external tool locally as an argv list (no shell); `hit` only when a flag is found |
| `ctf_ext_forward` | Forward a catalogued tool call to a HexStrike server (`HEXSTRIKE_URL`, default `http://127.0.0.1:8888`) |

## External arsenal (HexStrike, 150 tools)

`ctfpy/data/arsenal.json` catalogues 150 tools reverse-engineered from
[HexStrike AI](https://github.com/0x4m4/hexstrike-ai)'s MCP module into 11
categories: 85 have a local CLI binary and 65 are endpoint-backed and are
forwarded to a running HexStrike server. The catalogue is data, not code, so
adding a tool is a JSON edit. Local execution is an argv exec with a timeout
and never goes through a shell. `hit` is true only when the output matches the
flag predicate; stdout without a flag is reported honestly with a warning.
Details: [docs/hexstrike-arsenal.md](docs/hexstrike-arsenal.md).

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

## Development

```bash
python -m ctfpy selftest          # 13-case detector regression, in-process labs
python tests/test_mcp.py          # 9 end-to-end MCP protocol tests (stdlib only)
pytest tests/test_mcp.py -q       # the same under pytest
python -m pip wheel . --no-deps --no-build-isolation -w dist   # build the wheel
```

## Architecture

```
ctfpy/
├── __main__.py              python -m ctfpy
├── mcp_server.py            24 MCP tools + JSON-RPC transport + verdict shaping
├── arsenal.py               external-tool catalogue: local argv exec + HexStrike forwarding
├── data/arsenal.json        150-tool HexStrike-derived catalogue (11 categories)
├── cli.py                   CLI dispatch (go/solve/sqlx/... + mcp/skills/connect/arsenal/ext)
├── skills.py                skill playbook loader (frontmatter markdown)
├── connect.py               MCP client config generator
├── web.py                   HTTP session: cookies, soft-404 baseline, strip_param, proxy control
├── util.py                  flag extraction, budget, run artefacts, colour
├── recon.py                 fingerprint → forms → params → comment leaks → dead check
├── sqlx.py                  UNION / error / time-blind / double-write bypass
├── hub.py                   path-agnostic crawl → per-parameter evidence probing
├── selftest.py              in-process lab + 13-case regression
├── data/patterns.json       pattern library (non-code extensibility)
├── skills/*.md              9 skill playbooks (prompts / resources / ctf_skill)
├── labs/                    bundled mock labs (mock_lab, mock_lab2)
└── ...                      detectors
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

`ctfpy/data/patterns.json` maps a page signal to an action (override with `CTFPY_PATTERNS`):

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
- [x] `pytest` / stdlib test wrapper around the MCP protocol for CI (`tests/test_mcp.py`)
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
