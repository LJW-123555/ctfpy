# HexStrike external arsenal (143 tools)

`veriweb` ships a second tool layer on top of its 20 built-in MCP tools: a
data-driven catalogue of 143 callable external tools extracted from
[HexStrike AI](https://github.com/0x4m4/hexstrike-ai)'s MCP module. The
catalogue lives in `veriweb/data/arsenal.json`; the execution / forwarding layer
is `veriweb/arsenal.py`.

## How it was extracted

HexStrike's MCP server defines each tool with `@mcp.tool()` decorators. A
static AST pass over `hexstrike_mcp.py` split each function into:

- tool `name` and docstring `description`
- JSON-schema `params` (names, types, descriptions, required)
- the endpoint it calls (for tools that POST to the HexStrike server)
- the local binary it shells out to (for tools that run local CLIs)

That produced 151 decorated functions and 150 unique names (`httpx_probe` was
declared twice). Seven entries had neither a binary nor an endpoint and were
removed in v1.3.0, leaving 143 callable tools. The result is checked in as plain
JSON so `veriweb` keeps zero third-party imports and the arsenal can be edited
without touching Python.

## Categories

| Category | Tools | Examples |
|---|---:|---|
| `system` | 27 | process / file / network utilities |
| `binary` | 21 | binary inspection and reverse-engineering helpers |
| `web-discovery` | 19 | content discovery, URL / parameter harvesting |
| `network` | 18 | port scanning, service probing, DNS |
| `web-vuln` | 15 | SQLi / XSS / SSRF / command-injection scanners |
| `cloud` | 12 | cloud metadata and bucket checks |
| `intelligence` | 8 | OSINT and threat-intel lookups |
| `exploit` | 6 | exploit lookup and execution helpers |
| `bugbounty` | 6 | bounty workflow helpers |
| `http-framework` | 7 | HTTP client probes |
| `password` | 4 | credential / hash tooling |
| **Total** | **143** | 85 have a local binary; all 143 have a HexStrike endpoint |

## MCP tools

The MCP server exposes three tools (total 23 with the built-in 20):

| Tool | Purpose |
|---|---|
| `ctf_arsenal` | Search the catalogue by `query`, `category`, or `available_only`; returns name, description, binary, endpoint and parameter schema |
| `ctf_ext_run` | Run a catalogue tool locally: `tool` + `args` list + `target` + `timeout` |
| `ctf_ext_forward` | Forward a catalogue call to a HexStrike server: `tool` + `params` + `timeout` |

`veriweb://arsenal` is also a readable MCP resource containing the summary and
the full 143-tool list.

## CLI

```powershell
python -m veriweb arsenal                          # list everything
python -m veriweb arsenal nmap                     # exact tool details
python -m veriweb arsenal -c web-vuln --json       # category filter
python -m veriweb arsenal --available              # only tools with a local binary
python -m veriweb ext nmap_scan --target example.com --timeout 120
```

`ext` passes arguments as an argv list (`subprocess.run(..., shell=False)`) and
never interpolates a shell command. The result is the same
`{hit, evidence, flags, stdout, warnings}` shape used by the built-in
detectors. `hit` is true only when `util.find_flags()` finds a real flag in the
output; a clean run reports `hit: false` with the last lines of stdout so an
agent does not turn "no evidence" into "no vulnerability".

## Forwarding to HexStrike

```powershell
$env:HEXSTRIKE_URL = "http://127.0.0.1:8888"
python -m veriweb ext --help
```

`ctf_ext_forward` POSTs `{"params": {...}}` to `{HEXSTRIKE_URL}/{endpoint}`.
When the host is `localhost` / `127.0.0.1`, the request bypasses system HTTP
proxies so a stale `HTTP_PROXY=127.0.0.1:7890` does not break local
forwarding. Responses are truncated to 200,000 characters and timeouts are
bounded by the `timeout` argument.

## Limits and honesty

- 85 tools have a local binary; the other 58 are endpoint-only and rely on a
  HexStrike server. All 143 have an HTTP endpoint.
- `veriweb` does not install binaries. `ctf_ext_run` looks them up on `PATH` and
  returns `missing binary` if absent.
- The catalogue is a reverse-engineered interface, not a bundled HexStrike
  installation. Tool behaviour, version strings and vendor features remain the
  upstream project's responsibility.
