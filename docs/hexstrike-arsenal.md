# HexStrike external arsenal (150 tools)

`ctfpy` ships a second tool layer on top of its 21 built-in web verifiers: a
data-driven catalogue of 150 external tools extracted from
[HexStrike AI](https://github.com/0x4m4/hexstrike-ai)'s MCP module. The
catalogue lives in `ctfpy/data/arsenal.json`; the execution / forwarding layer
is `ctfpy/arsenal.py`.

## How it was extracted

HexStrike's MCP server defines each tool with `@mcp.tool()` decorators. A
static AST pass over `hexstrike_mcp.py` split each function into:

- tool `name` and docstring `description`
- JSON-schema `params` (names, types, descriptions, required)
- the endpoint it calls (for tools that POST to the HexStrike server)
- the local binary it shells out to (for tools that run local CLIs)

That produced 151 decorated functions, 150 unique names (`httpx_probe` was
declared twice) and 7 tools with neither a binary nor an endpoint. The result
is checked in as plain JSON so `ctfpy` keeps zero third-party imports and the
arsenal can be edited without touching Python.

## Categories

| Category | Tools | Examples |
|---|---:|---|
| `system` | 31 | process / file / network utilities |
| `binary` | 21 | binary inspection and reverse-engineering helpers |
| `web-discovery` | 19 | content discovery, URL / parameter harvesting |
| `network` | 18 | port scanning, service probing, DNS |
| `web-vuln` | 16 | SQLi / XSS / SSRF / command-injection scanners |
| `cloud` | 12 | cloud metadata and bucket checks |
| `intelligence` | 8 | OSINT and threat-intel lookups |
| `exploit` | 7 | exploit lookup and execution helpers |
| `bugbounty` | 7 | bounty workflow helpers |
| `http-framework` | 7 | HTTP client probes |
| `password` | 4 | credential / hash tooling |
| **Total** | **150** | 85 have a local binary; 143 have a HexStrike endpoint |

## MCP tools

The MCP server exposes three tools (total 24 with the built-in 21):

| Tool | Purpose |
|---|---|
| `ctf_arsenal` | Search the catalogue by `query`, `category`, or `available_only`; returns name, description, binary, endpoint and parameter schema |
| `ctf_ext_run` | Run a catalogue tool locally: `tool` + `args` list + `target` + `timeout` |
| `ctf_ext_forward` | Forward a catalogue call to a HexStrike server: `tool` + `params` + `timeout` |

`ctfpy://arsenal` is also a readable MCP resource containing the summary and
the full 150-tool list.

## CLI

```powershell
python -m ctfpy arsenal                          # list everything
python -m ctfpy arsenal nmap                     # exact tool details
python -m ctfpy arsenal -c web-vuln --json       # category filter
python -m ctfpy arsenal --available              # only tools with a local binary
python -m ctfpy ext nmap_scan --target example.com --timeout 120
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
python -m ctfpy ext --help
```

`ctf_ext_forward` POSTs `{"params": {...}}` to `{HEXSTRIKE_URL}/{endpoint}`.
When the host is `localhost` / `127.0.0.1`, the request bypasses system HTTP
proxies so a stale `HTTP_PROXY=127.0.0.1:7890` does not break local
forwarding. Responses are truncated to 200,000 characters and timeouts are
bounded by the `timeout` argument.

## Limits and honesty

- 85 tools have a local binary; the other 65 rely on a HexStrike server (7 of
  those have no endpoint at all and return a structured error).
- `ctfpy` does not install binaries. `ctf_ext_run` looks them up on `PATH` and
  returns `missing binary` if absent.
- The catalogue is a reverse-engineered interface, not a bundled HexStrike
  installation. Tool behaviour, version strings and vendor features remain the
  upstream project's responsibility.
