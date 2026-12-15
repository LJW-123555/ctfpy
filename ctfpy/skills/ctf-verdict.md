---
name: ctf-verdict
title: Verdict contract — how to read and report ctfpy results
description: The exact meaning of hit / evidence / flags / warnings / error, and how to report findings without overclaiming.
tools: ctf_skill, ctf_go, ctf_hub, ctf_solve
---
# Verdict contract

Every ctfpy tool returns the same JSON object:

```json
{
  "tool": "cmdi",
  "hit": true,
  "evidence": ["回显命中 127.0.0.1;id  ->  uid=33(www-data)"],
  "flags": ["CTF2{pylab2-xss-cmdi-upload-dl-9f3a}"],
  "warnings": [],
  "error": null,
  "stdout": "...full detector log...",
  "returned": {}
}
```

MCP clients also receive this same object as `structuredContent`; the `content[0].text` is
the pretty-printed JSON.

## Rules

1. `hit: true` **requires** `evidence` to be non-empty. An evidence entry is a hard
   predicate observed in the response (e.g. `uid=33(www-data)`, `root:x:0:0`,
   `meta-data`, `CTFXOK9` fetched back, measured delay ≥ 0.96 s). Never report a finding
   as confirmed when `evidence` is empty, even if `hit` is true.
2. `hit: false` with `error: null` means "this vector is clean for these arguments", not
   "the whole target is clean". It is a valid, useful result — say what was tested.
3. `hit: false` with `error != null` is a tool error (`isError: true` in MCP). Read the
   error; do not present it as a negative finding.
4. `flags` is extracted by pattern (`CTF{...}`, `flag{...}`, etc.). If a challenge uses a
   custom prefix, read `stdout` and the underlying response for the real flag. Report the
   flag exactly as captured; never construct one.
5. `warnings` lists non-fatal caveats from detectors (blocked payloads, skipped stages,
   budget exhausted). Quote them when concluding.
6. `stdout` is the last 8 KB of the detector log for audit. Use it to find the original
   HTTP response and to reproduce the finding.
7. Partial results (`PART` in `ctf_pikachu`, or a primitive confirmed without a flag) are
   real findings but not a solved challenge. State the boundary explicitly.

## Reporting template

```
[confirmed] <vector> on <url> param=<param>
  evidence: <one line from evidence[]>
  flag: <flag or "not yet exfiltrated">
  repro: <tool name + arguments>
[tested, clean] <vectors tested> — hit=false, error=null
[could not test] <what and why> — error/warnings text
```

Anything that is not backed by a predicate goes under "hypothesis", never under
"confirmed".
