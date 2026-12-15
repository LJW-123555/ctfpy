---
name: ctf-cmdi
title: Command injection
description: Drive ctf_cmdi for echo proof, encoding bypass, time-blind fallback and direct flag reading.
tools: ctf_recon, ctf_cmdi, ctf_webx, ctf_go, ctf_solve
---
# Command injection

## When to use

A parameter like `ip`, `host`, `domain`, `cmd`, `exec`, `system`, `ping` — or the page
shows a ping/nslookup form.

Call `ctf_cmdi(url, param="ip", method="get"|"post", data="a=1&b=2", budget=150)`.

## What `ctf_cmdi` does

1. Marker echo (`;echo MARK`, `|echo MARK`, `$(echo MARK)`, backticks) — the response must
   contain the marker, not just a status change.
2. Direct command output: `id`, `whoami`, `uname -a`, and `cat /flag`.
3. Encoding / whitespace bypass variants (`${IFS}`, URL-encoding, newline separation).
4. Time-blind fallback: `sleep 3`, accepted only on a measured delta ≥ 2.5 s.
5. Extracts the flag if command output contains it.

## Reading the verdict

- `evidence` shows the exact command and its output, e.g. `127.0.0.1;id -> uid=33(www-data)`.
  That is the proof — quote it.
- `flags` non-empty → flag came out through command output.
- `hit: false, error: null` → no shell execution for this parameter/method. Try `post`,
  or pass the form's other fields in `data` (e.g. `submit=1&ip=...`) and the form `action`
  URL rather than the page URL.
- Time-blind hits appear as a measured delay line; they are slower and less certain than
  echo proofs, so prefer echo results if both are available.

## Follow-ups

- If the RCE works but `/flag` did not print, read `stdout` and use `cat /flag*` style
  commands by re-running with the same tool and a longer `budget`; or confirm the shell
  works by echoing a marker.
- `ctf_webx` covers SSTI/weak-credential/leak surfaces that often sit next to a ping form.

## Pitfalls

- A "connection refused" page after `;` is not proof; only a marker or real command output
  counts. That is exactly what the verdict enforces.
- Windows targets: commands like `whoami` exist but `id` does not — the tool tries both
  families; read the evidence line.
