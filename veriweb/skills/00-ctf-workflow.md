---
name: ctf-workflow
title: End-to-end CTF web workflow
description: How to drive veriweb from zero to a verified flag — selftest, recon, focused detector, verdict discipline.
tools: ctf_selftest, ctf_doctor, ctf_recon, ctf_go, ctf_hub, ctf_solve, ctf_skill
---
# End-to-end CTF web workflow

Use this when you have a target URL and no idea what the challenge is.

## 1. Prove the toolchain (once per session)

Call `ctf_selftest` with no arguments. It spins up two in-process mock labs and runs the
13-case regression. Continue only when `hit: true` and `passed == 13`. (About 30 seconds,
no network needed.)

## 2. Check reachability when the target looks dead

`ctf_doctor` returns a 5-step trace: DNS → TCP → proxy env → HTTP. Use it before blaming a
detector: "instance expired" and "wrong parameter" look identical in a detector's log.

## 3. Recon

`ctf_recon` returns forms, parameter names, HTML comments leaking source, backup/VCS paths,
and `dead`. Use those parameter names to pick the focused tool in step 4. Never brute-force
paths before you know whether the page even responds.

## 4. Pick the focused detector

| Signal in recon / page | Tool | Key arguments |
|---|---|---|
| login or search form, `username` / `password` | `ctf_sqlx` | `user_param`, `pass_param`, `method` |
| `query=` style single-field concat | `ctf_formsql` | `param`, `method` |
| `file` / `path` / `page` / `include` / `view` | `ctf_lfi` | `param` |
| `download` / `filename` / `attach` | `ctf_download` | `param` |
| `ip` / `host` / `cmd` / `ping` / `domain` | `ctf_cmdi` | `param`, `method`, `data` |
| search/comment field, no obvious exec | `ctf_xss` | `param`, `method`, `data` |
| `url` / `image` / `fetch` / `callback` | `ctf_ssrf` (and `ctf_redir`) | `param` |
| `<input type=file>` | `ctf_upload` | `field`, `action` |
| POST form with no token | `ctf_csrf` | — |
| shop, price, `/charge` | `ctf_shop` | — |
| unknown / many endpoints | `ctf_hub` | `budget`, `pages` |
| everything at once, time-boxed | `ctf_go` | `budget` |
| custom rule set | `ctf_solve` | `only`, `budget` |

Load the matching skill with `ctf_skill(name=...)` for the detailed playbook
(`ctf-sqli`, `ctf-lfi`, `ctf-cmdi`, `ctf-xss`, `ctf-ssrf-redirect`, `ctf-upload`, `ctf-csrf`).

## 5. Trust only the verdict

Every tool returns the same structure:
`tool`, `hit` (bool), `evidence` (list of hard predicates), `flags`, `warnings`, `error`,
`stdout` (full trace). Branch on `hit` and quote `evidence`. See skill `ctf-verdict`.

## 6. Escalate

- `hit: true` and `flags` non-empty → solve the challenge, then run a follow-up that proves
  the flag is reproducible (e.g. `ctf_download` reading `/flag` after an LFI hit).
- `hit: true` without a flag → the primitive is confirmed; pivot to the next tool that
  turns the primitive into data (e.g. `ctf_sqlx` hit → `ctf_download`, `ctf_lfi` → read
  `/flag`, `ctf_cmdi` → `cat /flag`).
- `hit: false` → that vector is clean for these arguments. Do not retry blindly; change
  parameters or move to another vector.

## Budgets

All long tools accept `budget` (seconds, default 60–300). Set smaller budgets for chatty
agents; `ctf_go` checks the budget before every stage and stops early.
