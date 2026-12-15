---
name: ctf-sqli
title: SQL injection triage and extraction
description: Choose and drive ctf_sqlx / ctf_formsql and read the evidence — UNION, error-based, time-blind, double-write bypass.
tools: ctf_recon, ctf_sqlx, ctf_formsql, ctf_solve, ctf_download
---
# SQL injection

## When to use

`ctf_recon` found a login/search form or a parameter like `username`, `id`, `query`.
Pick:

- two fields (user + pass) → `ctf_sqlx(user_param="username", pass_param="password", method="get"|"post")`
- one field whose value is pasted into SQL (`query=`, `id=`) → `ctf_formsql(param="query", method="post")`
- you do not know the parameter → run `ctf_solve` first (its `union-login` / `form-sqli` rules call these).

## What the tool does

`ctf_sqlx` runs, in order:

1. Auth-bypass probes (`' or 1=1#`, `' or 1=1-- -`, …) for `#` / `-- -` comment styles.
2. `ORDER BY` column count, then a random marker to find the echoed column.
3. `information_schema` → schema → tables → columns → dump of text-like columns.
4. Error-based extraction (`XPATH syntax error: '~...'`).
5. Time-blind extraction (`AND SLEEP(1.2)`, accepted at delta ≥ 0.96 s).
6. Double-write bypass when the server **strips** `or`/`union`/`select` instead of blocking
   them (`str_replace` behavior: `ununionion` → `union`).

## Reading the verdict

- `hit: true` with an evidence line like `UNION 注入成功 ...` → the injection is real.
- `flags` non-empty → the dump already contains the flag.
- `hit: true` but no flag → the injection worked but the flag is in another table or file;
  read `stdout` for the dumped schema/tables and re-run with targeted arguments, or pivot
  to `ctf_download` if the DB account can read files.
- `hit: false, error: null` → no SQLi for these parameters/method; try the other method
  (`get` vs `post`) or another parameter before moving on.

## Pitfalls

- The form may post to a different `action=` URL than the page URL — `ctf_recon` reports
  the form action; pass that URL.
- Filtered keywords: do not assume `hit: false` means "no SQLi" if the page echos
  `Hacker!` / `filtered`; the double-write stage handles `str_replace`-style filters but not
  real WAFs.
- Time-based checks need a stable network; a `budget` under 30 s may cut the blind stage
  short. Raise `budget` to 120+ when trying blind extraction.
