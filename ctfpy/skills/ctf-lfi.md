---
name: ctf-lfi
title: File inclusion and arbitrary file read
description: Drive ctf_lfi for traversal, php://filter, base64 source read, iconv bypass, and follow up with ctf_download / flag reading.
tools: ctf_recon, ctf_lfi, ctf_download, ctf_solve
---
# File inclusion / arbitrary read

## When to use

A parameter is named `file`, `filename`, `path`, `page`, `include`, `inc`, `tpl`,
`template`, `view`, `src`, `download`, or `attach` — or a page prints `Warning: include()` /
`failed to open stream`.

- include-style parameter → `ctf_lfi(url, param="file")`
- download-style endpoint (`download.php?file=`) → `ctf_download(url, param="file")`

## What `ctf_lfi` tries

1. Traversal to `/etc/passwd` (Linux) and `win.ini` (Windows).
2. `php://filter/convert.base64-encode/resource=index.php` — source read.
3. If `base64` is blacklisted, an `iconv` chain that still ends in base64 but never
   contains the banned word.
4. Sensitive files and `/flag`, `/flag.txt`.

## Reading the verdict

- Evidence lines name the exact wrapper/path that worked, e.g.
  `php://filter ... -> <?php ...`. `flags` is filled if `/flag` was reachable.
- Base64 bodies are decoded automatically; a long base64 blob in `stdout` means the source
  was read — decode it or search it for the flag comparison logic.
- `hit: false` with `error: null` → none of the wrappers worked with this parameter; check
  whether the parameter belongs to a different tool (e.g. `ctf_sqlx`).

## Follow-ups

- After confirming LFI, use `ctf_download(url, param=...)` with the same parameter to read
  `/flag` and `/proc/self/environ` if the first tool did not already get it.
- If the source reveals a flag file path, request it through the same wrapper.

## Pitfalls

- Relative include paths resolve differently: the tool tries both absolute and `../`
  forms; do not hand-craft unless the log shows which form works.
- A parameter called `page` may be a router, not a file include — rely on the evidence
  predicate (`root:x:0:0`, `<?php`, base64 decode) rather than the name.
