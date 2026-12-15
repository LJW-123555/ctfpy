---
name: ctf-upload
title: File upload bypass
description: Drive ctf_upload — 12 bypass variants, then fetch the landed file and require the CTFXOK9 echo back.
tools: ctf_recon, ctf_upload, ctf_solve, ctf_go
---
# File upload bypass

## When to use

The page contains `<input type="file">` or a profile/avatar upload form. Call
`ctf_upload(url, field="file", action="", budget=150)` — `field` is the input `name`,
`action` is the upload endpoint (defaults to the form action found by recon).

## What `ctf_upload` does

Generates 12 variants and uploads each: double extension (`.php.jpg`, `.php5`), mixed case,
Content-Type swap, magic-byte-prefixed PHP, trailing dot/space, `.htaccess` override, ADS
(`file.php::$DATA`), and more. For each variant it **fetches the landed path** and only
counts it as RCE when our own `CTFXOK9` echo comes back.

## Reading the verdict

- `hit: true` and evidence like `上传 ... -> 访问 ... 返回 CTFXOK9` → upload-to-execution
  confirmed with that file path. The path is in the evidence / `returned`; use it.
- Upload succeeded but fetch returned 403/404/raw source → the primitive works but
  execution does not; this is a partial finding, not RCE. State that.
- `hit: false` → no variant survived AND executed; check the form field name and action.

## Pitfalls

- Never conclude RCE from a 200 on upload alone — the fetch-back predicate is the whole
  point of this tool.
- If the server renames files, find the returned path/link in the upload response; the tool
  parses the common `href`/JSON patterns, otherwise check `stdout`.
- CSRF token on the upload form may block requests; `ctf_csrf` can tell you whether a form
  is token-less first.
