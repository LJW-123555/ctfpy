---
name: ctf-xss
title: Cross-site scripting (reflected XSS)
description: Drive ctf_xss — marker reflection, context classification, per-context payload, unescaped-document check.
tools: ctf_recon, ctf_xss, ctf_go, ctf_solve
---
# Reflected XSS

## When to use

A search/comment/profile field whose value comes back in the page. Call
`ctf_xss(url, param="q", method="get", data="", budget=90)`.

## What `ctf_xss` does

1. Sends a unique marker and locates every reflection point.
2. Classifies the context at each point: `text`, `attr_d` (double-quoted attribute),
   `attr_s` (single-quoted), `script`, `comment`.
3. Sends a context-specific payload per context (closing the attribute/script first when
   needed) and checks that the payload survives **verbatim** — no `&lt;` entity, no strip.
4. Returns the working payload(s) and whether the unescaped payload appears.

## Reading the verdict

- `hit: true` and evidence like `text 上下文 ... payload 原样出现` → reflected XSS confirmed
  with that payload. Quote the payload from `returned`.
- `hit: false` → the page escaped or filtered all payloads; a different context (e.g. stored
  in the profile page) may still be vulnerable — `ctf_xss` only checks reflected output.
- `ctf_csrf` findings and XSS findings are independent; do not claim XXE/CSRF from an XSS hit.

## Pitfalls

- HTML-encoded reflection (`&lt;script&gt;`) is **not** a hit — the verdict enforces this.
- If the marker never appears, the parameter is not reflected at all (cookie/session context
  or another endpoint); try the form's `action` URL or a different parameter.
