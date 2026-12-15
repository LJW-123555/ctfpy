---
name: ctf-csrf
title: CSRF check
description: Drive ctf_csrf — token-less state-changing forms, SameSite, Referer strip, and the generated PoC HTML.
tools: ctf_recon, ctf_csrf, ctf_solve
---
# CSRF check

## When to use

The target has POST forms that change state (profile save, password change, transfer) and
no obvious CSRF token, or you want a PoC HTML to show the issue.

Call `ctf_csrf(url, budget=60)`.

## What `ctf_csrf` checks

1. Parses state-changing forms, looks for a token/hidden anti-CSRF field.
2. Inspects Set-Cookie for `SameSite=Strict|Lax`.
3. Re-submits the form with the `Referer` header removed and compares the result.
4. When the form is token-less and the responses do not change without `Referer`, writes
   `csrf_poc.html` and reports a ★ evidence line.

## Reading the verdict

- `hit: true` with evidence lines about the missing token / SameSite / Referer → potential
  CSRF. This tool reports **suspicious points**, not guaranteed exploitability — say
  "token-less form, SameSite absent, Referer not enforced", not "account takeover".
- `hit: false` → the form has a token, cookies are SameSite-protected, or the request is
  rejected when Referer is missing.

## Pitfalls

- An authenticated form is required; run this with a session cookie if the app redirects to
  login (the tool uses plain urllib without auth by default).
- Do not claim CSRF from a GET link alone — the tool only treats POST forms as state-changing.
