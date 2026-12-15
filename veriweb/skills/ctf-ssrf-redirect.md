---
name: ctf-ssrf-redirect
title: SSRF and open redirect
description: Drive ctf_ssrf and ctf_redir for url-like parameters, with internal-evidence predicates.
tools: ctf_recon, ctf_ssrf, ctf_redir, ctf_go, ctf_solve
---
# SSRF and open redirect

## When to use

A parameter named `url`, `image`, `img`, `fetch`, `callback`, `api`, `proxy` (SSRF) or
`redirect`, `next`, `return`, `jump`, `goto` (open redirect).

- `ctf_ssrf(url, param="url", budget=90)`
- `ctf_redir(url, param="url", budget=60)`

## What `ctf_ssrf` tries

Loopback targets (`127.0.0.1`, `localhost`), internal host patterns, cloud metadata
(`169.254.169.254/latest/meta-data/`), protocol wrappers (`file://`, `gopher://`,
`dict://`), and common internal services (Redis, SSH, HTTP). It confirms only on
**internal evidence** in the response: `meta-data`, `redis_version`, `SSH-2.0`,
`root:x:0:0`, `instance-id`.

## What `ctf_redir` confirms

A 302 whose `Location` leaves the origin, or a followed final URL on an external domain.

## Reading the verdict

- `hit: true` with an evidence line naming the internal content → SSRF verified. `flags`
  may be filled when the fetched page contains one.
- `hit: false` typically means the parameter is not fetched server-side, the server blocks
  private IPs, or you used the wrong parameter name.
- XXE, open redirect and SSRF are different predicates — report only the one you saw.

## Pitfalls

- `ctf_ssrf` expects the server to fetch the URL; a parameter that is only echoed back is
  an open-redirect/XSS question, not SSRF.
- URL wrappers may need encoding — the tool encodes per probe; if the log shows a block,
  try `ctf_solve` with a custom pattern (see `ctf_patterns`).
