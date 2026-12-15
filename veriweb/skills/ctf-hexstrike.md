---
name: ctf-hexstrike
title: HexStrike AI integration playbook
description: Use HexStrike AI as a separate MCP/HTTP tool server for heavy recon and scanners, then verify every CTF web finding with veriweb's hard evidence predicates.
tools: ctf_skill, ctf_doctor, ctf_recon, ctf_hub, ctf_go, ctf_sqlx, ctf_formsql, ctf_lfi, ctf_cmdi, ctf_xss, ctf_ssrf, ctf_redir, ctf_upload, ctf_download, ctf_csrf, ctf_webx, ctf_solve
---
# HexStrike AI integration playbook

HexStrike AI is a separate MCP server and HTTP API that wraps a large collection of
reconnaissance, web, exploit, password, cloud and binary-analysis tools. This skill explains
how to combine it with veriweb without weakening veriweb's evidence-based verdicts.

## Connection

- Upstream project: <https://github.com/0x4m4/hexstrike-ai>
- Start the HexStrike MCP server separately, for example:

  ```bash
  python hexstrike_mcp.py --server http://127.0.0.1:8888
  ```

- Register HexStrike in the MCP client as its own server (for example `hexstrike`), alongside
  `veriweb`. Keep the two servers separate: veriweb exposes its own deterministic detectors;
  HexStrike exposes the broader external tool collection.
- HexStrike's HTTP API is normally available at `http://127.0.0.1:8888`. Tool endpoints include
  `/api/tools/nmap`, `/api/tools/ffuf`, `/api/tools/nuclei`, `/api/tools/sqlmap`,
  `/api/tools/metasploit` and `/api/http-framework`. Use MCP `tools/list` on the HexStrike server
  (or its own documentation) as the source of truth for current tool names and parameter schemas;
  do not hard-code or guess parameter names.

## When to use HexStrike

Use HexStrike when the challenge needs a scanner or framework that veriweb does not implement:

| Need | Typical HexStrike tool families |
|---|---|
| Network / host enumeration | `nmap_scan`, `enum4linux_scan`, `netexec_scan`, `amass_scan`, `subfinder_scan` |
| Content / path discovery | `gobuster_scan`, `dirb_scan`, `ffuf_scan`, `feroxbuster_scan`, `wfuzz_scan` |
| Web vulnerability scanning | `nuclei_scan`, `nikto_scan`, `sqlmap_scan`, `wpscan_analyze` |
| Password / hash work | `hydra_attack`, `john_crack`, `hashcat_crack` |
| Exploit / payload generation | `metasploit_run`, `msfvenom_generate`, `generate_payload` |
| Binary / forensics | `volatility_analyze`, `gdb_analyze`, `radare2_analyze`, `binwalk_analyze`, `ropgadget_search` |
| Cloud / container checks | `prowler_scan`, `trivy_scan`, `scout_suite_assessment`, `cloudmapper_analysis` |
| Orchestration / HTTP workflows | `analyze_target_intelligence`, `bugbounty_reconnaissance_workflow`, `http_framework_test`, `browser_agent_inspect` |

Exact tool names, parameters and availability depend on the installed HexStrike version and which
CLI binaries are present on the target machine.

## Workflow

1. Load the core web playbook with `ctf_skill(name="ctf-workflow")`; this skill complements it,
   it does not replace it.
2. Confirm the target is reachable with `ctf_doctor` and gather forms, parameters and leaks with
   `ctf_recon`.
3. When a heavy scanner is warranted, call the corresponding HexStrike MCP tool (or its HTTP
   endpoint) with a scoped target and a budget/timeout. Keep the raw response for the write-up.
4. Feed candidate endpoints, parameters, files and findings from HexStrike into the matching
   veriweb detector: SQL injection → `ctf_sqlx`/`ctf_formsql`, LFI → `ctf_lfi`, command
   injection → `ctf_cmdi`, XSS → `ctf_xss`, SSRF → `ctf_ssrf`, uploads → `ctf_upload`, downloads →
   `ctf_download`, open redirect → `ctf_redir`, CSRF → `ctf_csrf`, miscellaneous → `ctf_webx`.
5. Treat HexStrike scanner text such as "vulnerable" or "possible injection" as a lead, not as
   proof. Report a finding only when the veriweb detector returns `hit: true` with non-empty
   `evidence`, or reproduce an equivalent hard proof yourself. Quote flags verbatim from tool
   output; never reconstruct or guess them.
6. If HexStrike is unavailable, continue with veriweb's native detectors and report the missing
   external server as a limitation instead of inventing scanner results.

## Reading results

- HexStrike outputs are useful for discovery, breadth and raw tool logs. Its warnings and
  heuristic matches are advisory.
- veriweb's `hit` / `evidence` / `flags` fields are the authoritative record for a confirmed web
  finding in this workflow.
- Keep a per-run trace: target URL → HexStrike tool and arguments → candidate → veriweb detector
  and arguments → evidence → flags. This makes the chain reproducible.

## Pitfalls

- Do not fire every scanner at once. Start with recon, choose the smallest tool that answers the
  question, and respect the target's instance budget.
- A scanner timeout or a missing local binary is a tool limitation, not a vulnerability verdict.
- Some HexStrike tools take shell-style `additional_args` strings; pass only values you intend,
  and avoid shell metacharacters unless the tool explicitly expects a single argument string.
