# Why AI pentest agents lie about success

*A field note from building a CTF tool that refuses to guess.*

---

In 2024 I watched an agent-driven scan report four "confirmed" vulnerabilities on a deliberately vulnerable VM. I re-ran every one by hand. Two were wrong, one was the same bug counted twice, and one was a WAF block page that happened to return HTTP 200.

The agent was not hallucinating in the usual sense. It never invented a request or a response. Every line it reported was really in the traffic. What it invented was the **word "confirmed"**.

This is the structural problem with LLM-driven security tooling, and it is not solved by a better model. It is solved by giving the model something it cannot bluff: an oracle.

---

## The failure mode is not hallucination, it is unfalsifiability

Ask a human pentester to prove SQL injection and they will show you two responses that differ for exactly one reason. Ask an agent to prove the same thing and you often get:

> The `' OR 1=1--` payload returned a different response than the baseline, so authentication was bypassed.

Look at what that sentence treats as evidence. "Different response" is not a predicate. A WAF block page is different. A soft 404 is different. A rate-limit banner is different. A `Set-Cookie` rotation is different.

The agent is not lying on purpose. It has no notion of *passing a test* — only of producing text that resembles a successful test report. Given a stream where the only feedback signal is "did the HTTP call go through", every response looks like data, and every difference looks like a finding.

Worse: the agent is scored on how plausible its report reads. That is exactly the pressure that produces confident wrong answers.

I got tired of auditing this by hand, so I built the opposite. Every detector in [veriweb](https://github.com/LJW-123555/veriweb) must terminate in a predicate that can only be true if the exploit actually worked. If the predicate fails, the tool prints `no hit` — never "possibly vulnerable", never a confidence score.

Here is what that looks like in practice, taken from a real run against a local lab.

---

## Case 1: twelve LFI payloads, two real hits

The tool tries directory traversal, wrapper bypasses, `data://`, `phar://`, `expect://` — the usual list. Against this particular lab, the filtering blocks `php://filter/convert.base64-encode` outright:

```
BLOCK  php://filter/convert.base64-encode/resource=index.php -> Hacker!
BLOCK  php://filter/read=convert.base64-encode/resource=index.php -> Hacker!
PASS   php://filter/convert.iconv.UTF-8.UTF-16/resource=index.php -> 172B
```

Two payloads got past the filter. A filter-bypass scanner stops here and reports "LFI via iconv chain". But "the request was not blocked" is not "the file came out". So the tool checks what actually came back.

Then it tries the boring ones:

```
同基线 /etc/passwd     -> 53B (soft 404 / not echoed, not a pass)
同基线 ../../../../etc/passwd -> 53B (soft 404 / not echoed, not a pass)
同基线 ....//....//....//etc/passwd -> 53B (soft 404 / not echoed, not a pass)
```

Every one of these returned **HTTP 200**. A naive scanner counts that as a hit. The baseline request — for a file that does not exist — is 53 bytes. These 53-byte responses are the application's friendly "file not found" page. There is no traversal here. There is a router that never 404s.

The distinction between "the server said 200" and "the file contents came back" is the entire difference between a real finding and a fabricated one.

---

## Case 2: filter bypass that looks like success but is not

This lab removes `or`, `union`, `select` from input. Standard bypass: double every keyword.

```
GET ...?username=1' or 1=1#      -> normal response
GET ...?username=1' oorr 1=1#    -> normal response   ← bypass worked, but this is a *test*
GET ...?username=admin' oorr 1=1# -> ★ injection confirmed
```

The second request returning normally does not mean the bypass worked — it means the query executed *and returned nothing*. The payload has to be shaped correctly (`admin'` prefix, comment terminator) before a single row comes back:

```
★ 注入命中: username=admin' or 1=1#
  注释符回退：# -> -- -
  列数 = 3
  回显列 = 2
```

Notice `注释符回退: # -> -- -`. The original `#` comment worked, then stopped working once the payload got longer — because the request was URL-encoded and `#` needs to survive transport. The tool tried `-- -` and confirmed which one the backend honours. That is information you cannot guess; you have to test it and observe.

An agent that skips this step reports a bypass that does not extract anything, and the report is unactionable.

---

## Case 3: HTTP 200 on upload means nothing

Upload bypasses are the worst offenders. The scanner uploads `shell.php` with a PNG header, gets a 302 to the file URL, follows it, gets 200, and reports RCE.

But 200 on the file URL might be the application's "upload rejected" page. It might be the file, served as `text/plain` because nginx refuses to hand `.php` to PHP-FPM. It might be a 200 from the CDN's error page.

The only predicate that means anything: **the file is fetched back and the server executes it.**

```python
# upload.py (simplified)
r = post(upload_url, files={"file": ("a.php", PNG_MAGIC + PHP_PAYLOAD, "image/png")})
if r.status_code not in (200, 302):
    return None
url = resolve_uploaded_url(r)
back = get(url)
if PHP_MARKER not in back.text:      # marker echoed by the payload itself
    return None                       # uploaded, served, but NOT executed
return hit(url)
```

The marker is a random string generated per run and echoed by the PHP payload. If the response contains it, PHP ran. If not, the upload is a file, not a shell. This one check eliminates roughly every false-positive upload finding I have ever received from an automated tool.

---

## The four oracle types

Everything above reduces to four predicates. I have not needed a fifth.

| Type | Predicate | Example |
|---|---|---|
| **Echo** | Command output appears in the response | `127.0.0.1;id` → `uid=33(www-data)` |
| **Content** | The requested file's real bytes come back | `/etc/passwd` → `root:x:0:0` |
| **Differential** | True/false payloads produce a *repeating* difference | boolean SQLi, time-based blind |
| **Callback** | The uploaded/planted artifact is fetched back and runs | marker string in response |

Each one is binary. Each one is falsifiable by a single follow-up request. None of them can be satisfied by a WAF page, a soft 404, or a polite error message.

The differential type deserves a note, because it is the one people get wrong most often. A single difference between two responses is not evidence — rate limiting, cache misses and load balancing all produce single differences. The predicate requires the difference to **reproduce** across repeats, and to invert when the payload inverts. That is what separates blind SQLi from noise.

---

## Why this matters more for agents than for humans

A human pentester already carries an implicit oracle. When they see a 53-byte response to `/etc/passwd`, they know that is not a passwd file. Years of pattern matching do the work the tool failed to do.

An LLM has no such grounding. It has seen a great many CTF write-ups where "the page changed" precedes "flag captured", and it will reproduce that narrative given any page change at all. This is not a capability gap that scaling fixes. It is a missing measurement.

Which means: if you are building an agent that touches security tooling, **the tool's output format is the safety mechanism**. Give the agent prose and it will summarise optimistically. Give it:

```json
{
  "tool": "ctf_cmdi",
  "hit": true,
  "evidence": ["回显命中 127.0.0.1;id  ->  uid=33(www-data)"],
  "flags": ["CTF2{pylab2-..."],
  "returned": 1
}
```

...and the agent has nothing to interpret. Either `hit` is true and there is a string proving it, or it is false. The agent's job collapses from "decide whether this looks like a win" to "report what the field says".

That is why veriweb ships an MCP server. Not because MCP is fashionable, but because a machine-checkable result is the only kind an agent can be trusted to relay.

---

## Where hard oracles do not save you

Two honest limitations.

**First, the oracle is only as good as its marker.** If the application reflects your request body into the response, an echo oracle can be fooled by reflection rather than execution. veriweb mitigates this by generating a per-run random marker and requiring it to appear *after* command execution boundaries — but a sufficiently creative app can still defeat it. Treat a hit as "worth a human look", not as a proof of compromise.

**Second, oracles do not compose.** Five individually-proven primitives do not automatically chain into a proven exploit chain. Each step's oracle covers its own step. The composition still needs a human, or at minimum a separate end-to-end predicate (usually: did the final shell return a command's output).

I would rather ship a tool that says "13 checks passed, 0 inconclusive" than one that says "94% confidence" — because the second number cannot be audited and the first one can.

---

## The uncomfortable conclusion

Most of what passes for "AI-powered pentesting" today is a language model narrating a scanner's output. The scanner emits ambiguous signals, the model resolves the ambiguity in the direction of a better story, and the report reads beautifully.

The fix is not a better model. It is refusing to emit ambiguous signals in the first place.

If a tool cannot state the exact predicate that would prove it wrong, it is not a detector. It is a suggestion generator.

---

*veriweb is a CTF web automation tool built on this principle — zero dependencies, 20 MCP tools + 10 skill playbooks (including the HexStrike AI integration playbook), every verdict backed by a hard oracle. `python ctf.py selftest` runs 13 checks against a local lab and prints a scoreboard; the current release is 13/13. Source: [github.com/LJW-123555/veriweb](https://github.com/LJW-123555/veriweb).*
