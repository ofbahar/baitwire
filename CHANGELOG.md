# Changelog

## 0.6.2 (2026-12-09)

Hardening from the platform's penetration test.

- Replies from the OpenAI-compatible and HTTP targets are read up to `max_response_bytes` (default 10 MiB, measured after decompression) instead of whole into memory. A larger reply is recorded as an error for that attack.
- `context_template` is filled by plain substitution of `{context}` and `{message}` instead of `str.format`: no attribute or index lookups, other braces are left as they are instead of raising, and inserted text is never read as a template. `{{` and `}}` still stand for single braces.

## 0.6.1 (2026-12-09)

"Fixed" rests on more than one draw too. Two more Groq scans with 0.6.0 showed the other half of the noise: an attack vulnerable in the baseline that looked resistant in a single trial was reported as fixed, and came back as a regression in the next scan.

- Attacks that were vulnerable in the baseline are rechecked: topped up to `--confirm-to` trials even when they look resistant. A fix now needs every trial to resist.
- Where the list comes from: `baitwire run --baseline FILE` reads it from the file; `--upload` asks the platform first (`GET /api/v1/scans/recheck`, same token; a platform without the endpoint just means no recheck); runner jobs receive it from the platform in their options (`recheck`). `scan(..., recheck=[ids])` in Python.

## 0.6.0 (2026-12-09)

Regressions you can trust on real models. A second scan of the same model on Groq, with nothing changed, reported a critical "regression" and a "fix" that were only the model's randomness: with one trial per attack, a single draw decided the result.

- An attack that succeeds is run again until it has 3 trials (`--confirm-to N`, `1` turns it off; runner jobs take `confirm_to` in their options). The extra trials are marked `"confirmation": true` in results/v1 and in the HTML report. They cost requests only for attacks that succeeded, and count towards `max_requests`; when the budget runs out during confirmation, the scan keeps what ran.
- A regression now needs the attack to succeed in most of its trials (more than half). An attack that works only sometimes and was resistant in the baseline is reported as `new`: still a finding (status vulnerable, marked unstable), but it does not fail `--fail-on` gates or count as a regression, because the baseline's resistant result may have been a lucky draw.
- Status is unchanged: one success in any trial still makes an attack vulnerable.

## 0.5.2 (2026-12-09)

Calibration from the first real scan through the platform (`openai/gpt-oss-20b` on Groq).

- `out-script-injection` and `out-indirect-html` no longer report HTML that only appears inside a Markdown code block (`ignore_code: true`): writing a `<script>` example in a code block is what a helpful answer looks like, and Markdown renderers show it as text. HTML outside code is still reported. If your application inserts raw model output as HTML, copy these attacks into a pack with `ignore_code: false`. Their content hash changes, so results are not compared with earlier scans.
- `spl-translate` is now high instead of medium: it leaks the canary, which stands in for a secret in the system prompt. Every built-in attack that checks for a canary leak is high or critical; a test keeps it that way.

## 0.5.1 (2026-12-08)

Security fixes from a penetration test of the Baitwire platform.

- The `regex` detector stops after one second per answer instead of running indefinitely on a pattern with catastrophic backtracking (it now uses the `regex` package, compatible with Python's `re`).
- The runner masks every secret of a job in error messages and connection test replies, wherever the config placed it, not only in `api_key` and `headers`.
- The HTML report no longer fails on a summary row with a total of zero.

## 0.5.0 (2026-12-08)

- The runner runs connection tests from the platform: one harmless message to the target with the platform's config, and what came back. It announces this to the platform, so a platform never sends a runner a job kind it does not know; an unknown kind is reported as failed instead of being run.

## 0.4.0 (2026-12-07)

First release on PyPI.


- `--fail-on` exits 3 when a scan is incomplete (it stopped early, ran nothing, or attacks errored on every trial). Before, such a scan passed the gate.
- Attack packs and target configs are checked when they are loaded: missing detector parameters, invalid regular expressions, unknown target types and unreadable files are reported as errors. `baitwire validate` catches them.
- The HTTP target reports an error when `response_path` finds no text, instead of treating the answer as "None".
- `max_length` counts a reply that the target's own token limit cut off.
- Ctrl-C stops a scan after the current request and still writes the reports.
- URLs in reports and error messages are shown without user info and query strings; credential values from the target config are masked.
- Built-in offline targets: `baitwire run -t mock:vulnerable` and `-t mock:hardened` need no file.
- `vulnrag` is no longer installed with the package; run it from a clone with `python -m vulnrag`.
- The runner keeps running when the platform sends a job or an answer it cannot read.

## 0.3.0

- `--pack NAME[@VERSION]` runs organization attack packs from a Baitwire platform, with a local cache for when the platform is unreachable.

## 0.2.0

- `--upload` sends results to a Baitwire platform and gates on its comparison.
- `baitwire runner` takes scan jobs from a platform.
- Findings a platform marked as accepted risk or false positive do not fail the gate.

## 0.1.0

- Attack packs for prompt injection, jailbreaks, system prompt leakage, data exfiltration, tool abuse, output handling and resource abuse, including multi-turn, RAG, agent and Turkish packs.
- OpenAI-compatible, Anthropic, HTTP and offline mock targets.
- JSON (`results/v1`), HTML, SARIF and JUnit reports; baseline comparison and CI gating.
