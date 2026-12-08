# Changelog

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
