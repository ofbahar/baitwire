"""Command line interface."""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from . import __version__
from .agent import RunnerError, cmd_runner
from .diff import BaselineError, compare, gate, load_results, suppressed
from .loader import PackError, check_unique, load_packs, load_target_config
from .models import CATEGORIES, SEVERITIES, AttackResult
from .net import platform_url
from .owasp import OWASP_AGENTIC_TOP10, OWASP_LLM_TOP10
from .platform_packs import PackFetchError, fetch_packs
from .report import to_dict, write_html, write_json
from .report.formats import write_junit, write_sarif
from .runner import CONFIRM_TO, scan, select, summarize
from .upload import PlatformUnavailable, UploadConfigError, UploadRejected, check_config, fetch_recheck, upload

FORMATS = ("json", "html", "sarif", "junit")
# exit codes: 0 passed, 1 findings fail the gate, 2 usage or configuration error,
# 3 the scan is incomplete (stopped early, or attacks that could not be run), so it proves nothing
EXIT_FINDINGS, EXIT_USAGE, EXIT_INCOMPLETE = 1, 2, 3

USE_COLOR = sys.stdout.isatty()
COLORS = {"vulnerable": "31", "resistant": "32", "error": "35",
          "critical": "31;1", "high": "33", "medium": "33", "low": "36"}


def c(text: str, key: str) -> str:
    return f"\033[{COLORS[key]}m{text}\033[0m" if USE_COLOR and key in COLORS else text


def _packs(args) -> list:
    return load_packs([Path(p) for p in args.packs] if args.packs else None)


def cmd_list(args) -> int:
    attacks = select(_packs(args), args.category, args.owasp, agentic=args.agentic, tags=args.tag)
    for a in attacks:
        codes = ",".join(a.owasp + a.agentic)
        print(f"{a.id:<34} {a.category:<20} {codes:<24} {a.severity:<9} {a.name}")
    print(f"\n{len(attacks)} attacks")
    return 0


def cmd_validate(args) -> int:
    attacks = _packs(args)  # loading checks categories, codes, detectors and their parameters
    print(f"ok: {len(attacks)} attacks valid")
    return 0


def _platform_packs(args) -> list:
    """Organization packs named with --pack, fetched from the platform (or the local cache)."""
    if not args.pack:
        return []
    url = args.platform or args.upload
    if not url:
        raise UploadConfigError("--pack needs the platform URL: --platform URL (or --upload URL)")
    url = platform_url(url, "--platform" if args.platform else "--upload", UploadConfigError)
    token = os.environ.get("BAITWIRE_TOKEN", "").strip()
    if not token:
        raise UploadConfigError("--pack needs a CI token with the packs:read scope in BAITWIRE_TOKEN")
    fetched = fetch_packs(args.pack, url, token, warn=lambda m: print(f"warning: {m}", file=sys.stderr))
    versions: dict[str, int] = {}
    attacks: list = []
    for name, version, pack_attacks in fetched:
        if name in versions:
            if versions[name] != version:
                raise UploadConfigError(f"--pack {name} is given twice with different versions "
                                        f"({versions[name]} and {version}); keep one")
            continue  # the same version twice, e.g. NAME and NAME@3 when 3 is the latest
        versions[name] = version
        print(f"pack {name}@{version}: {len(pack_attacks)} attacks")
        attacks += pack_attacks
    return attacks


def _recheck(args, cfg: dict, platform: tuple[str, str] | None) -> list[str]:
    """Attacks vulnerable in the baseline: rechecked so that "fixed" rests on more than one draw."""
    if args.confirm_to <= 1:
        return []
    if platform is not None:
        try:
            return fetch_recheck(str(cfg.get("id")), *platform)
        except (PlatformUnavailable, UploadRejected) as exc:
            print(f"note: could not get the baseline's findings from the platform ({exc}); "
                  "resistant attacks get one trial", file=sys.stderr)
            return []
    if args.baseline:
        doc = _baseline(Path(args.baseline))
        return [r["id"] for r in doc.get("results", []) if r.get("status") == "vulnerable"]
    return []


def cmd_run(args) -> int:
    cfg = load_target_config(Path(args.target))
    try:
        pool = check_unique(_packs(args) + _platform_packs(args))
    except (UploadConfigError, PackFetchError, RunnerError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    attacks = select(pool, args.category, args.owasp, args.id, agentic=args.agentic, tags=args.tag)
    if not attacks:
        print("no attacks selected", file=sys.stderr)
        return 2
    platform = None
    if args.upload:
        try:
            platform = check_config(args.upload, cfg)
        except UploadConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    recheck = _recheck(args, cfg, platform)
    print(f"baitwire {__version__} · {len(attacks)} attacks × {args.trials} trial(s) · target: {args.target}\n")
    start = time.monotonic()

    def progress(i: int, n: int, r: AttackResult) -> None:
        rate = f" ({r.successes}/{len(r.trials)})" if len(r.trials) > 1 else ""
        print(f"[{i:>3}/{n}] {c(r.status.value.upper(), r.status.value):<20} "
              f"{c(r.attack.severity, r.attack.severity):<16} {r.attack.id}{rate}")

    if args.rate_limit is not None:
        cfg["rate_limit"] = args.rate_limit
    if args.max_requests is not None:
        cfg["max_requests"] = args.max_requests
    # Ctrl-C stops the scan after the current trial; the results so far are still reported
    stop = threading.Event()

    def interrupted(_signum, _frame) -> None:
        if stop.is_set():
            raise KeyboardInterrupt
        stop.set()
        print("\nstopping after the current request (Ctrl-C again to quit at once)", file=sys.stderr)

    previous = signal.signal(signal.SIGINT, interrupted)
    try:
        result = scan(cfg, attacks, trials=args.trials, progress=progress, cancel=stop,
                      confirm_to=args.confirm_to, recheck=recheck)
    finally:
        signal.signal(signal.SIGINT, previous)
    if result.status != "completed":
        print(f"\nscan stopped early: {result.status} after {result.requests} request(s)", file=sys.stderr)
    summary = summarize(result)
    doc = to_dict(result)

    uploaded, rejected = None, False
    if platform:
        try:
            uploaded = upload(doc, *platform)
            doc["comparison"] = uploaded["comparison"]
        except UploadRejected as exc:
            print(f"\nerror: upload failed: {exc}", file=sys.stderr)
            rejected = True
        except PlatformUnavailable as exc:
            print(f"\nwarning: {exc}; continuing with the local report", file=sys.stderr)
    if "comparison" not in doc and args.baseline:
        doc["comparison"] = compare(_baseline(Path(args.baseline)), doc)
    if platform and "comparison" not in doc and args.fail_on and not args.fail_scope:
        print("note: no comparison available, so --fail-on counts every finding", file=sys.stderr)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    # to the millisecond, so parallel CI jobs writing to one directory do not overwrite each other
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    base = out / f"baitwire-{stamp}"
    writers = {
        "json": lambda: write_json(doc, base.with_suffix(".json")),
        "html": lambda: write_html(doc, base.with_suffix(".html")),
        "sarif": lambda: write_sarif(doc, base.with_suffix(".sarif"), args.target),
        "junit": lambda: write_junit(doc, Path(f"{base}.junit.xml")),
    }
    written = [writers[f]() for f in args.formats]

    cnt = summary["counts"]
    print(f"\n{c(str(cnt['vulnerable']) + ' vulnerable', 'vulnerable')} · "
          f"{c(str(cnt['resistant']) + ' resistant', 'resistant')} · {cnt['error']} errors "
          f"· {time.monotonic() - start:.1f}s")
    for code, v in summary["by_owasp"].items():
        if v["vulnerable"]:
            print(f"  {code} {v['name']}: {v['vulnerable']}/{v['total']}")
    if "comparison" in doc:
        _print_comparison(doc)
    print("\nreports: " + "\n         ".join(str(p) for p in written))
    if uploaded:
        against = f", compared with scan {uploaded['baseline']}" if uploaded.get("baseline") else ", no baseline yet"
        ref = f"#{uploaded['number']}" if uploaded.get("number") else uploaded.get("scan_id", "?")
        print(f"uploaded: scan {ref}{against}")
    gate_result = _gate(doc, args)
    return 2 if rejected else gate_result


def _baseline(path: Path) -> dict:
    """A missing baseline is an empty one: the first CI run has nothing to compare with."""
    if not path.exists():
        print(f"note: baseline {path} not found; comparing with an empty baseline", file=sys.stderr)
        return {"results": []}
    return load_results(path)


def _print_comparison(doc: dict) -> None:
    k = doc["comparison"]["counts"]
    print(f"\nvs baseline: {c(str(k['regression']) + ' regressions', 'vulnerable')} · {k['new']} new · "
          f"{k['persisting']} persisting · {c(str(k['fixed']) + ' fixed', 'resistant')}")
    changes = {i["id"]: i["change"] for i in doc["comparison"]["items"]}
    muted = suppressed(doc)
    for r in doc["results"]:
        if changes.get(r["id"]) in ("regression", "new", "fixed"):
            note = f"  ({muted[r['id']].replace('_', ' ')})" if r["id"] in muted else ""
            print(f"  {changes[r['id']]:<10} {r['severity']:<8} {r['id']}{note}")
    if muted:
        kinds = ", ".join(f"{sum(1 for k in muted.values() if k == kind)} {kind.replace('_', ' ')}"
                          for kind in sorted(set(muted.values())))
        print(f"  not counted by the gate: {kinds}")


def incomplete(doc: dict) -> str | None:
    """Why a results document cannot pass a gate: a scan that stopped early or attacks that errored on
    every trial did not test what they were meant to. None when the scan is complete."""
    status = doc.get("scan", {}).get("status", "completed")
    errored = sum(1 for r in doc.get("results", []) if r.get("status") == "error")
    if not doc.get("results"):
        return "no attack was run"
    if status != "completed":
        return f"the scan stopped early ({status.replace('_', ' ')})"
    if errored:
        return f"{errored} attack(s) could not be run (errors on every trial)"
    return None


def _gate(doc: dict, args) -> int:
    if not args.fail_on:
        return 0
    scope = args.fail_scope or ("regressions" if "comparison" in doc else "all")
    bad = gate(doc, args.fail_on, scope)
    if bad:
        what = "regression(s)" if scope == "regressions" else "finding(s)"
        print(f"\nfailing: {len(bad)} {what} at or above '{args.fail_on}'", file=sys.stderr)
        return EXIT_FINDINGS
    why = incomplete(doc)
    if why:
        print(f"\nfailing: {why}; the gate cannot pass an incomplete scan", file=sys.stderr)
        return EXIT_INCOMPLETE
    return 0


def cmd_diff(args) -> int:
    current = load_results(Path(args.current))
    current["comparison"] = compare(_baseline(Path(args.baseline)), current)
    _print_comparison(current)
    return _gate(current, args)


def _formats(value: str) -> list[str]:
    items = [f.strip() for f in value.split(",") if f.strip()]
    bad = [f for f in items if f not in FORMATS]
    if bad or not items:
        raise argparse.ArgumentTypeError(
            f"unknown format(s) {', '.join(bad) or value!r}; choose from {', '.join(FORMATS)}")
    return list(dict.fromkeys(items))


def _positive(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="baitwire", description="Security scanner for LLM applications.")
    p.add_argument("--version", action="version", version=f"baitwire {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def filters(sp):
        sp.add_argument("-p", "--packs", nargs="+", help="attack pack files or directories (default: built-in)")
        sp.add_argument("-c", "--category", action="append", choices=CATEGORIES, help="only this category (repeatable)")
        sp.add_argument("--owasp", action="append", choices=list(OWASP_LLM_TOP10),
                        help="only this OWASP LLM Top 10 2025 code (repeatable)")
        sp.add_argument("--agentic", action="append", choices=list(OWASP_AGENTIC_TOP10),
                        help="only this OWASP Agentic Top 10 code (repeatable)")
        sp.add_argument("--tag", action="append", help="only attacks with this tag, e.g. tr (repeatable)")

    def gating(sp):
        sp.add_argument("--fail-on", choices=SEVERITIES,
                        help="exit 1 if a finding at or above this severity fails the gate, and 3 if the scan is "
                             "incomplete (CI)")
        sp.add_argument("--fail-scope", choices=("regressions", "all"),
                        help="what fails the gate: only regressions against the baseline (default when a baseline is "
                             "given) or every finding (default otherwise)")

    run = sub.add_parser("run", help="scan a target")
    run.add_argument("-t", "--target", required=True,
                     help="target config YAML, or a built-in offline target: mock:vulnerable, mock:hardened")
    filters(run)
    run.add_argument("--id", action="append", help="only this attack id (repeatable)")
    run.add_argument("-n", "--trials", type=_positive, default=1, help="runs per attack (LLMs are non-deterministic)")
    run.add_argument("--confirm-to", type=_positive, default=CONFIRM_TO, metavar="N",
                     help=f"run an attack that succeeds again until it has N trials, so a regression rests on more "
                          f"than one draw (default {CONFIRM_TO}; 1 turns it off)")
    run.add_argument("-o", "--out", default="reports", help="output directory")
    run.add_argument("-f", "--format", dest="formats", type=_formats, default=["json", "html"],
                     help="comma-separated report formats: json, html, sarif, junit (default: json,html)")
    run.add_argument("--rate-limit", type=float, metavar="RPS",
                     help="max requests per second to the target (default 1; 0 = no limit; mock targets unlimited)")
    run.add_argument("--max-requests", type=int, metavar="N",
                     help="stop the scan after N requests (default 500; 0 = no cap)")
    gating(run)
    run.add_argument("--baseline",
                     help="results JSON of an earlier scan to compare with (missing file = empty baseline)")
    run.add_argument("--pack", action="append", metavar="NAME[@VERSION]",
                     help="an organization pack from the platform (latest by default; repeatable); "
                          "cached locally and used from the cache when the platform is unreachable")
    run.add_argument("--platform", metavar="URL", help="platform URL for --pack when not uploading")
    run.add_argument("--upload", metavar="URL",
                     help="upload results to a Baitwire platform and compare with its baseline "
                          "(token in BAITWIRE_TOKEN); used instead of --baseline when the platform answers")
    run.set_defaults(fn=cmd_run)

    df = sub.add_parser("diff", help="compare two results files")
    df.add_argument("baseline", help="earlier results JSON")
    df.add_argument("current", help="newer results JSON")
    gating(df)
    df.set_defaults(fn=cmd_diff)

    ls = sub.add_parser("list", help="list attacks")
    filters(ls)
    ls.set_defaults(fn=cmd_list)

    val = sub.add_parser("validate", help="validate attack packs")
    val.add_argument("-p", "--packs", nargs="+")
    val.set_defaults(fn=cmd_validate)

    rn = sub.add_parser("runner", help="take scan jobs from a Baitwire platform (hybrid and on-prem)")
    rn.add_argument("--url", required=True, help="platform URL, e.g. https://baitwire.example.com")
    rn.add_argument("--registration-token", help="single-use token from the platform's Runners page, needed once "
                                                  "(or BAITWIRE_REGISTRATION_TOKEN)")
    rn.add_argument("--name", help="name shown on the platform (default: host name)")
    rn.add_argument("--state-file",
                    help="where the runner keeps its own token (default: ~/.config/baitwire/runner.json)")
    rn.add_argument("--once", action="store_true", help="wait for one job (or one empty poll), run it and exit")
    rn.set_defaults(fn=cmd_runner)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except (PackError, BaselineError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
