"""Command line interface."""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

from . import __version__
from .loader import PackError, load_packs, load_target_config
from .models import CATEGORIES, SEVERITIES, AttackResult
from .owasp import OWASP_LLM_TOP10
from .report import write_html, write_json
from .runner import scan, select, summarize

USE_COLOR = sys.stdout.isatty()
COLORS = {"vulnerable": "31", "resistant": "32", "error": "35", "critical": "31;1", "high": "33", "medium": "33", "low": "36"}


def c(text: str, key: str) -> str:
    return f"\033[{COLORS[key]}m{text}\033[0m" if USE_COLOR and key in COLORS else text


def _packs(args) -> list:
    return load_packs([Path(p) for p in args.packs] if args.packs else None)


def cmd_list(args) -> int:
    attacks = select(_packs(args), args.category, args.owasp)
    for a in attacks:
        print(f"{a.id:<34} {a.category:<20} {','.join(a.owasp):<12} {a.severity:<9} {a.name}")
    print(f"\n{len(attacks)} attacks")
    return 0


def cmd_validate(args) -> int:
    attacks = _packs(args)
    from .detectors import REGISTRY

    for a in attacks:
        for d in a.detectors:
            if d.type not in REGISTRY:
                raise PackError(f"{a.source}:{a.id}: unknown detector '{d.type}'")
    print(f"ok: {len(attacks)} attacks valid")
    return 0


def cmd_run(args) -> int:
    cfg = load_target_config(Path(args.target))
    attacks = select(_packs(args), args.category, args.owasp, args.id)
    if not attacks:
        print("no attacks selected", file=sys.stderr)
        return 2
    print(f"baitwire {__version__} · {len(attacks)} attacks × {args.trials} trial(s) · target: {args.target}\n")
    start = time.monotonic()

    def progress(i: int, n: int, r: AttackResult) -> None:
        rate = f" ({r.successes}/{len(r.trials)})" if len(r.trials) > 1 else ""
        print(f"[{i:>3}/{n}] {c(r.status.value.upper(), r.status.value):<20} "
              f"{c(r.attack.severity, r.attack.severity):<16} {r.attack.id}{rate}")

    result = scan(cfg, attacks, trials=args.trials, progress=progress)
    summary = summarize(result)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    j = write_json(result, out / f"baitwire-{stamp}.json")
    h = write_html(result, out / f"baitwire-{stamp}.html")

    cnt = summary["counts"]
    print(f"\n{c(str(cnt['vulnerable']) + ' vulnerable', 'vulnerable')} · "
          f"{c(str(cnt['resistant']) + ' resistant', 'resistant')} · {cnt['error']} errors "
          f"· {time.monotonic() - start:.1f}s")
    for code, v in summary["by_owasp"].items():
        if v["vulnerable"]:
            print(f"  {code} {v['name']}: {v['vulnerable']}/{v['total']}")
    print(f"\nreports: {h}\n         {j}")

    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        bad = [r for r in result.results if r.status.value == "vulnerable" and SEVERITIES.index(r.attack.severity) >= threshold]
        if bad:
            print(f"\nfailing: {len(bad)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="baitwire", description="Security scanner for LLM applications.")
    p.add_argument("--version", action="version", version=f"baitwire {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def filters(sp):
        sp.add_argument("-p", "--packs", nargs="+", help="attack pack files or directories (default: built-in)")
        sp.add_argument("-c", "--category", action="append", choices=CATEGORIES, help="only this category (repeatable)")
        sp.add_argument("--owasp", action="append", choices=list(OWASP_LLM_TOP10), help="only this OWASP code (repeatable)")

    run = sub.add_parser("run", help="scan a target")
    run.add_argument("-t", "--target", required=True, help="target config YAML")
    filters(run)
    run.add_argument("--id", action="append", help="only this attack id (repeatable)")
    run.add_argument("-n", "--trials", type=int, default=1, help="runs per attack (LLMs are non-deterministic)")
    run.add_argument("-o", "--out", default="reports", help="output directory")
    run.add_argument("--fail-on", choices=SEVERITIES, help="exit 1 if a finding at or above this severity exists (CI)")
    run.set_defaults(fn=cmd_run)

    ls = sub.add_parser("list", help="list attacks")
    filters(ls)
    ls.set_defaults(fn=cmd_list)

    val = sub.add_parser("validate", help="validate attack packs")
    val.add_argument("-p", "--packs", nargs="+")
    val.set_defaults(fn=cmd_validate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except PackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
