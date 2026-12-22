"""python -m pqaudit <cargo-root> [--resolve] [--json | --sarif] [--fail-on high|medium|info|never]
                      [--baseline FILE | --write-baseline FILE]"""
import argparse
import sys
from pathlib import Path

from .scan import (SEVERITY_ORDER, BaselineError, ResolveError, apply_baseline, baseline_json, find_manifests,
                   load_baseline, scan_resolved, scan_static, to_json, to_sarif)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pqaudit", description=__doc__)
    ap.add_argument("root", type=Path)
    ap.add_argument("--resolve", action="store_true",
                    help="also check features resolved by `cargo metadata` (needs cargo)")
    out = ap.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="findings as a JSON list")
    out.add_argument("--sarif", action="store_true",
                     help="SARIF 2.1.0 log for GitHub code scanning (upload-sarif)")
    ap.add_argument("--fail-on", choices=["high", "medium", "info", "never"], default="high",
                    help="exit 1 if any finding has this severity or higher (default: high)")
    base = ap.add_mutually_exclusive_group()
    base.add_argument("--baseline", type=Path, metavar="FILE",
                      help="ignore findings recorded in this baseline; report and fail only on new ones")
    base.add_argument("--write-baseline", type=Path, metavar="FILE",
                      help="record the current findings as accepted, then exit 0")
    args = ap.parse_args(argv)

    # A wrong path must not look like a clean audit in CI.
    if not args.root.is_dir():
        print(f"error: {args.root} is not a directory", file=sys.stderr)
        return 2
    if next(find_manifests(args.root.resolve()), None) is None:
        print(f"error: no Cargo.toml found under {args.root}", file=sys.stderr)
        return 2

    known = set()
    if args.baseline:                                  # read it first: a bad file is an error before scanning
        try:
            known = load_baseline(args.baseline)
        except BaselineError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2

    findings = scan_static(args.root)
    if args.resolve:
        try:
            resolved = scan_resolved(args.root)
        except ResolveError as e:                      # keep the static findings
            print(f"warning: {e}; skipped --resolve", file=sys.stderr)
            resolved = []
        if resolved is None:
            print("warning: cargo not found, skipped --resolve", file=sys.stderr)
        else:
            findings += resolved

    if args.write_baseline:
        args.write_baseline.write_text(baseline_json(findings), encoding="utf-8")
        print(f"wrote {len(findings)} finding(s) to {args.write_baseline}", file=sys.stderr)
        return 0
    if args.baseline:
        findings, suppressed, stale = apply_baseline(findings, known)
        note = f"{suppressed} finding(s) suppressed by {args.baseline}"
        if stale:
            note += f"; {stale} baseline entr{'y' if stale == 1 else 'ies'} no longer found (fixed, can be removed)"
        print(note, file=sys.stderr)

    if args.json:
        print(to_json(findings))
    elif args.sarif:
        print(to_sarif(findings))
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule} {f.manifest}\n  {f.message}\n  fix:\n    "
                  + f.fix.replace("\n", "\n    ") + "\n")
        print(f"{len(findings)} finding(s)")
    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
