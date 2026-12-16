"""python -m pqaudit <cargo-root> [--resolve] [--json | --sarif] [--fail-on high|medium|info|never]"""
import argparse
import sys
from pathlib import Path

from .scan import SEVERITY_ORDER, ResolveError, scan_resolved, scan_static, to_json, to_sarif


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
    args = ap.parse_args(argv)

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
