"""python -m pqaudit <cargo-root> [--resolve] [--json]"""
import argparse
import sys
from pathlib import Path

from .scan import ResolveError, scan_resolved, scan_static, to_json


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pqaudit", description=__doc__)
    ap.add_argument("root", type=Path)
    ap.add_argument("--resolve", action="store_true",
                    help="also check features resolved by `cargo metadata` (needs cargo)")
    ap.add_argument("--json", action="store_true")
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
    else:
        for f in findings:
            print(f"[{f.severity.upper()}] {f.rule} {f.manifest}\n  {f.message}\n  fix:\n    "
                  + f.fix.replace("\n", "\n    ") + "\n")
        print(f"{len(findings)} finding(s)")
    return 1 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
