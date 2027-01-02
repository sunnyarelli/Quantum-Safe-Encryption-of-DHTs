"""python -m pqaudit <cargo-root> [--resolve] [--json | --sarif | --markdown | --github] [--output FILE]
                      [--fail-on high|medium|info|never] [--baseline FILE | --write-baseline FILE]
                      [--select RULES | --ignore RULES] [--exclude GLOB ...]
       python -m pqaudit --list-rules
       python -m pqaudit --explain RULE

A finding can be accepted in the Cargo.toml it points at with a comment such as
`# pqaudit: ignore PQ002` (several ids may be listed; PQ002 also covers PQ002R)."""
import argparse
import sys
from pathlib import Path

from .scan import (SEVERITY_ORDER, BaselineError, ResolveError, apply_baseline, baseline_json, explain_rule,
                   find_manifests, filter_rules, ignored_rules, load_baseline, parse_rules, rules_table,
                   scan_resolved, scan_static, to_github, to_json, to_markdown, to_sarif, to_text)


def _rules(text):
    try:
        return parse_rules(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pqaudit", description=__doc__)
    ap.add_argument("root", type=Path, nargs="?")
    ap.add_argument("--list-rules", action="store_true", help="print the rules and their severities, then exit")
    ap.add_argument("--explain", metavar="RULE",
                    help="print what one rule means, why it matters and how to fix it, then exit")
    ap.add_argument("--resolve", action="store_true",
                    help="also check features resolved by `cargo metadata` (needs cargo)")
    out = ap.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="findings as a JSON list")
    out.add_argument("--sarif", action="store_true",
                     help="SARIF 2.1.0 log for GitHub code scanning (upload-sarif)")
    out.add_argument("--markdown", action="store_true",
                     help="Markdown report, e.g. for a PR comment or >> $GITHUB_STEP_SUMMARY")
    out.add_argument("--github", action="store_true",
                     help="GitHub Actions annotations (::error file=...,line=...::), shown on the pull request")
    ap.add_argument("--output", type=Path, metavar="FILE",
                    help="write the report to FILE instead of standard output")
    ap.add_argument("--fail-on", choices=["high", "medium", "info", "never"], default="high",
                    help="exit 1 if any finding has this severity or higher (default: high)")
    base = ap.add_mutually_exclusive_group()
    base.add_argument("--baseline", type=Path, metavar="FILE",
                      help="ignore findings recorded in this baseline; report and fail only on new ones")
    base.add_argument("--write-baseline", type=Path, metavar="FILE",
                      help="record the current findings as accepted, then exit 0")
    rules = ap.add_mutually_exclusive_group()
    rules.add_argument("--select", type=_rules, metavar="RULES",
                       help="report only these rules, comma-separated (PQ002 also covers PQ002R)")
    rules.add_argument("--ignore", type=_rules, metavar="RULES",
                       help="do not report these rules, comma-separated")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip manifests under directories matching this pattern, by name at any depth "
                         "(vendor) or by path from the root (examples/*); may be repeated")
    args = ap.parse_args(argv)

    if args.list_rules:
        print(rules_table())
        return 0
    if args.explain is not None:
        try:
            print(explain_rule(args.explain))
        except ValueError as e:
            ap.error(str(e))
        return 0
    if args.root is None:
        ap.error("the following arguments are required: root")

    # A wrong path must not look like a clean audit in CI.
    if not args.root.is_dir():
        print(f"error: {args.root} is not a directory", file=sys.stderr)
        return 2
    if next(find_manifests(args.root.resolve(), args.exclude), None) is None:
        print(f"error: no Cargo.toml found under {args.root}"
              + (" after applying --exclude" if args.exclude else ""), file=sys.stderr)
        return 2

    known = set()
    if args.baseline:                                  # read it first: a bad file is an error before scanning
        try:
            known = load_baseline(args.baseline)
        except BaselineError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2

    ignored = []
    findings = scan_static(args.root, ignored, args.exclude)
    if args.resolve:
        try:
            resolved = scan_resolved(args.root)
        except ResolveError as e:                      # keep the static findings
            print(f"warning: {e}; skipped --resolve", file=sys.stderr)
            resolved = []
        if resolved is None:
            print("warning: cargo not found, skipped --resolve", file=sys.stderr)
        else:
            # A resolved finding names a package, not a manifest: the root Cargo.toml's comments apply.
            root_manifest = args.root / "Cargo.toml"
            off = ignored_rules(root_manifest.read_text(encoding="utf-8", errors="replace")) \
                if root_manifest.is_file() else set()
            for f in resolved:
                (ignored if f.rule.rstrip("R") in off or f.rule in off else findings).append(f)
    if ignored:
        print(f"{len(ignored)} finding(s) ignored by `# pqaudit: ignore` comments", file=sys.stderr)
    if args.select or args.ignore:
        kept = filter_rules(findings, args.select, args.ignore)
        if len(kept) != len(findings):
            print(f"{len(findings) - len(kept)} finding(s) left out by "
                  f"{'--select' if args.select else '--ignore'}", file=sys.stderr)
        findings = kept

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
        report = to_json(findings) + "\n"
    elif args.sarif:
        report = to_sarif(findings) + "\n"
    elif args.markdown:
        report = to_markdown(findings)
    elif args.github:
        report = to_github(findings)
    else:
        report = to_text(findings)
    if args.output:
        try:
            args.output.write_text(report, encoding="utf-8")
        except OSError as e:
            print(f"error: cannot write {args.output}: {e}", file=sys.stderr)
            return 2
        print(f"wrote {len(findings)} finding(s) to {args.output}", file=sys.stderr)
    else:
        print(report, end="")
    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
