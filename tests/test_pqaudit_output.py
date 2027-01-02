"""pqaudit: --github annotations, --explain and --output."""
import json

import pytest

from pqaudit import scan_static
from pqaudit.__main__ import main
from pqaudit.scan import (RESOLVED_RULES, RULE_FIX, RULE_SEVERITY, RULE_TEXT, RULE_WHY, Finding, explain_rule,
                          to_github, to_text)

from test_pqaudit import EXPLICIT_SRC, make_crate

IROH_RING = '[dependencies]\niroh = "1.0.0"\n'          # PQ002 (medium), on line 6 after the package header
IROH_BOTH = '[dependencies]\niroh = { version = "1", features = ["tls-aws-lc-rs"] }\n'          # PQ001 (high)
CLEAN = '[dependencies]\nserde = "1"\n'


def crate(root, name, manifest, src=EXPLICIT_SRC):
    return make_crate(root / name, manifest, src)


def finding(rule="PQ002", severity="medium", manifest="a/Cargo.toml", message="msg", line=None):
    return Finding(rule, severity, manifest, message, "fix", line)


# --------------------------------------------------------------------------- --github

def test_github_levels_follow_severity():
    out = to_github([finding("PQ001", "high"), finding("PQ002", "medium"), finding("PQ004", "info")])
    assert [line.split(" ", 1)[0] for line in out.splitlines()] == ["::error", "::warning", "::notice"]


def test_github_annotation_carries_file_line_and_title():
    out = to_github([finding(line=6)])
    assert out == "::warning file=a/Cargo.toml,line=6,title=pqaudit PQ002::msg\n"


def test_github_annotation_without_a_line_has_no_line_property():
    assert to_github([finding()]) == "::warning file=a/Cargo.toml,title=pqaudit PQ002::msg\n"


def test_github_escapes_message_and_properties():
    out = to_github([finding(manifest="odd,dir:x/Cargo.toml", message="50% of\nhandshakes\r", line=2)])
    assert out == "::warning file=odd%2Cdir%3Ax/Cargo.toml,line=2,title=pqaudit PQ002::50%25 of%0Ahandshakes%0D\n"
    assert out.count("\n") == 1                       # one command per finding, whatever the message holds


def test_github_resolved_finding_points_at_the_root_manifest():
    out = to_github([finding("PQ002R", manifest="iroh 1.0.0 (resolved)", line=None)])
    assert out == "::warning file=Cargo.toml,title=pqaudit PQ002R::iroh 1.0.0 (resolved): msg\n"


def test_github_no_findings_prints_nothing():
    assert to_github([]) == ""


def test_github_cli_matches_the_scan(tmp_path, capsys):
    crate(tmp_path, "a", IROH_RING)
    crate(tmp_path, "b", IROH_BOTH)
    assert main([str(tmp_path), "--github"]) == 1
    out = capsys.readouterr().out
    assert out == to_github(scan_static(tmp_path))
    assert "::warning file=a/Cargo.toml,line=6,title=pqaudit PQ002::" in out
    assert "::error file=b/Cargo.toml,line=" in out


def test_github_clean_project_is_silent_and_passes(tmp_path, capsys):
    crate(tmp_path, "a", CLEAN)
    assert main([str(tmp_path), "--github"]) == 0
    assert capsys.readouterr().out == ""


def test_github_excludes_the_other_formats(tmp_path):
    crate(tmp_path, "a", IROH_RING)
    for other in ("--json", "--sarif", "--markdown"):
        with pytest.raises(SystemExit) as e:
            main([str(tmp_path), "--github", other])
        assert e.value.code == 2


# --------------------------------------------------------------------------- text report

def test_text_report_is_what_the_cli_prints(tmp_path, capsys):
    crate(tmp_path, "a", IROH_RING)
    main([str(tmp_path)])
    out = capsys.readouterr().out
    assert out == to_text(scan_static(tmp_path))
    assert out.startswith("[MEDIUM] PQ002 a/Cargo.toml:6\n")
    assert out.endswith("\n\n1 finding(s)\n")


def test_text_report_without_findings():
    assert to_text([]) == "0 finding(s)\n"


# --------------------------------------------------------------------------- --explain

def test_every_rule_has_a_reason_and_a_fix():
    assert set(RULE_WHY) == set(RULE_TEXT) == set(RULE_FIX)


@pytest.mark.parametrize("rule", sorted(RULE_TEXT))
def test_explain_static_rule(rule):
    text = explain_rule(rule)
    assert text.startswith(f"{rule} ({RULE_SEVERITY[rule]}): {RULE_TEXT[rule]}")
    assert RULE_WHY[rule] in text
    assert RULE_FIX[rule].splitlines()[0] in text


@pytest.mark.parametrize("rule", RESOLVED_RULES)
def test_explain_resolved_rule_refers_to_its_static_rule(rule):
    text = explain_rule(rule)
    assert text.startswith(f"{rule} ({RULE_SEVERITY[rule[:-1]]})")
    assert "--resolve" in text and RULE_WHY[rule[:-1]] in text
    assert f"# pqaudit: ignore {rule[:-1]}" in text


def test_explain_accepts_lower_case_and_spaces():
    assert explain_rule(" pq003 ") == explain_rule("PQ003")


def test_explain_says_pq000_cannot_be_ignored():
    text = explain_rule("PQ000")
    assert "cannot be switched off" in text and "# pqaudit: ignore" not in text


@pytest.mark.parametrize("bad", ["PQ999", "PQ000R", "PQ004R", "", "PQ00", "R"])
def test_explain_unknown_rule(bad):
    with pytest.raises(ValueError, match="known rules"):
        explain_rule(bad)


def test_explain_cli_needs_no_root(capsys):
    assert main(["--explain", "PQ001"]) == 0
    assert capsys.readouterr().out == explain_rule("PQ001") + "\n"


def test_explain_cli_unknown_rule_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--explain", "PQ123"])
    assert e.value.code == 2
    assert "unknown rule PQ123" in capsys.readouterr().err


def test_explain_does_not_scan_a_given_root(tmp_path, capsys):
    assert main([str(tmp_path / "missing"), "--explain", "PQ002"]) == 0
    assert capsys.readouterr().out.startswith("PQ002 (medium)")


# --------------------------------------------------------------------------- --output

@pytest.mark.parametrize("flag", [None, "--json", "--sarif", "--markdown", "--github"])
def test_output_file_holds_exactly_what_stdout_would(tmp_path, capsys, flag):
    root = tmp_path / "proj"
    crate(root, "a", IROH_RING)
    fmt = [flag] if flag else []
    assert main([str(root), *fmt]) == 0
    printed = capsys.readouterr().out
    target = tmp_path / "report.out"
    assert main([str(root), *fmt, "--output", str(target)]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert target.read_text(encoding="utf-8") == printed
    assert f"wrote 1 finding(s) to {target}" in captured.err


def test_output_keeps_the_exit_code(tmp_path, capsys):
    root = tmp_path / "proj"
    crate(root, "b", IROH_BOTH)
    target = tmp_path / "r.json"
    assert main([str(root), "--json", "--output", str(target)]) == 1
    assert [f["rule"] for f in json.loads(target.read_text(encoding="utf-8"))] == ["PQ001"]
    assert main([str(root), "--json", "--output", str(target), "--fail-on", "never"]) == 0


def test_output_replaces_an_existing_file(tmp_path, capsys):
    root = tmp_path / "proj"
    crate(root, "a", CLEAN)
    target = tmp_path / "r.txt"
    target.write_text("old report\n" * 50, encoding="utf-8")
    assert main([str(root), "--output", str(target)]) == 0
    assert target.read_text(encoding="utf-8") == "0 finding(s)\n"


def test_output_to_an_unwritable_path_is_an_error(tmp_path, capsys):
    root = tmp_path / "proj"
    crate(root, "a", IROH_RING)
    assert main([str(root), "--output", str(tmp_path / "no" / "such" / "dir" / "r.txt")]) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "cannot write" in captured.err


def test_output_is_not_audited_when_written_inside_the_root(tmp_path, capsys):
    root = tmp_path / "proj"
    crate(root, "a", IROH_RING)
    target = root / "pqaudit.sarif"
    assert main([str(root), "--sarif", "--output", str(target)]) == 0
    first = target.read_text(encoding="utf-8")
    assert main([str(root), "--sarif", "--output", str(target)]) == 0
    assert target.read_text(encoding="utf-8") == first
