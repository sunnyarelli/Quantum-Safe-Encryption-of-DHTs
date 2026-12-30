"""pqaudit: --list-rules, --select / --ignore and --exclude."""
import json

import pytest

from pqaudit import scan_static
from pqaudit.__main__ import main
from pqaudit.scan import (RESOLVED_RULES, RULE_SEVERITY, RULE_TEXT, Finding, filter_rules, find_manifests,
                          is_excluded, parse_rules, rules_table)

from test_pqaudit import EXPLICIT_SRC, IMPLICIT_SRC, make_crate

IROH_RING = '[dependencies]\niroh = "1.0.0"\n'                             # PQ002 (medium)


def crate(root, name, manifest=IROH_RING, src=EXPLICIT_SRC):
    return make_crate(root / name, manifest, src)


def rules(findings):
    return sorted(f.rule for f in findings)


# --------------------------------------------------------------------------- rule list

def test_every_rule_has_text_and_severity():
    assert set(RULE_TEXT) == set(RULE_SEVERITY)
    assert all(r[:-1] in RULE_TEXT for r in RESOLVED_RULES)


def test_severities_match_what_the_scanner_reports(tmp_path):
    crate(tmp_path, "a", '[dependencies]\niroh = { version = "1", features = ["tls-aws-lc-rs"] }\n', IMPLICIT_SRC)
    crate(tmp_path, "b")
    crate(tmp_path, "c", '[dependencies]\nrustls = { version = "0.23", default-features = false, '
                         'features = ["aws_lc_rs"] }\n')
    (tmp_path / "d").mkdir()
    (tmp_path / "d" / "Cargo.toml").write_text("[package\n")
    found = scan_static(tmp_path)
    assert {f.rule for f in found} == set(RULE_TEXT)
    for f in found:
        assert f.severity == RULE_SEVERITY[f.rule], f.rule


def test_list_rules_needs_no_root(capsys):
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert out.strip() == rules_table()
    for rule in [*RULE_TEXT, *RESOLVED_RULES]:
        assert rule in out


def test_root_is_still_required_otherwise(capsys):
    with pytest.raises(SystemExit) as e:
        main([])
    assert e.value.code == 2
    assert "root" in capsys.readouterr().err


# --------------------------------------------------------------------------- select / ignore

def test_parse_rules():
    assert parse_rules("PQ002, pq004 ,PQ001R") == {"PQ002", "PQ004", "PQ001R"}
    for bad in ("PQ999", "PQ002,nope", "", " , "):
        with pytest.raises(ValueError):
            parse_rules(bad)


def test_filter_rules_covers_resolved_variants():
    fs = [Finding(r, "medium", "Cargo.toml", "m", "f") for r in ("PQ001", "PQ002", "PQ002R", "PQ003R", "PQ004")]
    assert rules(filter_rules(fs, select={"PQ002"})) == ["PQ002", "PQ002R"]
    assert rules(filter_rules(fs, select={"PQ002R"})) == ["PQ002R"]
    assert rules(filter_rules(fs, ignore={"PQ002", "PQ004"})) == ["PQ001", "PQ003R"]
    assert rules(filter_rules(fs)) == rules(fs)


def test_select_and_ignore_on_the_command_line(tmp_path, capsys):
    root = make_crate(tmp_path, '[dependencies]\niroh = { version = "1", features = ["tls-aws-lc-rs"] }\n',
                      IMPLICIT_SRC)                                        # PQ001 (high) + PQ004 (info)
    assert main([str(root), "--json"]) == 1
    assert rules(Finding(**f) for f in json.loads(capsys.readouterr().out)) == ["PQ001", "PQ004"]

    assert main([str(root), "--json", "--ignore", "PQ001"]) == 0           # the exit code follows the filter
    captured = capsys.readouterr()
    assert [f["rule"] for f in json.loads(captured.out)] == ["PQ004"]
    assert "1 finding(s) left out by --ignore" in captured.err

    assert main([str(root), "--json", "--select", "pq001"]) == 1
    captured = capsys.readouterr()
    assert [f["rule"] for f in json.loads(captured.out)] == ["PQ001"]
    assert "left out by --select" in captured.err


def test_filtered_findings_stay_out_of_a_new_baseline(tmp_path, capsys):
    root = make_crate(tmp_path / "ws", '[dependencies]\niroh = { version = "1", features = ["tls-aws-lc-rs"] }\n',
                      IMPLICIT_SRC)
    base = tmp_path / "base.json"
    assert main([str(root), "--ignore", "PQ004", "--write-baseline", str(base)]) == 0
    assert [e["rule"] for e in json.loads(base.read_text())["findings"]] == ["PQ001"]


def test_bad_rule_lists_are_usage_errors(tmp_path, capsys):
    for argv in (["--select", "PQ9"], ["--ignore", ""], ["--select", "PQ001", "--ignore", "PQ002"]):
        with pytest.raises(SystemExit) as e:
            main([str(tmp_path), *argv])
        assert e.value.code == 2, argv
        capsys.readouterr()


# --------------------------------------------------------------------------- exclude

def test_is_excluded():
    assert is_excluded(("vendor", "x", "Cargo.toml"), ["vendor"])
    assert is_excluded(("crates", "vendor", "x", "Cargo.toml"), ["vendor"])          # by name, any depth
    assert is_excluded(("examples", "demo", "Cargo.toml"), ["examples/*"])
    assert not is_excluded(("examples", "Cargo.toml"), ["examples/*/deep"])
    assert is_excluded(("crates", "legacy", "Cargo.toml"), ["crates/legacy/"])
    assert is_excluded(("crates", "legacy", "Cargo.toml"), ["crates\\legacy"])
    assert not is_excluded(("crates", "net", "Cargo.toml"), ["crates/legacy", "vendor", ""])
    assert is_excluded(("openssl-sys", "Cargo.toml"), ["*-sys"])
    assert not is_excluded(("Vendor", "Cargo.toml"), ["vendor"])                     # case-sensitive
    assert not is_excluded(("a", "Cargo.toml"), [])


def test_exclude_skips_manifests_below_matching_directories(tmp_path):
    for name in ("app", "vendor/dep", "examples/demo", "crates/legacy"):
        crate(tmp_path, name)
    assert len(scan_static(tmp_path)) == 4
    found = scan_static(tmp_path, exclude=["vendor", "examples/*", "crates/legacy"])
    assert [f.manifest for f in found] == ["app/Cargo.toml"]
    assert [p.parent.name for p in find_manifests(tmp_path.resolve(), ["vendor"])] == ["app", "legacy", "demo"]


def test_exclude_on_the_command_line(tmp_path, capsys):
    crate(tmp_path, "app", '[dependencies]\nserde = "1"\n')
    crate(tmp_path, "vendor/dep", '[dependencies]\niroh = { version = "1", features = ["tls-aws-lc-rs"] }\n')
    assert main([str(tmp_path)]) == 1
    capsys.readouterr()
    assert main([str(tmp_path), "--exclude", "vendor"]) == 0
    assert "0 finding(s)" in capsys.readouterr().out


def test_excluding_everything_is_an_error(tmp_path, capsys):
    crate(tmp_path, "vendor/dep")
    assert main([str(tmp_path), "--exclude", "vendor", "--exclude", "other"]) == 2
    assert "after applying --exclude" in capsys.readouterr().err
