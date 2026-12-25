"""pqaudit: line numbers, `# pqaudit: ignore` comments and --markdown output."""
import json

from pqaudit import scan_static
from pqaudit.__main__ import main
from pqaudit.scan import Finding, ignored_rules, to_json, to_markdown, to_sarif

from test_pqaudit import EXPLICIT_SRC, IMPLICIT_SRC, WORKSPACE, make_crate

# make_crate writes 4 lines ([package], name, version, blank) before the given manifest text.
IROH_RING = '[dependencies]\nserde = "1"\niroh = "1.0.0"\n'               # PQ002 on line 7
RUSTLS_NO_PQ = ('[dependencies]\nrustls = { version = "0.23", default-features = false, '
                'features = ["aws_lc_rs"] }\n')                            # PQ003 on line 6


def only(findings, rule):
    return [f for f in findings if f.rule == rule]


# --------------------------------------------------------------------------- line numbers

def test_line_of_inline_dependency(tmp_path):
    f, = only(scan_static(make_crate(tmp_path, IROH_RING, EXPLICIT_SRC)), "PQ002")
    assert f.line == 7
    f, = scan_static(make_crate(tmp_path / "b", RUSTLS_NO_PQ, EXPLICIT_SRC))
    assert (f.rule, f.line) == ("PQ003", 6)


def test_line_of_dependency_table_header(tmp_path):
    manifest = '[dependencies.iroh]\nversion = "1"\nfeatures = ["tls-aws-lc-rs"]\n'
    f, = scan_static(make_crate(tmp_path, manifest, EXPLICIT_SRC))
    assert (f.rule, f.line) == ("PQ001", 5)


def test_line_of_target_and_renamed_dependency(tmp_path):
    manifest = ('[dev-dependencies]\niroh = "1"\n\n'
                "[target.'cfg(unix)'.dependencies]\n"
                'net-iroh = { package = "iroh", version = "1" }\n')
    f, = scan_static(make_crate(tmp_path, manifest, EXPLICIT_SRC))
    assert (f.rule, f.line) == ("PQ002", 9)        # not the dev-dependency on line 6


def test_line_of_workspace_member_entry(tmp_path):
    root = make_crate(tmp_path, '[dependencies]\niroh = { workspace = true, features = ["tls-aws-lc-rs"] }\n',
                      EXPLICIT_SRC, WORKSPACE + 'iroh = "1.0.0"\n')
    f, = scan_static(root)
    assert (f.manifest, f.line) == ("net/Cargo.toml", 6)


def test_line_survives_comments_mentioning_the_crate(tmp_path):
    manifest = '# iroh = "0.9" was here\n[dependencies]\nrustls = "0.23"  # iroh needs this\niroh = "1"\n'
    f, = scan_static(make_crate(tmp_path, manifest, EXPLICIT_SRC))
    assert f.line == 8


def test_sarif_region_and_text_location(tmp_path, capsys):
    root = make_crate(tmp_path, IROH_RING, EXPLICIT_SRC)
    log = json.loads(to_sarif(scan_static(root)))
    loc = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "Cargo.toml"
    assert loc["region"] == {"startLine": 7}
    assert main([str(root), "--fail-on", "never"]) == 0
    assert "PQ002 Cargo.toml:7" in capsys.readouterr().out


def test_sarif_without_line_has_no_region():
    log = json.loads(to_sarif([Finding("PQ004", "info", "a/Cargo.toml", "m", "f")]))
    assert "region" not in log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]


def test_json_carries_the_line(tmp_path, capsys):
    assert main([str(make_crate(tmp_path, IROH_RING, EXPLICIT_SRC)), "--json", "--fail-on", "never"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data[0]["line"] == 7


# --------------------------------------------------------------------------- ignore comments

def test_ignored_rules_parsing():
    assert ignored_rules("# pqaudit: ignore PQ002\n") == {"PQ002"}
    assert ignored_rules('iroh = "1"  # pqaudit: ignore pq002, PQ004R -- reviewed 2026\n') == {"PQ002", "PQ004R"}
    assert ignored_rules("# pqaudit: ignore\n") == set()            # ids must be listed
    assert ignored_rules("# pqaudit ignore PQ002\n# ignore PQ003\n") == set()


def test_ignore_comment_suppresses_only_listed_rules(tmp_path):
    manifest = IROH_RING + "# pqaudit: ignore PQ002\n"
    root = make_crate(tmp_path, manifest, IMPLICIT_SRC)
    suppressed = []
    findings = scan_static(root, suppressed)
    assert [f.rule for f in findings] == ["PQ004"]
    assert [f.rule for f in suppressed] == ["PQ002"]


def test_ignore_comment_applies_to_its_own_manifest_only(tmp_path):
    root = make_crate(tmp_path, '[dependencies]\niroh = { workspace = true }\n', EXPLICIT_SRC,
                      WORKSPACE + 'iroh = "1.0.0"\n# pqaudit: ignore PQ002\n')
    assert [f.rule for f in scan_static(root)] == ["PQ002"]


def test_unreadable_manifest_cannot_be_ignored(tmp_path):
    (tmp_path / "Cargo.toml").write_text('[package\n# pqaudit: ignore PQ000\n')
    assert [f.rule for f in scan_static(tmp_path)] == ["PQ000"]


def test_cli_reports_ignored_count_and_passes(tmp_path, capsys):
    root = make_crate(tmp_path, '[dependencies]\n# pqaudit: ignore PQ001\n'
                                'iroh = { version = "1", features = ["tls-aws-lc-rs"] }\n', EXPLICIT_SRC)
    assert main([str(root)]) == 0                         # the high finding is accepted
    captured = capsys.readouterr()
    assert "1 finding(s) ignored" in captured.err
    assert "0 finding(s)" in captured.out


# --------------------------------------------------------------------------- markdown

def test_markdown_report(tmp_path):
    root = make_crate(tmp_path, '[dependencies]\niroh = { version = "1", features = ["tls-aws-lc-rs"] }\n',
                      IMPLICIT_SRC)
    md = to_markdown(scan_static(root))
    assert md.startswith("### pqaudit\n")
    assert "2 finding(s): 1 high, 1 info" in md
    assert "| high | PQ001 | `Cargo.toml:6` |" in md
    assert "| info | PQ004 | `Cargo.toml` |" in md
    assert md.count("<details>") == 2 and "```" in md


def test_markdown_escapes_table_breaking_text():
    md = to_markdown([Finding("PQ003", "medium", "a|b/Cargo.toml", "x | y\nz", "fix")])
    row = next(line for line in md.splitlines() if line.startswith("| medium"))
    assert row.count("|") - row.count("\\|") == 5


def test_markdown_without_findings(tmp_path, capsys):
    root = make_crate(tmp_path, '[dependencies]\nserde = "1"\n')
    assert main([str(root), "--markdown"]) == 0
    out = capsys.readouterr().out
    assert "No findings" in out and "|" not in out


def test_markdown_excludes_other_formats(tmp_path, capsys):
    try:
        main([str(tmp_path), "--markdown", "--json"])
    except SystemExit as e:
        assert e.code == 2
    else:
        raise AssertionError("--markdown and --json must be exclusive")


def test_json_omits_unknown_line():
    data = json.loads(to_json([Finding("PQ002R", "medium", "iroh 1.0.0 (resolved)", "m", "f")]))
    assert "line" not in data[0]


def test_root_ignore_comment_covers_resolved_findings(tmp_path, monkeypatch, capsys):
    import pqaudit.__main__ as cli
    root = make_crate(tmp_path, '[dependencies]\nserde = "1"\n# pqaudit: ignore PQ002\n')
    resolved = [Finding("PQ002R", "medium", "iroh 1.0.0 (resolved)", "m", "f"),
                Finding("PQ003R", "medium", "rustls 0.23.0 (resolved)", "m", "f")]
    monkeypatch.setattr(cli, "scan_resolved", lambda _root: list(resolved))
    assert main([str(root), "--resolve", "--json", "--fail-on", "never"]) == 0
    captured = capsys.readouterr()
    assert [f["rule"] for f in json.loads(captured.out)] == ["PQ003R"]
    assert "1 finding(s) ignored" in captured.err
