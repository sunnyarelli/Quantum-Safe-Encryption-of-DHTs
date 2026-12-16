"""pqaudit --sarif output and --fail-on exit codes."""
import json

from pqaudit import scan_static
from pqaudit.__main__ import main
from pqaudit.scan import Finding, to_sarif

from test_pqaudit import EXPLICIT_SRC, IMPLICIT_SRC, WORKSPACE, make_crate


def high_and_info(root):
    """Workspace whose member asks for aws-lc-rs but keeps ring (PQ001, high) and builds an
    endpoint without an explicit provider (PQ004, info)."""
    return make_crate(root,
                      '[dependencies]\niroh = { workspace = true, features = ["tls-aws-lc-rs"] }\n',
                      IMPLICIT_SRC, WORKSPACE + 'iroh = "1.0.0"\n')


def rustls_medium(root):
    return make_crate(root, '[dependencies]\nrustls = { version = "0.23", default-features = false, '
                            'features = ["aws_lc_rs"] }\n', EXPLICIT_SRC)


def test_sarif_structure(tmp_path):
    log = json.loads(to_sarif(scan_static(high_and_info(tmp_path))))
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["PQ001", "PQ004"]
    assert rules[0]["properties"]["security-severity"] == "8.0"
    assert "ML-KEM" in rules[0]["shortDescription"]["text"]
    assert [(r["ruleId"], r["level"]) for r in run["results"]] == [("PQ001", "error"), ("PQ004", "note")]
    for r in run["results"]:
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "net/Cargo.toml"


def test_sarif_lists_each_rule_once(tmp_path):
    f = Finding("PQ003", "medium", "a/Cargo.toml", "m", "fix")
    log = json.loads(to_sarif([f, Finding("PQ003", "medium", "b/Cargo.toml", "m", "fix")]))
    assert len(log["runs"][0]["tool"]["driver"]["rules"]) == 1
    assert [r["ruleIndex"] for r in log["runs"][0]["results"]] == [0, 0]


def test_sarif_resolved_finding_points_at_root_manifest():
    f = Finding("PQ001R", "high", "iroh 1.0.0 (resolved)", "ring is enabled", "fix")
    log = json.loads(to_sarif([f]))
    rule = log["runs"][0]["tool"]["driver"]["rules"][0]
    result = log["runs"][0]["results"][0]
    assert "cargo metadata" in rule["shortDescription"]["text"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "Cargo.toml"
    assert result["message"]["text"].startswith("iroh 1.0.0 (resolved): ")


def test_sarif_with_no_findings_is_valid(tmp_path, capsys):
    make_crate(tmp_path, '[dependencies]\niroh = { version = "1", default-features = false, '
                         'features = ["tls-aws-lc-rs"] }\n', EXPLICIT_SRC)
    assert main([str(tmp_path), "--sarif"]) == 0
    log = json.loads(capsys.readouterr().out)
    assert log["runs"][0]["results"] == [] and log["runs"][0]["tool"]["driver"]["rules"] == []


def test_cli_sarif_prints_only_json(tmp_path, capsys):
    assert main([str(high_and_info(tmp_path)), "--sarif"]) == 1
    json.loads(capsys.readouterr().out)          # nothing but the SARIF log on stdout


def test_fail_on_thresholds(tmp_path, capsys):
    root = rustls_medium(tmp_path)                       # one medium finding only
    assert main([str(root)]) == 0                        # default: fail on high
    assert main([str(root), "--fail-on", "medium"]) == 1
    assert main([str(root), "--fail-on", "info"]) == 1
    capsys.readouterr()


def test_fail_on_never_and_info(tmp_path, capsys):
    root = high_and_info(tmp_path)
    assert main([str(root), "--fail-on", "never"]) == 0
    assert main([str(root), "--fail-on", "info"]) == 1
    capsys.readouterr()


def test_json_and_sarif_are_exclusive(tmp_path, capsys):
    import pytest
    with pytest.raises(SystemExit):
        main([str(tmp_path), "--json", "--sarif"])
    capsys.readouterr()
