"""pqaudit on manifests it cannot fully understand: report them, keep auditing the rest,
and never let a wrong path look like a clean audit."""
import json

import pytest

from pqaudit import scan_static
from pqaudit.__main__ import main

from test_pqaudit import EXPLICIT_SRC, make_crate

PACKAGE = '[package]\nname = "x"\nversion = "0.1.0"\n'


def write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text)
    return path


def rules(findings):
    return sorted(f.rule for f in findings)


@pytest.mark.parametrize("body", [
    "[dependencies\niroh = 1",                                     # not TOML
    "[dependencies]\niroh = { version = \"1\"\n",                    # unterminated table
])
def test_invalid_toml_is_reported_not_fatal(tmp_path, body):
    write(tmp_path, "Cargo.toml", PACKAGE + body)
    found = scan_static(tmp_path)
    assert rules(found) == ["PQ000"]
    assert found[0].severity == "info" and found[0].manifest == "Cargo.toml"
    assert "not audited" in found[0].message


def test_non_utf8_manifest_is_reported(tmp_path):
    write(tmp_path, "Cargo.toml", (PACKAGE + "[dependencies]\n").encode("utf-16"))
    assert rules(scan_static(tmp_path)) == ["PQ000"]


@pytest.mark.parametrize("body", [
    "[dependencies]\niroh = 1\n",
    "[dependencies]\niroh = [\"tls-ring\"]\n",
    "dependencies = 5\n",
    "[target]\nfoo = 3\n",
    "[target.'cfg(unix)']\ndependencies = \"x\"\n",
    "[dependencies]\nnet = { package = 5 }\n",
    "[features]\ndefault = \"x\"\n",
    "[features]\ndefault = [1, 2]\n[dependencies]\niroh = { version = \"1\", features = [3] }\n",
])
def test_wrongly_typed_values_are_skipped(tmp_path, body):
    write(tmp_path, "Cargo.toml", PACKAGE + body)
    assert "PQ000" not in rules(scan_static(tmp_path))      # valid TOML: audited, oddities ignored


def test_bad_values_do_not_hide_real_findings(tmp_path):
    write(tmp_path, "Cargo.toml", PACKAGE + '[features]\ndefault = "x"\n[dependencies]\niroh = "1"\nodd = 7\n')
    assert rules(scan_static(tmp_path)) == ["PQ002"]


def test_one_broken_crate_does_not_stop_the_others(tmp_path):
    write(tmp_path, "a/Cargo.toml", PACKAGE + "[dependencies\n")
    write(tmp_path, "b/Cargo.toml", PACKAGE + '[dependencies]\niroh = "1"\n')
    found = scan_static(tmp_path)
    assert [(f.rule, f.manifest) for f in found] == [("PQ000", "a/Cargo.toml"), ("PQ002", "b/Cargo.toml")]


def test_member_of_broken_workspace_is_still_audited(tmp_path):
    write(tmp_path, "Cargo.toml", "[workspace\nmembers = [\"m\"]\n")
    write(tmp_path, "m/Cargo.toml", PACKAGE + '[dependencies]\niroh = "1"\n')
    assert [(f.rule, f.manifest) for f in scan_static(tmp_path)] == [("PQ000", "Cargo.toml"),
                                                                     ("PQ002", "m/Cargo.toml")]


def test_pq000_only_fails_ci_when_asked(tmp_path, capsys):
    write(tmp_path, "Cargo.toml", PACKAGE + "[dependencies\n")
    assert main([str(tmp_path)]) == 0
    assert main([str(tmp_path), "--fail-on", "info"]) == 1
    capsys.readouterr()
    assert main([str(tmp_path), "--sarif"]) == 0
    rule = json.loads(capsys.readouterr().out)["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["id"] == "PQ000" and "not audited" in rule["shortDescription"]["text"]


@pytest.mark.parametrize("make_target, message", [
    (lambda p: p / "missing", "is not a directory"),
    (lambda p: write(p, "notes.txt", "x"), "is not a directory"),
    (lambda p: p, "no Cargo.toml found"),
])
def test_wrong_path_is_an_error_not_a_clean_audit(tmp_path, capsys, make_target, message):
    assert main([str(make_target(tmp_path))]) == 2
    captured = capsys.readouterr()
    assert message in captured.err and "finding" not in captured.out


def test_manifests_only_in_skipped_dirs_count_as_none(tmp_path, capsys):
    crate = tmp_path / "target" / "x"            # Cargo's build output, which pqaudit skips
    crate.mkdir(parents=True)
    make_crate(crate, "", EXPLICIT_SRC)
    assert main([str(tmp_path)]) == 2
    assert "no Cargo.toml found" in capsys.readouterr().err
