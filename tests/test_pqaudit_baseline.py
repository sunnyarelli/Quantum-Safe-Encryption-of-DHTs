"""pqaudit --baseline / --write-baseline: accept today's findings, fail only on new ones."""
import json

import pytest

from pqaudit.__main__ import main
from pqaudit.scan import Finding, apply_baseline, baseline_json, fingerprint, load_baseline, BaselineError

from test_pqaudit import EXPLICIT_SRC, IMPLICIT_SRC, WORKSPACE, make_crate

RING_KEPT = '[dependencies]\niroh = { workspace = true, features = ["tls-aws-lc-rs"] }\n'


def project(root):
    """PQ001 (high) + PQ004 (info) in net/Cargo.toml."""
    root.mkdir(parents=True, exist_ok=True)
    return make_crate(root, RING_KEPT, IMPLICIT_SRC, WORKSPACE + 'iroh = "1.0.0"\n')


def add_rustls_crate(root):
    """A second member with a new PQ003 (medium) finding."""
    crate = root / "tls"
    (crate / "src").mkdir(parents=True)
    (crate / "src" / "lib.rs").write_text(EXPLICIT_SRC)
    (crate / "Cargo.toml").write_text('[package]\nname = "tls"\nversion = "0.1.0"\n\n[dependencies]\n'
                                      'rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs"] }\n')


def test_fingerprint_ignores_fix_text_and_path_separators():
    a = Finding("PQ003", "medium", "net/Cargo.toml", "msg", "fix one")
    b = Finding("PQ003", "medium", "net\\Cargo.toml", "msg", "fix two, reworded")
    assert fingerprint(a) == fingerprint(b)
    assert fingerprint(a) != fingerprint(Finding("PQ002", "medium", "net/Cargo.toml", "msg", "fix one"))


def test_baseline_file_is_sorted_and_round_trips(tmp_path):
    fs = [Finding("PQ004", "info", "b/Cargo.toml", "m", "f"), Finding("PQ001", "high", "a/Cargo.toml", "m", "f")]
    text = baseline_json(fs)
    assert [e["rule"] for e in json.loads(text)["findings"]] == ["PQ001", "PQ004"]
    path = tmp_path / "base.json"
    path.write_text(text)
    assert load_baseline(path) == {fingerprint(f) for f in fs}


def test_apply_baseline_counts_suppressed_and_stale():
    old = Finding("PQ001", "high", "a/Cargo.toml", "m", "f")
    fixed = Finding("PQ002", "medium", "a/Cargo.toml", "m", "f")
    new = Finding("PQ003", "medium", "b/Cargo.toml", "m", "f")
    remaining, suppressed, stale = apply_baseline([old, new], {fingerprint(old), fingerprint(fixed)})
    assert remaining == [new] and suppressed == 1 and stale == 1


@pytest.mark.parametrize("content", ["not json", "[]", '{"tool": "other", "version": 1, "findings": []}',
                                     '{"tool": "pqaudit", "version": 2, "findings": []}',
                                     '{"tool": "pqaudit", "version": 1, "findings": [{"rule": "PQ001"}]}'])
def test_bad_baseline_is_rejected(tmp_path, content, capsys):
    path = tmp_path / "base.json"
    path.write_text(content)
    with pytest.raises(BaselineError):
        load_baseline(path)
    assert main([str(project(tmp_path / "p")), "--baseline", str(path)]) == 2
    assert "error:" in capsys.readouterr().err


def test_missing_baseline_is_an_error(tmp_path, capsys):
    assert main([str(project(tmp_path)), "--baseline", str(tmp_path / "nope.json")]) == 2
    assert "cannot read baseline" in capsys.readouterr().err


def test_ci_workflow(tmp_path, capsys):
    root = project(tmp_path / "p")
    base = tmp_path / "pqaudit-baseline.json"
    assert main([str(root)]) == 1                                     # high finding fails CI
    assert main([str(root), "--write-baseline", str(base)]) == 0      # team accepts it for now
    assert len(json.loads(base.read_text())["findings"]) == 2
    capsys.readouterr()

    assert main([str(root), "--baseline", str(base), "--fail-on", "info"]) == 0
    captured = capsys.readouterr()
    assert "0 finding(s)" in captured.out and "2 finding(s) suppressed" in captured.err

    add_rustls_crate(root)                                            # someone adds a new problem
    assert main([str(root), "--baseline", str(base), "--fail-on", "medium"]) == 1
    assert "PQ003" in capsys.readouterr().out


def test_stale_entries_are_reported_and_output_stays_parseable(tmp_path, capsys):
    root = project(tmp_path / "p")
    base = tmp_path / "base.json"
    main([str(root), "--write-baseline", str(base)])
    (root / "net" / "src" / "lib.rs").write_text(EXPLICIT_SRC)       # PQ004 fixed
    capsys.readouterr()
    assert main([str(root), "--baseline", str(base), "--sarif"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["runs"][0]["results"] == []      # stdout is only the SARIF log
    assert "1 baseline entry no longer found" in captured.err


def test_baseline_options_are_exclusive(tmp_path, capsys):
    with pytest.raises(SystemExit):
        main([str(tmp_path), "--baseline", "a.json", "--write-baseline", "b.json"])
    capsys.readouterr()
