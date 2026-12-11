"""Regression tests for input validation and clean-up fixes in the decoders, scanner and testbed."""
import io
import struct
import sys
import tarfile
from pathlib import Path

import pytest

from acdht.group import Agent, GroupError
from acdht.wire import _DSA_PK, _ED_PK, decode_card
from pqaudit import scan_static

ROOT = Path(__file__).resolve().parents[1]


def _split_card(raw):
    head, rest, kem = raw[:_ED_PK + _DSA_PK], raw[_ED_PK + _DSA_PK:], []
    while rest:
        (n,) = struct.unpack(">H", rest[1:3])
        kem.append(rest[:3 + n])
        rest = rest[3 + n:]
    return head, kem


def test_card_with_unsorted_or_repeated_suites_is_rejected():
    raw = Agent().card.to_bytes()
    head, kem = _split_card(raw)
    assert len(kem) >= 2 and decode_card(raw).to_bytes() == raw
    for bad in (head + b"".join(reversed(kem)), head + kem[0] + kem[0] + b"".join(kem[1:])):
        with pytest.raises(GroupError):
            decode_card(bad)


def _crate(d, toml):
    d.mkdir(parents=True, exist_ok=True)
    (d / "Cargo.toml").write_text(toml)


def test_renamed_iroh_inherited_from_workspace_is_found(tmp_path):
    _crate(tmp_path, '[workspace]\nmembers=["m"]\n[workspace.dependencies]\n'
                     'net={package="iroh",version="1",features=["tls-aws-lc-rs"]}\n')
    _crate(tmp_path / "m", '[package]\nname="m"\nversion="0.1.0"\n[dependencies]\nnet={workspace=true}\n')
    assert [f.rule for f in scan_static(tmp_path)] == ["PQ001"]


def test_explicit_default_feature_turns_defaults_back_on(tmp_path):
    _crate(tmp_path, '[package]\nname="c"\nversion="0.1.0"\n[dependencies]\n'
                     'iroh={version="1",default-features=false,features=["default","tls-aws-lc-rs"]}\n')
    assert [f.rule for f in scan_static(tmp_path)] == ["PQ001"]


def test_nested_workspace_scanned_from_its_parent(tmp_path):
    ws = tmp_path / "ws"
    _crate(ws, '[workspace]\nmembers=["m"]\n[workspace.dependencies]\n'
               'iroh={version="1",default-features=false,features=["tls-aws-lc-rs"]}\n')
    _crate(ws / "m", '[package]\nname="m"\nversion="0.1.0"\n[dependencies]\niroh={workspace=true}\n')
    assert scan_static(tmp_path) == scan_static(ws) == []


def test_resolve_failure_keeps_static_findings(tmp_path, monkeypatch, capsys):
    import pqaudit.__main__ as cli
    import pqaudit.scan as scan
    _crate(tmp_path, '[package]\nname="a"\nversion="0.1.0"\n[dependencies]\n'
                     'iroh={version="1",features=["tls-aws-lc-rs"]}\n')
    def failing(root):
        raise scan.ResolveError("cargo metadata failed (exit 101): lock file needs to be updated")
    monkeypatch.setattr(cli, "scan_resolved", failing)
    assert cli.main([str(tmp_path), "--resolve"]) == 1
    out = capsys.readouterr()
    assert "PQ001" in out.out and "skipped --resolve" in out.err


def test_safe_extract_refuses_windows_separators(tmp_path):
    sys.path.insert(0, str(ROOT / "study"))
    try:
        from ecosystem import safe_extract
    finally:
        sys.path.pop(0)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name in ("evil-1.0.0/..\\..\\ESCAPED.rs", "evil-1.0.0/x/C:\\abs.rs", "evil-1.0.0/src/lib.rs"):
            info = tarfile.TarInfo(name)
            info.size = 2
            tf.addfile(info, io.BytesIO(b"//"))
    dest = tmp_path / "cache" / "evil-1.0.0"
    safe_extract(buf.getvalue(), dest)
    written = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file())
    assert written == ["cache/evil-1.0.0/src/lib.rs"]


def test_failed_testbed_start_leaves_no_processes(monkeypatch):
    from testbed import testbed as tb
    started = []
    real_popen = tb.subprocess.Popen
    def recording_popen(*a, **kw):
        started.append(real_popen(*a, **kw))
        return started[-1]
    monkeypatch.setattr(tb.subprocess, "Popen", recording_popen)
    monkeypatch.setattr(tb, "START_SLACK", 0.0)        # start-up is always "too slow"
    with pytest.raises(RuntimeError, match="START_SLACK"):
        tb.run(replicas=2, members=1, duration=5.0)
    assert started and all(p.poll() is not None for p in started)
