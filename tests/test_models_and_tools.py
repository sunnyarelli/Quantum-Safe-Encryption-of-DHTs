"""Tests for the storage cost model, the fork simulation, the testbed sweep helpers, the resolved
(cargo metadata) scanner and capsule parsing."""
import json
import statistics
import subprocess

import pytest

from acdht.fork_sim import _summary, run
from acdht.sim import Scenario, report, tree_report
from amx import Capsule, CapsuleError, StaticIdentity, open_capsule, rewrap, seal
from pqaudit import scan
from testbed import sweep

LEVEL = 1


# ---------------------------------------------------------------- storage cost model

def test_pq_wraps_cost_more_than_classic_wraps():
    for n in (5, 100, 1000):
        s = Scenario(n, 10_000)
        assert s.pq_per_record() > s.classic_per_record()
        assert s.pq_epoch() > s.classic_epoch()


def test_pq_premium_grows_with_readers_and_shrinks_with_records():
    by_readers = [Scenario(n, 10_000).pq_premium() for n in (5, 100, 1000, 5000)]
    assert by_readers == sorted(by_readers)
    by_records = [Scenario(100, r).pq_premium() for r in (1_000, 10_000, 100_000)]
    assert by_records == sorted(by_records, reverse=True)
    assert by_records[-1] < 0.02                     # bulk data dominates the key material


def test_epoch_scheme_beats_per_record_wrapping():
    s = Scenario(100, 10_000)
    assert s.pq_epoch() < s.pq_per_record()
    assert s.classic_epoch() < s.classic_per_record()


def test_two_level_epochs_pay_off_only_for_large_groups():
    small, large = Scenario(5, 10_000), Scenario(1000, 10_000)
    assert small.pq_tree() > small.pq_epoch()
    assert large.pq_tree() < large.pq_epoch()


def test_table_row_scales_with_replication():
    s1, s3 = Scenario(20, 1000, replication=1), Scenario(20, 1000, replication=3)
    for name, (total, ratio) in s1.table_row().items():
        total3, ratio3 = s3.table_row()[name]
        assert total3 == 3 * total and ratio3 == ratio
        assert ratio > 1.0


def test_reports_have_one_row_per_scheme():
    scenarios = [Scenario(n, 1000) for n in (5, 20)]
    lines = report(scenarios).splitlines()
    assert sum(line.startswith("| 5 |") for line in lines) == 5     # 4 schemes + premium row
    assert "R = 5" in lines[-1]
    tree = tree_report(scenarios).splitlines()
    assert len(tree) == 2 + len(scenarios)


# ---------------------------------------------------------------- fork simulation

def test_fork_run_is_deterministic_per_seed():
    assert run(seed=4) == run(seed=4)


def test_fork_run_reports_convergence():
    r = run(replicas=5, members=10, seed=0)
    assert r.replicas_all_proof is not None and r.members_all_revoked is not None
    assert 0.0 <= r.accepted_fraction <= 1.0


def test_quorum_reads_cut_acceptance_of_the_forked_key():
    def accepted(q):
        return statistics.mean(run(replicas=10, b_fraction=0.1, seed=s, quorum=q).accepted_fraction
                               for s in range(5))
    assert accepted(3) < accepted(1)


def test_summary_statistics():
    mean, half, p95, top = _summary([4, 1, 3, 2])
    assert (mean, p95, top) == (2.5, 4, 4)
    assert half == pytest.approx(1.96 * statistics.stdev([1, 2, 3, 4]) / 2)
    assert _summary([7]) == (7, 0.0, 7, 7)


# ---------------------------------------------------------------- testbed sweep helpers

def test_ci_formatting():
    assert sweep.ci([]) == "—"
    assert sweep.ci([2.0]) == "2.00 ± 0.00 (max 2.00)"
    assert sweep.ci([1.0, 3.0]).startswith("2.00 ± ")


def test_sweep_arguments():
    a = sweep.parse_args(["--only=WAN,harsh", "--duration", "60", "--replicas=10,20", "7"])
    assert (a.runs, a.only, a.replicas, a.duration, a.lenient) == (7, ["WAN", "harsh"], [10, 20], 60.0, False)
    assert sweep.parse_args([]).runs == 5
    for bad in (["--only=lan"], ["--lenient", "--replicas=10"], ["--unknown"]):
        with pytest.raises(SystemExit):
            sweep.parse_args(bad)


def test_run_once_retries_start_up_failures(monkeypatch):
    calls = []
    def flaky(*a, **kw):
        calls.append(1)
        if len(calls) < 3:
            raise RuntimeError("start-up took longer than START_SLACK")
        return {"ok": True}
    monkeypatch.setattr(sweep, "run", flaky)
    assert sweep.run_once(10) == {"ok": True} and len(calls) == 3

    def broken(*a, **kw):
        raise RuntimeError("start-up took longer than START_SLACK")
    monkeypatch.setattr(sweep, "run", broken)
    with pytest.raises(RuntimeError, match="three times"):
        sweep.run_once(10)


# ---------------------------------------------------------------- resolved scanner (cargo metadata)

def _metadata(*packages):
    pkgs = [{"id": f"{n} {v}", "name": n, "version": v} for n, v, _ in packages]
    nodes = [{"id": f"{n} {v}", "features": f} for n, v, f in packages]
    return json.dumps({"packages": pkgs, "resolve": {"nodes": nodes}})


def _fake_cargo(monkeypatch, stdout="", returncode=0, stderr=""):
    def fake_run(cmd, **kw):
        assert cmd[1:] == ["metadata", "--format-version", "1", "--locked"]
        return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)
    monkeypatch.setattr(scan.subprocess, "run", fake_run)


def test_resolved_scan_rules(tmp_path, monkeypatch):
    _fake_cargo(monkeypatch, _metadata(
        ("iroh", "0.90.0", ["tls-ring", "tls-aws-lc-rs"]),
        ("rustls", "0.23.0", ["aws_lc_rs"]),
        ("serde", "1.0.0", ["std"])))
    found = scan.scan_resolved(tmp_path, cargo="cargo")
    assert sorted(f.rule for f in found) == ["PQ001R", "PQ003R"]
    assert {f.severity for f in found} == {"high", "medium"}


def test_resolved_scan_ring_only_and_clean_cases(tmp_path, monkeypatch):
    _fake_cargo(monkeypatch, _metadata(("iroh", "0.90.0", ["tls-ring"])))
    assert [f.rule for f in scan.scan_resolved(tmp_path, cargo="cargo")] == ["PQ002R"]
    _fake_cargo(monkeypatch, _metadata(("iroh", "0.90.0", ["tls-aws-lc-rs"]),
                                       ("rustls", "0.23.0", ["aws_lc_rs", "prefer-post-quantum"])))
    assert scan.scan_resolved(tmp_path, cargo="cargo") == []


def test_resolved_scan_failure_and_missing_cargo(tmp_path, monkeypatch):
    _fake_cargo(monkeypatch, returncode=101, stderr="error: the lock file needs to be updated")
    with pytest.raises(scan.ResolveError, match="exit 101"):
        scan.scan_resolved(tmp_path, cargo="cargo")
    monkeypatch.setattr(scan.shutil, "which", lambda name: None)
    assert scan.scan_resolved(tmp_path) is None


def test_findings_to_json(tmp_path, monkeypatch):
    _fake_cargo(monkeypatch, _metadata(("iroh", "0.90.0", ["tls-ring"])))
    data = json.loads(scan.to_json(scan.scan_resolved(tmp_path, cargo="cargo")))
    assert data[0]["rule"] == "PQ002R" and set(data[0]) == {"rule", "severity", "manifest", "message", "fix"}


# ---------------------------------------------------------------- capsule parsing

@pytest.fixture(scope="module")
def ids():
    return [StaticIdentity.generate(LEVEL) for _ in range(3)]


def test_capsule_parsing_rejects_malformed_input(ids):
    a = ids[0]
    raw = seal(b"state", a.card, origin_id=a.id).to_bytes()
    cap_header = lambda b: Capsule.from_bytes(b).header()
    with pytest.raises(CapsuleError, match="malformed"):
        Capsule.from_bytes(raw[:5])
    with pytest.raises(CapsuleError, match="bad magic"):
        Capsule.from_bytes(b"XXXX" + raw[4:])
    with pytest.raises(CapsuleError, match="truncated"):
        Capsule.from_bytes(raw[:len(cap_header(raw)) - 10])              # cut inside the wrapped key
    assert open_capsule(Capsule.from_bytes(raw), a) == b"state"


def test_capsule_for_someone_else_or_tampered_body(ids):
    a, b, _ = ids
    cap = seal(b"secret", a.card, origin_id=a.id)
    with pytest.raises(CapsuleError, match="not addressed"):
        open_capsule(cap, b)
    raw = bytearray(cap.to_bytes())
    raw[-1] ^= 1
    with pytest.raises(CapsuleError, match="authentication"):
        open_capsule(Capsule.from_bytes(bytes(raw)), a)


def test_rewrap_to_another_level_is_refused(ids):
    a = ids[0]
    other = StaticIdentity.generate(2)
    with pytest.raises(CapsuleError, match="different KEM level"):
        rewrap(seal(b"s", a.card, origin_id=a.id), a, other.card)
