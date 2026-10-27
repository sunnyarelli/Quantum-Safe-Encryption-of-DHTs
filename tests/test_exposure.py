import pytest

from acdht.exposure import RecordInfo, ThreatModel, logistic_cdf, plan_migration
from acdht.suite import SUITE_CLASSIC, SUITE_HYBRID


def tm(**kw):
    return ThreatModel(now=2026.8, **kw)


def test_cdf_is_monotone_and_centred():
    cdf = logistic_cdf(2035, 4)
    assert cdf(2035) == pytest.approx(0.5)
    assert cdf(2026) < cdf(2030) < cdf(2040)


def test_hybrid_records_have_no_exposure():
    t = tm()
    r = RecordInfo(0, 1000, 2026, 20, SUITE_HYBRID)
    assert t.exposure(r) == 0 and t.already_harvested(r) == 0


def test_long_lived_data_is_more_exposed():
    t = tm()
    short = RecordInfo(0, 1000, 2026, 1, SUITE_CLASSIC)
    long = RecordInfo(0, 1000, 2026, 25, SUITE_CLASSIC)
    assert t.exposure(long) > t.exposure(short) > 0


def test_harvest_probability_grows_with_age():
    t = tm()
    old = RecordInfo(0, 1, 2020, 10, SUITE_CLASSIC)
    new = RecordInfo(0, 1, 2026.7, 10, SUITE_CLASSIC)
    assert t.already_harvested(old) > t.already_harvested(new) > 0


def test_planner_prioritises_dense_exposure_within_budget():
    t = tm()
    records = (
        [RecordInfo(0, 1000, 2025, 30, SUITE_CLASSIC)] * 10    # long-lived medical-style data
        + [RecordInfo(1, 1000, 2025, 0.5, SUITE_CLASSIC)] * 10  # chatter
        + [RecordInfo(2, 1000, 2026, 30, SUITE_HYBRID)] * 10    # already safe
    )
    plan = plan_migration(records, t, budget_bytes=10_000)
    assert plan.reencrypt_epochs == [0]
    assert plan.bytes_reencrypted == 10_000
    assert plan.exposure_after < plan.exposure_before
    assert plan.harvested_bytes_expected > 0  # honest residual


def test_zero_budget_changes_nothing():
    t = tm()
    records = [RecordInfo(0, 100, 2025, 10, SUITE_CLASSIC)]
    p = plan_migration(records, t, 0)
    assert p.reencrypt_epochs == [] and p.exposure_after == p.exposure_before
