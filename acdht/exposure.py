"""Harvest-exposure accounting and migration planning for classical-era records.

Re-encrypting a record that is already replicated cannot protect copies an
adversary has collected. What it does do is close the *harvest window*: once
a superseding record exists and the old one is tombstoned, honest storage
nodes stop serving the old ciphertext to the new nodes that churn into its
neighbourhood. Exposure is therefore modelled as a rate:

  exposure(record) = size * R * churn * f_adv * P(CRQC before the data expires)

where churn is the fraction of a neighbourhood replaced per year, f_adv the
fraction of nodes assumed adversarial, and P comes from a CRQC-arrival CDF.
The planner re-encrypts whole epochs in decreasing order of exposure within a
byte budget, and reports what stays exposed, including the part already
harvested, which no re-encryption can remove.
"""
import math
from dataclasses import dataclass, field
from typing import Callable, Dict, List

from .suite import SUITE_CLASSIC


def logistic_cdf(median_year: float = 2035.0, scale: float = 4.0) -> Callable[[float], float]:
    """P(CRQC exists by `year`). An adjustable placeholder, not a forecast."""
    return lambda year: 1.0 / (1.0 + math.exp(-(year - median_year) / scale))


@dataclass(frozen=True)
class RecordInfo:
    epoch: int
    size: int
    published: float   # decimal year
    lifetime: float    # years the content must stay confidential
    suite: int


@dataclass
class ThreatModel:
    now: float
    replication: int = 5
    churn: float = 0.3          # fraction of a neighbourhood replaced per year
    adversary_fraction: float = 0.05
    crqc_cdf: Callable[[float], float] = field(default_factory=logistic_cdf)

    def risk(self, r: RecordInfo) -> float:
        return self.crqc_cdf(r.published + r.lifetime)

    def exposure(self, r: RecordInfo) -> float:
        """Exposed bytes per year while the record keeps being served."""
        if r.suite != SUITE_CLASSIC:
            return 0.0
        return r.size * self.replication * self.churn * self.adversary_fraction * self.risk(r)

    def already_harvested(self, r: RecordInfo) -> float:
        """Probability that an adversarial node has held a copy (irreducible)."""
        if r.suite != SUITE_CLASSIC:
            return 0.0
        holders = self.replication * (1 + self.churn * max(0.0, self.now - r.published))
        return 1 - (1 - self.adversary_fraction) ** holders


@dataclass
class Plan:
    reencrypt_epochs: List[int]
    bytes_reencrypted: int
    exposure_before: float
    exposure_after: float
    harvested_bytes_expected: float  # size-weighted, cannot be removed


def plan_migration(records: List[RecordInfo], tm: ThreatModel, budget_bytes: int) -> Plan:
    per_epoch: Dict[int, List[RecordInfo]] = {}
    for r in records:
        if r.suite == SUITE_CLASSIC:
            per_epoch.setdefault(r.epoch, []).append(r)

    def score(rs):  # exposure removed per byte re-encrypted
        return sum(tm.exposure(r) for r in rs) / max(1, sum(r.size for r in rs))

    total = sum(tm.exposure(r) for r in records)
    chosen, spent, removed = [], 0, 0.0
    for epoch, rs in sorted(per_epoch.items(), key=lambda kv: score(kv[1]), reverse=True):
        cost = sum(r.size for r in rs)
        if spent + cost <= budget_bytes:
            chosen.append(epoch)
            spent += cost
            removed += sum(tm.exposure(r) for r in rs)
    harvested = sum(r.size * tm.already_harvested(r) for r in records)
    return Plan(sorted(chosen), spent, total, total - removed, harvested)
