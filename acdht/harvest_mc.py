"""Monte Carlo validation of the harvest model in exposure.py.

Simulates a DHT ring of nodes. Each record is held by the R nodes nearest its
address. Every month a fraction churn/12 of nodes leaves and the same number
joins with fresh random ids, and joining nodes are adversarial with probability f.
A record counts as harvested once any adversarial node has held it. The
empirical harvested fraction over time is compared with the closed form
1 - (1 - f)^(R (1 + c t)) used by the planner.
"""
import bisect
import random
from dataclasses import dataclass
from typing import List

RING = 2 ** 32


@dataclass
class MCResult:
    months: List[int]
    empirical: List[float]
    model: List[float]


def _nearest(ids: List[int], addr: int, r: int) -> List[int]:
    n = len(ids)
    i = bisect.bisect_left(ids, addr)
    cand = [ids[(i + k) % n] for k in range(-r, r)]
    cand = sorted(set(cand), key=lambda x: min((x - addr) % RING, (addr - x) % RING))
    return cand[:r]


def simulate(nodes=2000, records=2000, replication=5, churn=0.3, adversary=0.05,
             years=5, seed=1) -> MCResult:
    rng = random.Random(seed)
    adv = {}

    def fresh_id(taken):
        # Node ids are unique: a repeated draw is redrawn (rare at 2^32, but it would otherwise share
        # one adversary flag between two ring positions and break removal).
        x = rng.randrange(RING)
        while x in taken:
            x = rng.randrange(RING)
        return x

    drawn = set()
    for _ in range(nodes):
        drawn.add(fresh_id(drawn))
    ids = sorted(drawn)
    for i in ids:
        adv[i] = rng.random() < adversary
    addrs = [rng.randrange(RING) for _ in range(records)]
    harvested = [any(adv[x] for x in _nearest(ids, a, replication)) for a in addrs]
    months, emp, mod = [0], [sum(harvested) / records], [1 - (1 - adversary) ** replication]
    per_month = max(1, round(nodes * churn / 12))
    for m in range(1, 12 * years + 1):
        for _ in range(per_month):
            gone = ids.pop(rng.randrange(len(ids)))
            adv.pop(gone)
            new = fresh_id(adv)
            bisect.insort(ids, new)
            adv[new] = rng.random() < adversary
        for j, a in enumerate(addrs):
            if not harvested[j] and any(adv[x] for x in _nearest(ids, a, replication)):
                harvested[j] = True
        t = m / 12
        months.append(m)
        emp.append(sum(harvested) / records)
        mod.append(1 - (1 - adversary) ** (replication * (1 + churn * t)))
    return MCResult(months, emp, mod)


def max_abs_error(res: MCResult) -> float:
    return max(abs(a - b) for a, b in zip(res.empirical, res.model))


if __name__ == "__main__":
    for f in (0.01, 0.05, 0.1):
        r = simulate(adversary=f)
        print(f"f={f}: harvested after 5y empirical {r.empirical[-1]:.3f} model {r.model[-1]:.3f} "
              f"max |err| {max_abs_error(r):.3f}")
