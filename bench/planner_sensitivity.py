"""Sensitivity of the migration planner's advantage to the assumptions it depends on.

R, c and f scale every record's exposure by the same factor, so they change neither
the plan nor the fraction of exposure it removes. What can change the ranking is the
CRQC CDF (median and spread), the corpus (random draw and lifetime mix) and the
budget. This sweeps those and compares exposure-ordered planning with the naive
orderings of the paper (oldest first, largest first, random).
"""
import random
import statistics

from acdht.exposure import RecordInfo, ThreatModel, logistic_cdf, plan_migration
from acdht.suite import SUITE_CLASSIC

NOW = 2026.8
MIXES = {
    "paper": [(0.5, 0.4), (2, 0.3), (10, 0.2), (30, 0.1)],
    "short-lived": [(0.5, 0.6), (2, 0.3), (10, 0.08), (30, 0.02)],
    "long-lived": [(0.5, 0.1), (2, 0.2), (10, 0.3), (30, 0.4)],
}


def corpus(seed=7, mix="paper"):
    """Same generator as the paper's figure (seed 7, paper mix reproduces Fig. exposure)."""
    rng = random.Random(seed)
    lifetimes = MIXES[mix]
    records = []
    for epoch in range(200):
        life = rng.choices([l for l, _ in lifetimes], [w for _, w in lifetimes])[0]
        published = rng.uniform(2022, NOW)
        for _ in range(rng.randint(10, 500)):
            records.append(RecordInfo(epoch, int(rng.lognormvariate(7, 1)), published, life, SUITE_CLASSIC))
    return records


def removed(recs, tm, budget_frac):
    total_bytes = sum(r.size for r in recs)
    total_exp = sum(tm.exposure(r) for r in recs)
    by_epoch = {}
    for r in recs:
        by_epoch.setdefault(r.epoch, []).append(r)

    def greedy(order):
        spent = got = 0
        for e in order:
            cost = sum(r.size for r in by_epoch[e])
            if spent + cost <= budget_frac * total_bytes:
                spent += cost
                got += sum(tm.exposure(r) for r in by_epoch[e])
        return got / total_exp

    rnd = list(by_epoch)
    random.Random(1).shuffle(rnd)
    ours = 1 - plan_migration(recs, tm, int(budget_frac * total_bytes)).exposure_after / total_exp
    naive = {
        "oldest": greedy(sorted(by_epoch, key=lambda e: by_epoch[e][0].published)),
        "largest": greedy(sorted(by_epoch, key=lambda e: -sum(r.size for r in by_epoch[e]))),
        "random": greedy(rnd),
    }
    return ours, naive


def main():
    print("<!-- exposure removed by exposure-ordered planning against the best naive ordering -->")
    print("| CRQC median (years ahead) | CDF scale | lifetime mix | corpus seed | budget | planner | best naive | margin |")
    print("|---|---|---|---|---|---|---|---|")
    margins, ratios, rows = [], [], 0
    for ahead in (3, 8, 15):
        for scale in (2.0, 4.0, 8.0):
            for mix in MIXES:
                for seed in (7, 11, 13, 17, 19):
                    tm = ThreatModel(now=NOW, crqc_cdf=logistic_cdf(NOW + ahead, scale))
                    recs = corpus(seed, mix)
                    for budget in (0.1, 0.3):
                        ours, naive = removed(recs, tm, budget)
                        best = max(naive.values())
                        margins.append(ours - best)
                        ratios.append(ours / best if best else float("inf"))
                        rows += 1
                        if seed == 7:
                            print(f"| {ahead} | {scale:g} | {mix} | {seed} | {budget:.0%} | {ours:.1%} "
                                  f"| {best:.1%} | {100 * (ours - best):+.1f} pp |")
    print()
    print(f"Settings: {rows} (3 medians x 3 scales x 3 mixes x 5 corpora x 2 budgets); table shows seed 7.")
    print(f"Planner ahead of every naive ordering in {sum(m > 0 for m in margins)} of {rows} settings.")
    print(f"Margin over the best naive ordering: {100 * min(margins):.1f} to {100 * max(margins):.1f} pp "
          f"(median {100 * statistics.median(margins):.1f} pp); ratio {min(ratios):.2f} to {max(ratios):.2f}x.")


if __name__ == "__main__":
    main()
