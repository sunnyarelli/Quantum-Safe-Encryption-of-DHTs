"""Costs of the design-review countermeasures (anonymous wraps, KEM rotation, freshness check).

    python bench/design_bench.py > bench/design-fixes.md
"""
import platform
import statistics
import time

from acdht.group import Agent, GroupAdmin, GroupView


def timed(fn, reps):
    ts = []
    for _ in range(reps):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return statistics.median(ts) * 1000


def main():
    print(f"<!-- {platform.processor()}, Python {platform.python_version()}; median ms -->")
    print("| members | named wrap: verify + unwrap | anonymous wrap: verify + trial unwrap (mean position) "
          "| anonymous, worst case (last wrap) |")
    print("|---|---|---|---|")
    for n in (10, 100, 1000):
        reps = 20 if n < 1000 else 5
        members = [Agent() for _ in range(n - 1)]
        rows = []
        for anon in (False, True):
            ga = GroupAdmin(Agent(), anonymous=anon)
            e0 = ga.create([m.card for m in members])
            order = {w.member_id: i for i, w in enumerate(e0.wraps)}
            if not anon:
                rows.append(timed(lambda: GroupView(members[0], ga.policy).ingest_epoch(e0), reps))
                continue
            # find which members sit in the middle and at the end of the shuffled wrap list
            pos = {}
            for m in members:
                v = GroupView(m, ga.policy, anonymous=True)
                t = time.perf_counter()
                v.ingest_epoch(e0)
                pos[m] = time.perf_counter() - t
            ranked = sorted(members, key=lambda m: pos[m])
            mid, last = ranked[len(ranked) // 2], ranked[-1]
            rows.append(timed(lambda: GroupView(mid, ga.policy, anonymous=True).ingest_epoch(e0), reps))
            rows.append(timed(lambda: GroupView(last, ga.policy, anonymous=True).ingest_epoch(e0), reps))
        print(f"| {n} | {rows[0]:.2f} | {rows[1]:.2f} | {rows[2]:.2f} |")

    print("\n| operation | time (ms) | extra bytes |")
    print("|---|---|---|")
    a = Agent()
    print(f"| KEM key rotation (fresh hybrid key pair) | {timed(a.rotate_kem, 50):.3f} "
          f"| 32 B of new key material to back up per rotation |")
    members = [Agent() for _ in range(99)]
    ga = GroupAdmin(Agent())
    ga.create([m.card for m in members])
    card = members[0].rotate_kem()
    print(f"| epoch rotation to the new key, N = 100 | {timed(lambda: ga.update_card(card), 5):.1f} "
          f"| one epoch record |")


if __name__ == "__main__":
    main()
