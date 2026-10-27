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
    # Named and anonymous ingests are interleaved on the same random members, so both see the same
    # machine load; the ratio and the extra cost per wrap tried are the robust results.
    import random
    print(f"<!-- {platform.processor()}, Python {platform.python_version()}; median ms; "
          "named and anonymous interleaved over random members (random wrap positions) -->")
    print("| members | named wrap: verify + unwrap | anonymous wrap: verify + trial unwrap "
          "| ratio | extra per wrap tried |")
    print("|---|---|---|---|---|")
    rng = random.Random(1)
    for n in (10, 100, 1000):
        members = [Agent() for _ in range(n - 1)]
        named, anon = GroupAdmin(Agent()), GroupAdmin(Agent(), anonymous=True)
        e_named = named.create([m.card for m in members])
        e_anon = anon.create([m.card for m in members])
        tn, ta = [], []
        for _ in range(21 if n < 1000 else 9):
            m = rng.choice(members)
            tn.append(timed(lambda: GroupView(m, named.policy).ingest_epoch(e_named), 1))
            ta.append(timed(lambda: GroupView(m, anon.policy, anonymous=True).ingest_epoch(e_anon), 1))
        mn, ma = statistics.median(tn), statistics.median(ta)
        print(f"| {n} | {mn:.2f} | {ma:.2f} | {ma / mn:.1f}x | {(ma - mn) / (n / 2):.3f} ms |")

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
