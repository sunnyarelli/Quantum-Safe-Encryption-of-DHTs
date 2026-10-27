"""Network-level evaluation of fork detection, using real signed records and fork proofs.

A malicious administrator equivocates on epoch 1: it publishes record A to some replicas of the
(G, 1) slot and a conflicting record B to the others (a split view). Replicas run push-pull
anti-entropy each round with one random peer, exchanging the slot's record and any fork proof.
Members poll their nearest replica every `poll` rounds, with random phase.

Measured: the round by which every replica holds a fork proof, the fraction of members that
accepted a forked epoch key before revoking it, and the round by which every member has revoked.
"""
import random
import statistics
from dataclasses import dataclass

from .group import Agent, GroupAdmin, GroupError, GroupView, SIG_HYBRID, StorageNode


@dataclass
class ForkRun:
    replicas_all_proof: int
    accepted_fraction: float
    members_all_revoked: int


def run(replicas=8, members=30, b_fraction=0.5, poll=3, rounds=30, seed=0, quorum=1) -> ForkRun:
    rng = random.Random(seed)
    admin = Agent()
    agents = [Agent() for _ in range(members)]
    ga = GroupAdmin(admin, sig_suite=SIG_HYBRID)
    e0 = ga.create([a.card for a in agents])
    rec_a, rec_b = ga.build_epoch(), ga.build_epoch()

    nodes = [StorageNode() for _ in range(replicas)]
    n_b = max(1, round(b_fraction * replicas))
    for i, n in enumerate(nodes):
        n.put_policy(ga.policy)
        n.put_epoch(e0)
        n.put_epoch(rec_b if i < n_b else rec_a)

    views = [GroupView(a, ga.policy) for a in agents]
    for v in views:
        v.ingest_epoch(e0)
    home = [rng.sample(range(replicas), quorum) for _ in agents]
    phase = [rng.randrange(poll) for _ in agents]
    accepted, revoked = set(), {}
    slot = (ga.group_id, 1)
    all_proof = None

    for r in range(1, rounds + 1):
        for i in rng.sample(range(replicas), replicas):          # anti-entropy
            j = rng.choice([k for k in range(replicas) if k != i])
            for x, y in ((i, j), (j, i)):
                proof = nodes[x].forks.get(slot)
                if proof is not None:
                    nodes[y].put_fork(proof)
                held = nodes[x].epochs.get(slot)
                if held is not None:
                    nodes[y].put_epoch(held)                     # may itself create a proof
        if all_proof is None and all(slot in n.forks for n in nodes):
            all_proof = r
        for m, v in enumerate(views):                            # member polls
            if m in revoked or (r + phase[m]) % poll:
                continue
            asked = [nodes[i] for i in home[m]]
            proof = next((n.forks[slot] for n in asked if slot in n.forks), None)
            if proof is not None:
                v.ingest_fork(proof)
                revoked[m] = r
                continue
            seen = {n.epochs[slot].digest(): n.epochs[slot] for n in asked}
            if len(seen) > 1:                                    # quorum read caught the split view
                a, b = list(seen.values())[:2]
                v.ingest_epoch(a)
                v.ingest_epoch(b)                                # derives and applies the fork proof
                revoked[m] = r
            elif 1 not in v.epochs:
                try:
                    v.ingest_epoch(next(iter(seen.values())))
                    if 1 in v.keys:
                        accepted.add(m)
                except GroupError:
                    pass
    last = max(revoked.values()) if len(revoked) == members else None
    return ForkRun(all_proof, len(accepted) / members, last)


def sweep(trials=10):
    rows = []
    for replicas in (5, 10, 20):
        for b_fraction, label in ((0.5, "even split"), (1 / replicas, "one replica")):
            for quorum in (1, 2, 3):
                runs = [run(replicas=replicas, b_fraction=b_fraction, seed=s, quorum=quorum)
                        for s in range(trials)]
                rows.append((replicas, label, quorum,
                             statistics.mean(x.replicas_all_proof for x in runs),
                             statistics.mean(x.accepted_fraction for x in runs),
                             statistics.mean(x.members_all_revoked for x in runs)))
    return rows


def _one(args):
    replicas, b_fraction, quorum, members, seed = args
    return run(replicas=replicas, b_fraction=b_fraction, seed=seed, quorum=quorum, members=members)


def _summary(xs):
    """Mean, 95% confidence half-width (normal approximation), 95th percentile and maximum."""
    xs = sorted(xs)
    mean = statistics.mean(xs)
    half = 1.96 * statistics.stdev(xs) / len(xs) ** 0.5 if len(xs) > 1 else 0.0
    p95 = xs[min(len(xs) - 1, int(0.95 * len(xs)))]
    return mean, half, p95, xs[-1]


def large_sweep(trials=100, members=100, workers=None):
    """Larger sweep with confidence intervals; runs that never converge are counted, not averaged."""
    from concurrent.futures import ProcessPoolExecutor
    cases = [(R, b, label, q) for R in (5, 10, 20, 50)
             for b, label in ((0.5, "even split"), (1 / R, "one replica")) for q in (1, 3)]
    jobs = [(R, b, q, members, s) for R, b, _, q in cases for s in range(trials)]
    with ProcessPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(_one, jobs, chunksize=4))
    rows = []
    for k, (R, _, label, q) in enumerate(cases):
        runs = results[k * trials:(k + 1) * trials]
        proof = [x.replicas_all_proof for x in runs if x.replicas_all_proof is not None]
        revoke = [x.members_all_revoked for x in runs if x.members_all_revoked is not None]
        stuck = trials - min(len(proof), len(revoke))
        rows.append((R, label, q, _summary(proof), _summary([x.accepted_fraction for x in runs]),
                     _summary(revoke), stuck))
    return rows


def _print_large(trials, members):
    print(f"<!-- {trials} runs per row, {members} members, poll every 3 rounds; "
          "mean ± 95% CI, then 95th percentile / maximum -->")
    print("| replicas | split | quorum read | rounds until all replicas hold proof "
          "| members that accepted forked key | rounds until all members revoked | runs not converged |")
    print("|---|---|---|---|---|---|---|")
    for R, label, q, (pm, ph, pp, px), (am, ah, ap, ax), (rm, rh, rp, rx), stuck in large_sweep(trials, members):
        print(f"| {R} | {label} | {q} | {pm:.2f} ± {ph:.2f} ({pp} / {px}) "
              f"| {100 * am:.1f} ± {100 * ah:.1f} % ({100 * ap:.0f} / {100 * ax:.0f} %) "
              f"| {rm:.2f} ± {rh:.2f} ({rp} / {rx}) | {stuck} |")


if __name__ == "__main__":
    import sys
    if "--large" in sys.argv:
        _print_large(trials=100, members=100)
        raise SystemExit
    print("| replicas | split | quorum read | rounds until all replicas hold proof "
          "| members that accepted forked key | rounds until all members revoked |")
    print("|---|---|---|---|---|---|")
    for R, label, q, a, f, m in sweep():
        print(f"| {R} | {label} | {q} | {a:.1f} | {100 * f:.0f} % | {m:.1f} |")
