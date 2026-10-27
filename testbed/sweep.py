"""Testbed sweep: fork detection over real sockets under three network conditions.

    python -m testbed.sweep [runs]        (writes a Markdown table to stdout)

Times are wall-clock seconds from the start of gossip; dividing by the gossip interval (1 s)
gives intervals comparable with the rounds of `acdht.fork_sim`.
"""
import statistics
import sys

from .testbed import GOSSIP, run

CONDITIONS = [
    ("LAN", (1, 5), 0.0, 0.0),
    ("WAN", (20, 150), 0.05, 0.10),
    ("harsh", (50, 300), 0.15, 0.25),
]
CASES = [(10, "even", 1), (20, "one", 1), (20, "one", 3)]


def ci(xs):
    if not xs:
        return "—"
    m = statistics.mean(xs)
    half = 1.96 * statistics.stdev(xs) / len(xs) ** 0.5 if len(xs) > 1 else 0.0
    return f"{m:.2f} ± {half:.2f} (max {max(xs):.2f})"


def main(runs=5):
    print(f"<!-- {runs} runs per row, 30 members, gossip every {GOSSIP:.0f} s, members poll every 3 s; "
          "mean ± 95% CI in gossip intervals -->")
    print("| network | delay (ms) | loss | churn | replicas | split | quorum read "
          "| all replicas hold proof | members accepted | all members revoked | not converged | messages lost |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for name, delay, loss, churn in CONDITIONS:
        for R, split, q in CASES:
            rs = [run(R, 30, split, q, delay, loss, churn, seed=s, duration=30.0) for s in range(runs)]
            proof = [r["all_replicas_proof_s"] / GOSSIP for r in rs if r["all_replicas_proof_s"] is not None]
            rev = [r["all_members_revoked_s"] / GOSSIP for r in rs if r["all_members_revoked_s"] is not None]
            acc = [100 * r["accepted_fraction"] for r in rs]
            stuck = sum(r["all_replicas_proof_s"] is None or r["all_members_revoked_s"] is None for r in rs)
            lost = statistics.mean(r["lost_fraction"] for r in rs)
            assert all(r["invalid"] == 0 for r in rs), "a node rejected a well-formed record"
            print(f"| {name} | {delay[0]}–{delay[1]} | {loss:.0%} | {churn:.0%} | {R} | "
                  f"{'even split' if split == 'even' else 'one replica'} | {q} | {ci(proof)} "
                  f"| {statistics.mean(acc):.0f} % | {ci(rev)} | {stuck} | {lost:.1%} |", flush=True)


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 5)
