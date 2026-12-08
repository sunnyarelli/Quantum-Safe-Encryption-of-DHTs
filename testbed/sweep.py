"""Testbed sweep: fork detection over real sockets under three network conditions.

    python -m testbed.sweep [runs]            (writes a Markdown table to stdout)
    python -m testbed.sweep --lenient [runs]  (ablation: lenient against strict quorum reads)
    python -m testbed.sweep --only=WAN,harsh [runs]   (a subset of the network conditions)
    python -m testbed.sweep --replicas=20 --duration=60 [runs]   (replica counts; seconds per run)

Times are wall-clock seconds from the start of gossip; dividing by the gossip interval (1 s)
gives intervals comparable with the rounds of `acdht.fork_sim`. Times are averaged over the runs
that converged within the run time; the "not converged" column counts the others.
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


def run_once(*args, **kw):
    """One run; a start-up failure (a replica not ready before the scenario starts) is retried, not counted."""
    for attempt in range(3):
        try:
            return run(*args, **kw)
        except RuntimeError as e:
            print(f"start-up failure, retrying {args} {kw}: {e}", file=sys.stderr, flush=True)
    raise RuntimeError("start-up failed three times")


def lenient_ablation(runs=5):
    """Harsh network, one equivocating replica: the first (lenient) member rule against strict reads."""
    name, delay, loss, churn = CONDITIONS[2]
    print(f"<!-- {runs} runs per row, {name} network, 20 replicas, one equivocating replica, 30 members; "
          "times are means over runs that converged -->")
    print("| quorum read | rule | members accepted | all members revoked | not converged |")
    print("|---|---|---|---|---|")
    for q, lenient in ((1, False), (3, True), (3, False)):
        rs = [run_once(20, 30, "one", q, delay, loss, churn, seed=s, duration=30.0, lenient=lenient)
              for s in range(runs)]
        rev = [r["all_members_revoked_s"] / GOSSIP for r in rs if r["all_members_revoked_s"] is not None]
        stuck = sum(r["all_members_revoked_s"] is None for r in rs)
        acc = statistics.mean(100 * r["accepted_fraction"] for r in rs)
        rule = "(same for q = 1)" if q == 1 else ("lenient (first implementation)" if lenient else "strict")
        print(f"| {q} | {rule} | {acc:.0f} % | {ci(rev)} | {stuck} |", flush=True)


def main(runs=5, only=None, replicas=None, duration=30.0):
    print(f"<!-- {runs} runs per row, {duration:.0f} s per run, 30 members, gossip every {GOSSIP:.0f} s, members poll every 3 s; "
          "mean ± 95% CI in gossip intervals over runs that converged -->")
    print("| network | delay (ms) | loss | churn | replicas | split | quorum read "
          "| all replicas hold proof | members accepted | all members revoked | not converged | messages lost |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for name, delay, loss, churn in CONDITIONS:
        if only and name not in only:
            continue
        for R, split, q in CASES:
            if replicas and R not in replicas:
                continue
            rs = [run_once(R, 30, split, q, delay, loss, churn, seed=s, duration=duration) for s in range(runs)]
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
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    runs = int(args[0]) if args else 5
    only = [a.split("=", 1)[1].split(",") for a in sys.argv[1:] if a.startswith("--only=")]
    reps = [[int(r) for r in a.split("=", 1)[1].split(",")] for a in sys.argv[1:] if a.startswith("--replicas=")]
    if "--lenient" in sys.argv:
        lenient_ablation(runs)
    else:
        dur = [float(a.split("=", 1)[1]) for a in sys.argv[1:] if a.startswith("--duration=")]
        main(runs, only[0] if only else None, reps[0] if reps else None, dur[0] if dur else 30.0)
