"""Operation costs of the group-epoch scheme (native ML-KEM-768 / ML-DSA-65 via OpenSSL)."""
import platform
import time

from acdht import Agent, GroupAdmin, GroupView, StorageNode
from acdht.group import EPOCH_FIXED, SIG_LEN, epoch_record_size, grant_record_size
from acdht.suite import SUITE_HYBRID


def ms(fn, reps=5):
    t = time.perf_counter()
    for _ in range(reps):
        out = fn()
    return (time.perf_counter() - t) / reps * 1e3, out


def main():
    print(f"<!-- {platform.processor() or platform.machine()}, Python {platform.python_version()} -->")
    print("| operation | members | time (ms) | record bytes |\n|---|---|---|---|")
    for n in (10, 100, 1000):
        agents = [Agent() for _ in range(n - 1)]
        admin = Agent()
        ga = GroupAdmin(admin)
        t, e0 = ms(lambda: GroupAdmin(admin).create([a.card for a in agents]), reps=3)
        e0 = ga.create([a.card for a in agents])
        print(f"| create epoch | {n} | {t:.1f} | {len(e0.to_bytes())} |")
        t, _ = ms(lambda: GroupView(agents[0], ga.policy).ingest_epoch(e0), reps=20)
        print(f"| member verify + unwrap | {n} | {t:.2f} | — |")
        node = StorageNode()
        node.put_policy(ga.policy)
        t, _ = ms(lambda: StorageNode.put_epoch(node, e0), reps=20)
        print(f"| storage-node validate | {n} | {t:.2f} | — |")
        v = GroupView(agents[0], ga.policy)
        v.ingest_epoch(e0)
        payload = b"\0" * 1024
        t, rec = ms(lambda: v.seal(payload), reps=500)
        print(f"| seal 1 KiB record | {n} | {t:.3f} | {len(rec.to_bytes())} |")
        t, _ = ms(lambda: v.open(rec), reps=500)
        print(f"| open 1 KiB record | {n} | {t:.3f} | — |")
    for epochs in (1, 10, 100):
        ga = GroupAdmin(Agent())
        ga.create([])
        for _ in range(epochs - 1):
            ga.migrate(SUITE_HYBRID)
        t, g = ms(lambda: ga.add(Agent().card), reps=10)
        print(f"| history grant ({epochs} epochs) | — | {t:.2f} | {len(g.to_bytes())} |")
    assert epoch_record_size(100, SUITE_HYBRID) == EPOCH_FIXED + 1200 * 100 + 1 + SIG_LEN[2]
    assert grant_record_size(100, SUITE_HYBRID) == grant_record_size(0, SUITE_HYBRID) + 3200


if __name__ == "__main__":
    main()
