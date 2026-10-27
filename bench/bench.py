"""Wire-size and keygen-amortization measurements for AMX.

Timings come from pure-Python ML-KEM and are only useful as *relative*
numbers. Re-run against liboqs or a C/Rust ML-KEM before publishing any
latency figures.
"""
import time

from amx import Directory, EphemeralPool, Initiator, Policy, Responder, StaticIdentity, seal
from amx.primitives import KEM_NAMES, kem_decaps, kem_encaps, kem_keygen

# Noise IK over X25519 with empty payloads: msg1 = e(32) + enc(s)(48) + tag(16), msg2 = e(32) + tag(16)
NOISE_IK = (96, 48)


def sizes():
    print("## Handshake bytes on the wire\n")
    print("| scheme | msg1 | msg2 | total |\n|---|---|---|---|")
    print(f"| Noise IK, X25519 (classical baseline) | {NOISE_IK[0]} | {NOISE_IK[1]} | {sum(NOISE_IK)} |")
    for level in (1, 2, 3):
        a, b = StaticIdentity.generate(level), StaticIdentity.generate(level)
        d = Directory()
        d.add(a.card)
        for hybrid in (True, False):
            for inline in (False, True):
                ini = Initiator(a, b.card, EphemeralPool(level), Policy(level, hybrid), inline)
                m1 = ini.write_msg1()
                m2, _ = Responder(b, d).read_msg1(m1)
                ini.read_msg2(m2)
                tag = f"AMX {KEM_NAMES[level]} {'hybrid' if hybrid else 'pq-only'}"
                tag += ", inline static" if inline else ", cached card"
                print(f"| {tag} | {len(m1)} | {len(m2)} | {len(m1) + len(m2)} |")
    print()


def capsule_sizes():
    print("## State capsule overhead (ML-KEM-768)\n")
    a = StaticIdentity.generate(2)
    for n in (1_000, 100_000):
        c = seal(b"\0" * n, a.card, a.id)
        print(f"- state {n} B -> header {len(c.header())} B, body {len(c.body)} B")
    print()


def timing(reps=20):
    print(f"## Primitive timing, pure Python, mean of {reps} (relative only)\n")
    print("| KEM | keygen ms | encaps ms | decaps ms |\n|---|---|---|---|")
    for level in (1, 2, 3):
        t = time.perf_counter()
        keys = [kem_keygen(level) for _ in range(reps)]
        kg = (time.perf_counter() - t) / reps
        t = time.perf_counter()
        cts = [kem_encaps(level, ek)[1] for ek, _ in keys]
        en = (time.perf_counter() - t) / reps
        t = time.perf_counter()
        for (_, dk), ct in zip(keys, cts):
            kem_decaps(level, dk, ct)
        de = (time.perf_counter() - t) / reps
        print(f"| {KEM_NAMES[level]} | {kg*1e3:.1f} | {en*1e3:.1f} | {de*1e3:.1f} |")
    print()


def amortization(n=32):
    print(f"## Ephemeral keygens for {n} outbound handshakes (ML-KEM-768)\n")
    a, b = StaticIdentity.generate(2), StaticIdentity.generate(2)
    d = Directory()
    d.add(a.card)
    for uses in (1, 4, 16):
        pool = EphemeralPool(2, max_uses=uses)
        t = time.perf_counter()
        for _ in range(n):
            ini = Initiator(a, b.card, pool, Policy(2))
            m2, _ = Responder(b, d).read_msg1(ini.write_msg1())
            ini.read_msg2(m2)
        dt = (time.perf_counter() - t) / n
        print(f"- window={uses}: {pool.keygens} keygens, {dt*1e3:.1f} ms/handshake (both sides)")
    print()


if __name__ == "__main__":
    sizes()
    capsule_sizes()
    timing()
    amortization()
