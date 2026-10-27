"""Network-wide storage and harvest exposure of group-shared records.

Schemes compared, for N readers, M records of S bytes, replication factor R:
  classic-per-record  each record carries a sealed-box (X25519) wrap of its key
                      for every reader: today's common pattern. Fully HNDL-exposed.
  pq-per-record       the same with hybrid ML-KEM wraps (the naive migration).
  classic-epoch       the same epoch structure with X25519 wraps and Ed25519 signatures:
                      the strongest classical design, used to price the PQ premium fairly.
  pq-epoch            this work: one EpochRecord per membership change, one
                      GrantRecord per joiner, a fixed 56-byte overhead per record.
"""
from dataclasses import dataclass

from .group import DATA_OVERHEAD, SIG_CLASSIC, SIG_HYBRID, TAG, epoch_record_size, grant_record_size
from .suite import CT_LEN, SUITE_CLASSIC, SUITE_HYBRID

ID = 32
CLASSIC_WRAP = ID + 32 + 32 + TAG          # id, ephemeral pk, key, tag
HYBRID_WRAP = ID + CT_LEN[SUITE_HYBRID] + 32 + TAG
NONCE_TAG = 24 + TAG


@dataclass
class Scenario:
    readers: int
    records: int
    record_size: int = 1024
    replication: int = 5
    epochs: int = 10       # membership changes that force rotation
    joins: int = 10        # members added with history

    def classic_per_record(self) -> int:
        return self.records * (self.record_size + NONCE_TAG + self.readers * CLASSIC_WRAP)

    def pq_per_record(self) -> int:
        return self.records * (self.record_size + NONCE_TAG + self.readers * HYBRID_WRAP)

    def _epoch_scheme(self, suite, sig) -> int:
        return (self.epochs * epoch_record_size(self.readers, suite, sig)
                + self.joins * grant_record_size(self.epochs, suite, sig)
                + self.records * (self.record_size + DATA_OVERHEAD))

    def classic_epoch(self) -> int:
        return self._epoch_scheme(SUITE_CLASSIC, SIG_CLASSIC)

    def pq_epoch(self) -> int:
        return self._epoch_scheme(SUITE_HYBRID, SIG_HYBRID)

    def pq_premium(self) -> float:
        """Extra storage of the PQ epoch scheme over the classical epoch scheme."""
        return self.pq_epoch() / self.classic_epoch() - 1

    def _tree_scheme(self, suite, sig) -> int:
        """Two-level variant (cost model only): members are split into m subgroups of about
        s = sqrt(N); each subgroup key is wrapped to its members in a subgroup record, and the
        epoch key is wrapped to the m subgroup keys. A removal rotates one subgroup record
        (s - 1 wraps) and the top record (m wraps) instead of N wraps. Every record, top or
        subgroup, carries its own header, commitment and signatures."""
        import math
        n = self.readers
        s = max(1, math.isqrt(n - 1) + 1) if n > 1 else 1
        m = -(-n // s)
        fixed = epoch_record_size(0, suite, sig)
        wrap = epoch_record_size(1, suite, sig) - fixed
        top = self.epochs * (fixed + m * wrap)
        subgroup = (m + self.epochs - 1) * fixed + (n + (self.epochs - 1) * s) * wrap
        return (top + subgroup + self.joins * grant_record_size(self.epochs, suite, sig)
                + self.records * (self.record_size + DATA_OVERHEAD))

    def classic_tree(self) -> int:
        return self._tree_scheme(SUITE_CLASSIC, SIG_CLASSIC)

    def pq_tree(self) -> int:
        return self._tree_scheme(SUITE_HYBRID, SIG_HYBRID)

    def table_row(self):
        raw = self.records * self.record_size
        r = self.replication
        rows = {
            "classic-per-record": self.classic_per_record(),
            "pq-per-record": self.pq_per_record(),
            "classic-epoch": self.classic_epoch(),
            "pq-epoch": self.pq_epoch(),
        }
        return {k: (v * r, v / raw) for k, v in rows.items()}


def report(scenarios) -> str:
    lines = ["| readers | records | scheme | network bytes (x R) | overhead vs plaintext | HNDL-exposed |",
             "|---|---|---|---|---|---|"]
    for s in scenarios:
        for name, (total, ratio) in s.table_row().items():
            exposed = "all" if name.startswith("classic") else "none*"
            lines.append(f"| {s.readers} | {s.records} | {name} | {total / 1e6:,.1f} MB | {ratio:.2f}x | {exposed} |")
        lines.append(f"| {s.readers} | {s.records} | *PQ premium over classic-epoch* | "
                     f"+{100 * s.pq_premium():.1f} % | | |")
    lines.append("\n*assuming at least one of X25519 / ML-KEM-768 holds; R = %d, %d-byte records, "
                 "%d epochs, %d joins" % (scenarios[0].replication, scenarios[0].record_size,
                                          scenarios[0].epochs, scenarios[0].joins))
    return "\n".join(lines)


def tree_report(scenarios) -> str:
    """Flat versus two-level epochs; premium measured against the best classical design of either shape."""
    lines = ["| readers | PQ flat (x R) | PQ two-level (x R) | best classical (x R) | PQ flat premium "
             "| PQ two-level premium |", "|---|---|---|---|---|---|"]
    for s in scenarios:
        r = s.replication
        best_classic = min(s.classic_epoch(), s.classic_tree())
        lines.append(f"| {s.readers} | {s.pq_epoch() * r / 1e6:.1f} MB | {s.pq_tree() * r / 1e6:.1f} MB "
                     f"| {best_classic * r / 1e6:.1f} MB | +{100 * (s.pq_epoch() / best_classic - 1):.1f} % "
                     f"| +{100 * (s.pq_tree() / best_classic - 1):.1f} % |")
    return "\n".join(lines)


if __name__ == "__main__":
    scenarios = [Scenario(n, 10_000) for n in (5, 20, 100, 500)]
    print(report(scenarios))
    print("\nTwo-level epochs (cost model; one removal per epoch):\n")
    print(tree_report(scenarios + [Scenario(n, 10_000) for n in (1000, 5000)]))
