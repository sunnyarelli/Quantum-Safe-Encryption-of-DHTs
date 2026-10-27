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


if __name__ == "__main__":
    print(report([Scenario(n, 10_000) for n in (5, 20, 100, 500)]))
