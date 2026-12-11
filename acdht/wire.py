"""Decoders for the record encodings produced by `to_bytes`, so records can cross process and
network boundaries byte for byte. Decoding checks lengths only; callers still validate records
(signatures, policy, commitments) exactly as for locally built ones.

An epoch record's byte string does not state how many wraps it holds, so `decode_epoch` takes
the wrap count, which transports carry alongside the record.
"""
import struct
from typing import Tuple

from .group import (CT_LEN, SIG_LEN, TAG, Card, EpochRecord, ForkProof, GroupError, PolicyRecord,
                    Wrap)
from .suite import SUITE_CLASSIC, SUITE_HYBRID

HEADER_LEN = 4 + 16 + 4 + 1 + 1 + 32 + 32 + 32   # = 122
_ED_PK, _DSA_PK = 32, 1952


class _Reader:
    def __init__(self, buf: bytes):
        self.buf, self.i = buf, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.buf):
            raise GroupError("truncated record")
        out = self.buf[self.i:self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def done(self):
        if self.i != len(self.buf):
            raise GroupError("trailing bytes after record")


def _sigs(r: _Reader, sig_suite: int) -> Tuple[Tuple[int, bytes], ...]:
    if sig_suite not in SIG_LEN:
        raise GroupError("unknown signature suite")
    return tuple((r.u8(), r.take(SIG_LEN[sig_suite])) for _ in range(r.u8()))


def decode_card(buf: bytes) -> Card:
    r = _Reader(buf)
    sign_pk, dsa_pk, kem = r.take(_ED_PK), r.take(_DSA_PK), {}
    while r.i < len(buf):
        suite = r.u8()
        if kem and suite <= max(kem):
            # Cards are encoded with suites in increasing order; anything else is a second encoding of
            # the same card (or a duplicate suite overriding an earlier key) and would hash differently.
            raise GroupError("KEM suites out of order or repeated in agent card")
        (n,) = struct.unpack(">H", r.take(2))
        kem[suite] = r.take(n)
    return Card(sign_pk, dsa_pk, kem)


def decode_policy(buf: bytes) -> PolicyRecord:
    r = _Reader(buf)
    if r.take(4) != b"ACP1":
        raise GroupError("not a policy record")
    n, k, sig_suite = r.u8(), r.u8(), r.u8()
    nonce = r.take(16)
    admins = tuple(decode_card(r.take(struct.unpack(">I", r.take(4))[0])) for _ in range(n))
    r.done()
    return PolicyRecord(admins, k, sig_suite, nonce)


def _header(r: _Reader, magic: bytes):
    hdr = r.take(HEADER_LEN)
    if hdr[:4] != magic:
        raise GroupError("not an epoch record header")
    group_id = hdr[4:20]
    epoch, suite, sig_suite = struct.unpack(">IBB", hdr[20:26])
    return hdr, group_id, epoch, suite, sig_suite, hdr[26:58], hdr[58:90], hdr[90:122]


def decode_epoch(buf: bytes, n_wraps: int) -> EpochRecord:
    r = _Reader(buf)
    _, group_id, epoch, suite, sig_suite, policy_hash, prev, commit = _header(r, b"ACE2")
    if suite not in (SUITE_CLASSIC, SUITE_HYBRID):
        raise GroupError("unknown KEM suite")
    wraps = tuple(Wrap(r.take(32), r.take(CT_LEN[suite]), r.take(32 + TAG)) for _ in range(n_wraps))
    sigs = _sigs(r, sig_suite)
    r.done()
    return EpochRecord(group_id, epoch, suite, sig_suite, policy_hash, prev, commit, wraps, sigs)


def decode_fork(buf: bytes) -> ForkProof:
    r = _Reader(buf)
    parts = []
    for _ in range(2):
        hdr, *_rest = _header(r, b"ACE2")
        sig_suite = hdr[25]
        parts += [hdr, r.take(32), _sigs(r, sig_suite)]
    r.done()
    return ForkProof(*parts)
