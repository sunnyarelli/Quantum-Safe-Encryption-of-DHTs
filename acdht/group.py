"""Group-epoch sealing for immutable, replicated DHT records.

Records on an agent-centric DHT are copied to R peers and can never be
recalled. Sealing each record to each reader with a post-quantum KEM costs
N x ~1.2 KB per record, replicated R times. This module seals at three levels:

  PolicyRecord  fixes the administrator set, threshold k and signature suite.
                The group id is a hash of it, so the id itself certifies who
                may administer the group.
  EpochRecord   one per membership change. Wraps a fresh 32-byte epoch key to
                each member (hybrid KEM) and carries a public commitment
                H(epoch key). It is chained to the previous epoch and signed by
                at least k administrators.
  DataRecord    one per payload. The record key is *derived* from the epoch key
                and the record's own nonce, so no key material is stored per
                record; overhead is a fixed 56 bytes.
  GrantRecord   gives a new member access to past epochs with ONE KEM
                ciphertext plus 32 bytes per epoch, independent of how many
                records those epochs hold.

Consistency: DHT records are content-addressed and replicated, so every member
sees the same signed commitment and checks its unwrapped key against it.
Storage nodes accept one epoch record per (group, epoch) slot. A second,
validly signed record for the same slot yields a compact, transferable
ForkProof that names the administrators who signed both.

Authentication: with SIG_HYBRID every epoch and grant record carries
Ed25519 + ML-DSA-65 signatures. That is paid once per epoch, not per record.

Limits: removing a member rotates the epoch for future records only.
Records already replicated stay readable to anyone who held the old epoch key.
"""
import hashlib
import os
import struct
from dataclasses import dataclass, replace
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .suite import CT_LEN, SUITE_CLASSIC, SUITE_HYBRID, KemKeyPair, decap, derive_keypair, encap, hkdf

ZERO_NONCE = b"\0" * 12
TAG = 16
SIG_CLASSIC = 0x01  # Ed25519
SIG_HYBRID = 0x02   # Ed25519 + ML-DSA-65; valid only if both verify
SIG_LEN = {SIG_CLASSIC: 64, SIG_HYBRID: 64 + 3309}
_RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
_SIG_LABEL = b"ACDHT-sig-v1"


class GroupError(Exception):
    pass


class QuorumIncomplete(GroupError):
    """Fewer than q replicas returned a valid record: retry the read."""


def h(*parts: bytes) -> bytes:
    m = hashlib.sha3_256()
    for p in parts:
        m.update(struct.pack(">I", len(p)) + p)
    return m.digest()


def commitment(group_id: bytes, epoch: int, key: bytes) -> bytes:
    return h(b"epoch-commit", group_id, struct.pack(">I", epoch), key)


# ---------------------------------------------------------------- identities

@dataclass(frozen=True)
class Card:
    """What other agents know about an agent (published once, cached)."""
    sign_pk: bytes
    dsa_pk: bytes
    kem_pks: Dict[int, bytes]

    @property
    def id(self) -> bytes:
        return h(b"agent", self.sign_pk, self.dsa_pk)

    def to_bytes(self) -> bytes:
        return self.sign_pk + self.dsa_pk + b"".join(
            bytes([s]) + struct.pack(">H", len(pk)) + pk for s, pk in sorted(self.kem_pks.items()))


class Agent:
    def __init__(self, seed: Optional[bytes] = None):
        self.seed = seed or os.urandom(32)
        self._ed = Ed25519PrivateKey.from_private_bytes(hkdf(self.seed, b"ed25519"))
        self._dsa = MLDSA65PrivateKey.from_seed_bytes(hkdf(self.seed, b"ml-dsa-65"))
        self._kem = {s: derive_keypair(s, self.seed) for s in (SUITE_CLASSIC, SUITE_HYBRID)}
        self._retired: Dict[int, List[KemKeyPair]] = {SUITE_CLASSIC: [], SUITE_HYBRID: []}

    def kem(self, suite: int) -> KemKeyPair:
        return self._kem[suite]

    def kems(self, suite: int) -> List[KemKeyPair]:
        """Current key pair first, then retired ones (still needed to read older epochs)."""
        return [self._kem[suite], *reversed(self._retired[suite])]

    def rotate_kem(self, suite: int = SUITE_HYBRID) -> "Card":
        """Replace the KEM key pair with one from fresh randomness, not from the seed.

        Post-compromise security: an attacker who copied this agent's state before the rotation
        cannot read epochs wrapped to the new key. The new key is not recoverable from the seed
        alone, so the keystore must back up the rotated key material too."""
        self._retired[suite].append(self._kem[suite])
        self._kem[suite] = derive_keypair(suite, os.urandom(32), b"rotated")
        return self.card

    def sign(self, sig_suite: int, msg: bytes) -> bytes:
        m = _SIG_LABEL + bytes([sig_suite]) + msg
        sig = self._ed.sign(m)
        if sig_suite == SIG_HYBRID:
            sig += self._dsa.sign(m)
        return sig

    @property
    def card(self) -> Card:
        return Card(self._ed.public_key().public_bytes(*_RAW),
                    self._dsa.public_key().public_bytes_raw(),
                    {s: kp.pk for s, kp in self._kem.items()})

    @property
    def id(self) -> bytes:
        return self.card.id


def verify_sig(card: Card, sig_suite: int, msg: bytes, sig: bytes) -> bool:
    if len(sig) != SIG_LEN[sig_suite]:
        return False
    m = _SIG_LABEL + bytes([sig_suite]) + msg
    try:
        Ed25519PublicKey.from_public_bytes(card.sign_pk).verify(sig[:64], m)
        if sig_suite == SIG_HYBRID:
            MLDSA65PublicKey.from_public_bytes(card.dsa_pk).verify(sig[64:], m)
    except InvalidSignature:
        return False
    return True


# ---------------------------------------------------------------- policy

@dataclass(frozen=True)
class PolicyRecord:
    admins: Tuple[Card, ...]
    threshold: int
    sig_suite: int
    nonce: bytes

    def __post_init__(self):
        # A threshold of 0 would accept unsigned epoch records; one above n could never be met.
        if not 1 <= self.threshold <= len(self.admins):
            raise GroupError("policy threshold must be between 1 and the number of administrators")
        if self.sig_suite not in SIG_LEN:
            raise GroupError("unknown signature suite")

    def to_bytes(self) -> bytes:
        return (b"ACP1" + struct.pack(">BBB", len(self.admins), self.threshold, self.sig_suite)
                + self.nonce + b"".join(struct.pack(">I", len(c.to_bytes())) + c.to_bytes()
                                        for c in self.admins))

    @property
    def hash(self) -> bytes:
        return h(self.to_bytes())

    @property
    def group_id(self) -> bytes:
        return h(b"group", self.to_bytes())[:16]

    def signers(self, msg: bytes, sigs: Sequence[Tuple[int, bytes]]) -> FrozenSet[int]:
        """Indices of administrators whose signature over msg verifies."""
        return frozenset(i for i, s in sigs
                         if 0 <= i < len(self.admins) and verify_sig(self.admins[i], self.sig_suite, msg, s))

    def authorise(self, msg: bytes, sigs: Sequence[Tuple[int, bytes]]) -> FrozenSet[int]:
        ok = self.signers(msg, sigs)
        if len(ok) < self.threshold:
            raise GroupError(f"only {len(ok)} of {self.threshold} required administrator signatures verify")
        return ok


def _kem_pk(card: "Card", suite: int) -> bytes:
    pk = card.kem_pks.get(suite)
    if pk is None:
        raise GroupError(f"agent has published no key for KEM suite {suite}")
    return pk


def _wrap(suite: int, pk: bytes, ad: bytes, secret: bytes) -> Tuple[bytes, bytes]:
    ss, ct = encap(suite, pk)
    kek = hkdf(ss, b"wrap" + h(ad))
    return ct, ChaCha20Poly1305(kek).encrypt(ZERO_NONCE, secret, ad)


def _unwrap(kp, ct: bytes, ad: bytes, wrapped: bytes) -> bytes:
    """`kp` is one key pair or a list to try in order (current key first, then retired keys)."""
    for k in (kp if isinstance(kp, list) else [kp]):
        try:
            kek = hkdf(decap(k, ct), b"wrap" + h(ad))
            return ChaCha20Poly1305(kek).decrypt(ZERO_NONCE, wrapped, ad)
        except (InvalidTag, ValueError):
            continue
    raise GroupError("key unwrap failed")


def _sigs_bytes(sigs) -> bytes:
    return bytes([len(sigs)]) + b"".join(bytes([i]) + s for i, s in sigs)


# ---------------------------------------------------------------- records

@dataclass(frozen=True)
class Wrap:
    member_id: bytes
    kem_ct: bytes
    wrapped: bytes  # epoch key (32) + tag


@dataclass(frozen=True)
class EpochRecord:
    group_id: bytes
    epoch: int
    suite: int
    sig_suite: int
    policy_hash: bytes
    prev: bytes
    commit: bytes
    wraps: Tuple[Wrap, ...]
    sigs: Tuple[Tuple[int, bytes], ...] = ()

    def header(self) -> bytes:
        return (b"ACE2" + self.group_id + struct.pack(">IBB", self.epoch, self.suite, self.sig_suite)
                + self.policy_hash + self.prev + self.commit)

    def wraps_bytes(self) -> bytes:
        return b"".join(w.member_id + w.kem_ct + w.wrapped for w in self.wraps)

    def digest(self) -> bytes:
        """What administrators sign. Covers the wraps via their hash, so a fork
        proof needs only headers, two hashes and the signatures."""
        return self.header() + h(self.wraps_bytes())

    def to_bytes(self) -> bytes:
        return self.header() + self.wraps_bytes() + _sigs_bytes(self.sigs)

    @property
    def hash(self) -> bytes:
        return h(self.to_bytes())


@dataclass(frozen=True)
class GrantRecord:
    group_id: bytes
    member_id: bytes
    suite: int
    sig_suite: int
    policy_hash: bytes
    first: int
    last: int
    kem_ct: bytes
    sealed_keys: bytes  # (last-first+1) x 32 + tag
    sigs: Tuple[Tuple[int, bytes], ...] = ()

    def header(self) -> bytes:
        return (b"ACG2" + self.group_id + self.member_id
                + struct.pack(">BB", self.suite, self.sig_suite) + self.policy_hash
                + struct.pack(">II", self.first, self.last))

    def digest(self) -> bytes:
        return self.header() + self.kem_ct + self.sealed_keys

    def to_bytes(self) -> bytes:
        return self.digest() + _sigs_bytes(self.sigs)


@dataclass(frozen=True)
class DataRecord:
    group_id: bytes
    epoch: int
    nonce: bytes
    ciphertext: bytes

    def header(self) -> bytes:
        return b"ACD1" + self.group_id + struct.pack(">I", self.epoch) + self.nonce

    def to_bytes(self) -> bytes:
        return self.header() + self.ciphertext


@dataclass(frozen=True)
class ForkProof:
    """Two validly authorised, different epoch records for one (group, epoch)."""
    a_header: bytes
    a_wraps_hash: bytes
    a_sigs: Tuple[Tuple[int, bytes], ...]
    b_header: bytes
    b_wraps_hash: bytes
    b_sigs: Tuple[Tuple[int, bytes], ...]

    @classmethod
    def of(cls, a: EpochRecord, b: EpochRecord) -> "ForkProof":
        return cls(a.header(), h(a.wraps_bytes()), a.sigs, b.header(), h(b.wraps_bytes()), b.sigs)

    def to_bytes(self) -> bytes:
        return (self.a_header + self.a_wraps_hash + _sigs_bytes(self.a_sigs)
                + self.b_header + self.b_wraps_hash + _sigs_bytes(self.b_sigs))

    def slot(self) -> Tuple[bytes, int]:
        return self.a_header[4:20], struct.unpack(">I", self.a_header[20:24])[0]

    def verify(self, policy: PolicyRecord) -> FrozenSet[int]:
        """Returns the administrators who signed both records (the culprits)."""
        # Both must be epoch-record digests: two honest grants for one joiner share their first
        # 24 bytes too, and must not pass as a fork that names honest administrators.
        for hdr, wh in ((self.a_header, self.a_wraps_hash), (self.b_header, self.b_wraps_hash)):
            if len(hdr) != EPOCH_HEADER_LEN or hdr[:4] != b"ACE2" or len(wh) != 32:
                raise GroupError("fork proof records are not epoch records")
        if self.a_header[:24] != self.b_header[:24] or self.a_header[4:20] != policy.group_id:
            raise GroupError("fork proof records are not for the same group and epoch")
        da, db = self.a_header + self.a_wraps_hash, self.b_header + self.b_wraps_hash
        if da == db:
            raise GroupError("fork proof records are identical")
        return policy.authorise(da, self.a_sigs) & policy.authorise(db, self.b_sigs)


DATA_OVERHEAD = 4 + 16 + 4 + 16 + TAG  # magic, group id, epoch, nonce, tag = 56
EPOCH_HEADER_LEN = 4 + 16 + 4 + 1 + 1 + 32 + 32 + 32  # = 122
EPOCH_FIXED = EPOCH_HEADER_LEN + 1  # header + signature count = 123


def record_key(group_id: bytes, epoch: int, epoch_key: bytes, nonce: bytes) -> bytes:
    return hkdf(epoch_key, b"record" + group_id + struct.pack(">I", epoch) + nonce)


def _check_epoch_shape(policy: PolicyRecord, rec: EpochRecord):
    if rec.group_id != policy.group_id or rec.policy_hash != policy.hash:
        raise GroupError("epoch record does not belong to this group policy")
    if rec.sig_suite != policy.sig_suite:
        raise GroupError("signature suite differs from group policy")
    if rec.suite not in CT_LEN or any(len(w.kem_ct) != CT_LEN[rec.suite] or len(w.member_id) != 32
                                      or len(w.wrapped) != 32 + TAG for w in rec.wraps):
        raise GroupError("malformed epoch record")
    if rec.epoch == 0 and rec.prev != b"\0" * 32:
        raise GroupError("genesis epoch must have an empty prev link")


# ---------------------------------------------------------------- storage node

class StorageNode:
    """Validation a non-member storage node can do without any group key."""

    def __init__(self):
        self.policies: Dict[bytes, PolicyRecord] = {}
        self.epochs: Dict[Tuple[bytes, int], EpochRecord] = {}
        self.forks: Dict[Tuple[bytes, int], ForkProof] = {}
        self.latest: Dict[bytes, int] = {}                  # newest stored epoch per group
        self.data: List[DataRecord] = []

    def put_policy(self, p: PolicyRecord):
        if not 1 <= p.threshold <= len(p.admins):
            raise GroupError("invalid threshold")
        self.policies[p.group_id] = p

    def put_epoch(self, rec: EpochRecord) -> Optional[ForkProof]:
        policy = self.policies.get(rec.group_id)
        if policy is None:
            raise GroupError("unknown group")
        _check_epoch_shape(policy, rec)
        policy.authorise(rec.digest(), rec.sigs)
        prev = self.epochs.get((rec.group_id, rec.epoch - 1))
        if rec.epoch > 0 and prev is not None and rec.prev != prev.hash:
            raise GroupError("epoch chain broken")
        nxt = self.epochs.get((rec.group_id, rec.epoch + 1))
        if nxt is not None and nxt.prev != rec.hash:
            raise GroupError("epoch chain broken")              # the stored next epoch links elsewhere
        slot = (rec.group_id, rec.epoch)
        held = self.epochs.get(slot)
        if held is None:
            self.epochs[slot] = rec
            self.latest[rec.group_id] = max(self.latest.get(rec.group_id, -1), rec.epoch)
            return None
        if held.digest() == rec.digest():
            return None
        proof = ForkProof.of(held, rec)
        self.forks[slot] = proof
        return proof

    def put_fork(self, proof: ForkProof) -> bool:
        """Accept a fork proof gossiped by a peer. Returns True if it was new."""
        group_id, epoch = proof.slot()
        policy = self.policies.get(group_id)
        if policy is None:
            raise GroupError("unknown group")
        proof.verify(policy)
        if (group_id, epoch) in self.forks:
            return False
        self.forks[(group_id, epoch)] = proof
        return True

    def put_data(self, rec: DataRecord):
        if len(rec.group_id) != 16 or len(rec.nonce) != 16 or len(rec.ciphertext) < TAG:
            raise GroupError("malformed data record")
        if (rec.group_id, rec.epoch) not in self.epochs:
            raise GroupError("data record refers to an unknown epoch")
        if (rec.group_id, rec.epoch) in self.forks:
            raise GroupError("epoch is forked")
        if self.latest[rec.group_id] > rec.epoch:
            # Stale-epoch rule: once any later epoch exists, new records under e are refused, so a
            # member kept unaware of a removal cannot keep sealing data the removed member can read.
            raise GroupError("epoch is superseded; fetch the newest epoch record and seal again")
        self.data.append(rec)


# ---------------------------------------------------------------- member view

class GroupView:
    """A member's view: verifies records from the DHT and holds epoch keys."""

    def __init__(self, me: Agent, policy: PolicyRecord, anonymous: bool = False):
        """anonymous=True for groups whose epoch records use anonymous wraps (members learn this
        with the group invitation); only then does the view try every wrap by trial decapsulation."""
        self.me, self.policy, self.group_id = me, policy, policy.group_id
        self.anonymous = anonymous
        self.epochs: Dict[int, EpochRecord] = {}
        self.keys: Dict[int, bytes] = {}
        self.forked: Dict[int, FrozenSet[int]] = {}

    @property
    def current(self) -> int:
        live = [e for e in self.keys if e not in self.forked]
        return max(live) if live else -1

    def ingest_epoch(self, rec: EpochRecord) -> Optional[ForkProof]:
        _check_epoch_shape(self.policy, rec)
        self.policy.authorise(rec.digest(), rec.sigs)
        held = self.epochs.get(rec.epoch)
        if held is not None and held.digest() != rec.digest():
            proof = ForkProof.of(held, rec)
            self.ingest_fork(proof)
            return proof
        if rec.epoch - 1 in self.epochs and rec.prev != self.epochs[rec.epoch - 1].hash:
            raise GroupError("epoch chain broken")
        self.epochs[rec.epoch] = rec
        keys = self.me.kems(rec.suite)
        mine = [w for w in rec.wraps if w.member_id == self.me.id]
        if mine:
            key = _unwrap(keys, mine[0].kem_ct, rec.header() + mine[0].member_id, mine[0].wrapped)
            self._accept(rec.epoch, key)
            return None
        if not self.anonymous:
            return None                                          # not a member of this epoch
        # Anonymous wraps carry no member id: try each one (trial decapsulation).
        for w in rec.wraps:
            try:
                key = _unwrap(keys, w.kem_ct, rec.header() + w.member_id, w.wrapped)
            except GroupError:
                continue
            self._accept(rec.epoch, key)
            break
        return None

    def ingest_fork(self, proof: ForkProof) -> FrozenSet[int]:
        culprits = proof.verify(self.policy)
        _, epoch = proof.slot()
        self.forked[epoch] = culprits
        self.keys.pop(epoch, None)
        return culprits

    def ingest_grant(self, rec: GrantRecord):
        if rec.group_id != self.group_id or rec.member_id != self.me.id or rec.policy_hash != self.policy.hash:
            raise GroupError("grant not addressed to this member")
        self.policy.authorise(rec.digest(), rec.sigs)
        if rec.first > rec.last:
            raise GroupError("grant covers no epochs")
        blob = _unwrap(self.me.kems(rec.suite), rec.kem_ct, rec.header(), rec.sealed_keys)
        epochs = range(rec.first, rec.last + 1)
        if len(blob) != 32 * len(epochs):
            raise GroupError("grant key count does not match its epoch range")
        missing = [e for e in epochs if e not in self.epochs]
        if missing:
            raise GroupError(f"fetch epoch record {missing[0]} before the grant")
        for i, e in enumerate(epochs):
            self._accept(e, blob[32 * i:32 * (i + 1)])

    def _accept(self, epoch: int, key: bytes):
        if epoch in self.forked:
            raise GroupError(f"epoch {epoch} is forked")
        if commitment(self.group_id, epoch, key) != self.epochs[epoch].commit:
            raise GroupError(f"epoch {epoch} key does not match its public commitment")
        self.keys[epoch] = key

    def refresh(self, replies: Sequence[Optional[EpochRecord]]) -> bool:
        """Freshness check before sealing: `replies` holds what q storage nodes returned for the
        slot of the next epoch (None for "no such record"). Any valid newer record is ingested, so
        the next seal uses it. Returns True only if all q replies agree that no newer epoch exists.

        Sealing under a superseded epoch would expose the record to members removed in the newer
        epoch, and the ciphertext reaches every replica it is sent to, including malicious ones,
        before an honest replica can refuse it. The check must therefore precede sealing.

        A reply that is not a validly signed record for this group (a garbled or forged answer
        from a malicious replica) is ignored rather than raised, so one replica cannot block
        sealing; it still makes the check fail, because that replica has not confirmed freshness."""
        fresh = True
        for r in replies:
            if r is None:
                continue
            fresh = False
            try:
                self.ingest_epoch(r)
            except GroupError:
                continue
        return fresh

    def ingest_quorum(self, replies: Sequence[Optional[EpochRecord]], q: int) -> Optional[ForkProof]:
        """Strict quorum read of one epoch slot: `replies` holds what the storage nodes returned
        (None for no answer or "no such record"). The epoch key is accepted only once at least q
        replies carry a valid record and all of them are identical. Conflicting valid records yield
        a fork proof, which is applied and returned. Otherwise QuorumIncomplete is raised and the
        caller retries, so a replica that withholds or garbles the record only delays acceptance.

        Without this check a member that asks one replica can accept a forked key that other
        members never see (bench/fork-sim-large.md, bench/testbed.md)."""
        if q < 1:
            raise ValueError("q must be at least 1")
        valid: List[EpochRecord] = []
        for r in replies:
            if r is None:
                continue
            try:
                _check_epoch_shape(self.policy, r)
                self.policy.authorise(r.digest(), r.sigs)
            except GroupError:
                continue                                         # garbled or forged: not an answer
            valid.append(r)
        if len({r.epoch for r in valid}) > 1:
            raise GroupError("quorum replies are for different epochs")
        distinct = list({r.digest(): r for r in valid}.values())
        if len(distinct) > 1:
            proof = ForkProof.of(distinct[0], distinct[1])        # both already verified above
            self.ingest_fork(proof)
            return proof
        if len(valid) < q:
            raise QuorumIncomplete(f"{len(valid)} of {q} replicas returned the epoch record")
        return self.ingest_epoch(distinct[0])

    @property
    def newest(self) -> int:
        """Newest epoch this view knows of, forked or not (-1 if none)."""
        known = [*self.epochs, *self.forked]
        return max(known) if known else -1

    def seal(self, plaintext: bytes) -> DataRecord:
        """Seal under the newest known epoch only. If that epoch is forked, or this member holds
        no key for it (for example because it was removed), sealing is refused rather than falling
        back to an older epoch, whose key members removed later still hold."""
        e = self.newest
        if e < 0:
            raise GroupError("no epoch key")
        if e in self.forked:
            raise GroupError(f"newest epoch {e} is forked; wait for a new epoch before sealing")
        if e not in self.keys:
            raise GroupError(f"no key for the newest epoch {e}")
        nonce = os.urandom(16)
        rec = DataRecord(self.group_id, e, nonce, b"")
        ct = ChaCha20Poly1305(record_key(self.group_id, e, self.keys[e], nonce)).encrypt(
            ZERO_NONCE, plaintext, rec.header())
        return replace(rec, ciphertext=ct)

    def open(self, rec: DataRecord) -> bytes:
        if rec.epoch in self.forked:
            raise GroupError(f"epoch {rec.epoch} is forked")
        key = self.keys.get(rec.epoch)
        if key is None:
            raise GroupError(f"no key for epoch {rec.epoch}")
        try:
            return ChaCha20Poly1305(record_key(self.group_id, rec.epoch, key, rec.nonce)).decrypt(
                ZERO_NONCE, rec.ciphertext, rec.header())
        except InvalidTag as e:
            raise GroupError("record authentication failed") from e


# ---------------------------------------------------------------- administrators

class GroupAdmin:
    """Administrator role. `admins[0]` builds records; the first `threshold`
    admins co-sign (in deployment co-signing is a separate round)."""

    def __init__(self, admins, suite: int = SUITE_HYBRID, sig_suite: int = SIG_HYBRID,
                 threshold: int = 1, anonymous: bool = False):
        """anonymous=True: wraps carry a random 32-byte id instead of the member id and are
        shuffled, so storage nodes learn the group size but not who the members are. Members
        find their wrap by trial decapsulation (cost linear in N)."""
        admins = list(admins) if isinstance(admins, (list, tuple)) else [admins]
        if not 1 <= threshold <= len(admins):
            raise ValueError("threshold must be between 1 and the number of admins")
        self.admins, self.suite, self.anonymous = admins, suite, anonymous
        self.policy = PolicyRecord(tuple(a.card for a in admins), threshold, sig_suite, os.urandom(16))
        self.group_id = self.policy.group_id
        self.members: Dict[bytes, Card] = {}
        self.records: List[EpochRecord] = []
        self.view = GroupView(admins[0], self.policy, anonymous=anonymous)

    def sign(self, digest: bytes, signers: Optional[Sequence[int]] = None):
        idx = range(self.policy.threshold) if signers is None else signers
        return tuple((i, self.admins[i].sign(self.policy.sig_suite, digest)) for i in idx)

    def propose_epoch(self, key: Optional[bytes] = None, wrap_key=None) -> EpochRecord:
        """Build the next epoch record without signatures. `wrap_key` lets tests model a
        malicious administrator that wraps different keys for different members."""
        epoch = len(self.records)
        prev = self.records[-1].hash if self.records else b"\0" * 32
        key = key or os.urandom(32)
        base = EpochRecord(self.group_id, epoch, self.suite, self.policy.sig_suite, self.policy.hash,
                           prev, commitment(self.group_id, epoch, key), ())
        wraps = []
        for mid, card in sorted(self.members.items()):
            k = wrap_key(mid) if wrap_key else key
            wid = os.urandom(32) if self.anonymous else mid
            ct, wrapped = _wrap(self.suite, _kem_pk(card, self.suite), base.header() + wid, k)
            wraps.append(Wrap(wid, ct, wrapped))
        if self.anonymous:
            wraps.sort(key=lambda w: w.member_id)               # random ids: order reveals nothing
        return replace(base, wraps=tuple(wraps))

    def build_epoch(self, key: Optional[bytes] = None, wrap_key=None, signers=None) -> EpochRecord:
        """Build (without publishing) the next epoch, signed by `signers` (default: the first k)."""
        rec = self.propose_epoch(key, wrap_key)
        return replace(rec, sigs=self.sign(rec.digest(), signers))

    def update_card(self, card: Card) -> EpochRecord:
        """A member rotated its KEM key (Agent.rotate_kem): rotate the epoch to the new key."""
        if card.id not in self.members:
            raise GroupError("not a member")
        self.members[card.id] = card
        return self._new_epoch()

    def _new_epoch(self) -> EpochRecord:
        rec = self.build_epoch()
        self.records.append(rec)
        self.view.ingest_epoch(rec)
        return rec

    def create(self, cards: List[Card]) -> EpochRecord:
        self.members = {c.id: c for c in [*(a.card for a in self.admins), *cards]}
        return self._new_epoch()

    def remove(self, member_id: bytes) -> EpochRecord:
        if self.members.pop(member_id, None) is None:
            raise GroupError("not a member")
        return self._new_epoch()

    def migrate(self, suite: int) -> EpochRecord:
        """Rotate to a new KEM suite (e.g. classic -> hybrid). Protects future records only."""
        self.suite = suite
        return self._new_epoch()

    def add(self, card: Card, history: bool = True):
        """history=True: a GrantRecord for every past epoch, without rotating.
        history=False: rotate, so the joiner cannot read records already in the
        current epoch; returns the new EpochRecord."""
        self.members[card.id] = card
        if not history:
            return self._new_epoch()
        first, last = 0, len(self.records) - 1
        base = GrantRecord(self.group_id, card.id, self.suite, self.policy.sig_suite, self.policy.hash,
                           first, last, b"", b"")
        keys = b"".join(self.view.keys[e] for e in range(first, last + 1))
        ct, sealed = _wrap(self.suite, _kem_pk(card, self.suite), base.header(), keys)
        rec = replace(base, kem_ct=ct, sealed_keys=sealed)
        return replace(rec, sigs=self.sign(rec.digest()))


def proposer_for(policy: PolicyRecord, epoch: int, attempt: int = 0) -> int:
    """Designated proposer of an epoch: administrators take turns, and `attempt` moves on to the
    next one if the designated proposer is unavailable (agreed out of band, e.g. after a timeout)."""
    return (epoch + attempt) % len(policy.admins)


class AdminSigner:
    """One administrator's co-signing role, run on that administrator's own device.

    It co-signs an epoch record only if (i) the record is well formed for the policy and extends
    the epoch chain this administrator knows, (ii) it carries a valid signature of the designated
    proposer for that epoch, and (iii) this administrator has not already signed a different digest
    for the same slot. Rule (iii) means an honest administrator never contributes to a fork; with
    k > n/2 and rule (ii), concurrent proposals by honest administrators cannot both reach k
    signatures, so a fork proof always names at least 2k - n misbehaving administrators."""

    def __init__(self, me: Agent, index: int, policy: PolicyRecord):
        self.me, self.index, self.policy = me, index, policy
        self.signed: Dict[int, bytes] = {}
        self.chain: Dict[int, bytes] = {}

    def learn(self, rec: EpochRecord):
        """Record a published, fully signed epoch so later proposals can be checked against it."""
        _check_epoch_shape(self.policy, rec)
        self.policy.authorise(rec.digest(), rec.sigs)
        self.chain[rec.epoch] = rec.hash

    def cosign(self, rec: EpochRecord, attempt: int = 0) -> Tuple[int, bytes]:
        _check_epoch_shape(self.policy, rec)
        if rec.epoch > 0 and self.chain.get(rec.epoch - 1) != rec.prev:
            raise GroupError("proposal does not extend the known epoch chain")
        lead = proposer_for(self.policy, rec.epoch, attempt)
        if lead not in self.policy.signers(rec.digest(), [s for s in rec.sigs if s[0] == lead]):
            raise GroupError("proposal is not signed by the designated proposer")
        d = rec.digest()
        if self.signed.setdefault(rec.epoch, d) != d:
            raise GroupError("already signed a different record for this epoch")
        return self.index, self.me.sign(self.policy.sig_suite, d)


def epoch_record_size(n_members: int, suite: int, sig_suite: int = SIG_HYBRID, signers: int = 1) -> int:
    return EPOCH_FIXED + n_members * (32 + CT_LEN[suite] + 32 + TAG) + signers * (1 + SIG_LEN[sig_suite])


def grant_record_size(n_epochs: int, suite: int, sig_suite: int = SIG_HYBRID, signers: int = 1) -> int:
    return (4 + 16 + 32 + 2 + 32 + 8 + CT_LEN[suite] + 32 * n_epochs + TAG
            + 1 + signers * (1 + SIG_LEN[sig_suite]))
