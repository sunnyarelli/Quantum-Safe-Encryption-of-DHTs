"""Post-quantum sealed agent-state capsules.

An agent's working state (memory, scratchpad, partial task results) is
encrypted once under a random 32-byte state key K_s. K_s is wrapped to the
current holder with ML-KEM. Handing a task to another agent re-wraps only
K_s: the cost is O(1) in the size of the state, and the body bytes never
change, so a large state can sit in shared storage while only the ~1.1 KB
header moves through the mesh.

Every header carries a hash chain over (origin, recipient_1..n, epoch), so
the final holder can check the delegation path it was told about.

Trade-off: a plain rewrap leaves K_s known to earlier holders. Pass
rotate=True to re-encrypt the body under a fresh key when that matters.
"""
import os
import struct
from dataclasses import dataclass

from .identity import AgentCard, StaticIdentity
from .primitives import KEM_SIZES, TAG_LEN, aead_dec, aead_enc, h, kem_decaps, kem_encaps, mix

MAGIC = b"AMXC"
_FIXED = struct.Struct(">4sB16sI32s32s")  # magic, level, task_id, epoch, chain, recipient


class CapsuleError(Exception):
    pass


@dataclass(frozen=True)
class Capsule:
    level: int
    task_id: bytes
    epoch: int
    chain: bytes
    recipient_id: bytes
    kem_ct: bytes
    wrapped_key: bytes
    body: bytes

    def _prefix(self) -> bytes:
        return _FIXED.pack(MAGIC, self.level, self.task_id, self.epoch,
                           self.chain, self.recipient_id) + self.kem_ct

    def header(self) -> bytes:
        return self._prefix() + self.wrapped_key

    def to_bytes(self) -> bytes:
        return self.header() + self.body

    @classmethod
    def from_bytes(cls, data: bytes) -> "Capsule":
        try:
            magic, level, task_id, epoch, chain, rid = _FIXED.unpack_from(data)
            _, ct_len = KEM_SIZES[level]
        except (struct.error, KeyError) as e:
            raise CapsuleError("malformed capsule") from e
        if magic != MAGIC:
            raise CapsuleError("bad magic")
        o = _FIXED.size
        kem_ct = data[o:o + ct_len]
        wrapped = data[o + ct_len:o + ct_len + 32 + TAG_LEN]
        body = data[o + ct_len + 32 + TAG_LEN:]
        if len(kem_ct) != ct_len or len(wrapped) != 32 + TAG_LEN:
            raise CapsuleError("truncated capsule")
        return cls(level, task_id, epoch, chain, rid, kem_ct, wrapped, body)


def genesis_chain(task_id: bytes, origin_id: bytes) -> bytes:
    return h(b"amx-chain-genesis", task_id, origin_id)


def extend_chain(chain: bytes, recipient_id: bytes, epoch: int) -> bytes:
    return h(chain, recipient_id, struct.pack(">I", epoch))


def _body_ad(task_id: bytes) -> bytes:
    return MAGIC + task_id


def _wrap(level, task_id, epoch, chain, recipient: AgentCard, state_key, body) -> Capsule:
    ss, kem_ct = kem_encaps(level, recipient.ek)
    c = Capsule(level, task_id, epoch, chain, recipient.id, kem_ct, b"", body)
    prefix = c._prefix()
    _, wk = mix(h(b"amx-capsule-wrap", prefix), ss)
    wrapped = aead_enc(wk, 0, prefix, state_key)
    return Capsule(level, task_id, epoch, chain, recipient.id, kem_ct, wrapped, body)


def _unwrap(c: Capsule, me: StaticIdentity) -> bytes:
    if c.recipient_id != me.id or c.level != me.level:
        raise CapsuleError("capsule is not addressed to this identity")
    prefix = c._prefix()
    try:
        ss = kem_decaps(c.level, me.dk, c.kem_ct)
        _, wk = mix(h(b"amx-capsule-wrap", prefix), ss)
        return aead_dec(wk, 0, prefix, c.wrapped_key)
    except Exception as e:
        raise CapsuleError("state key unwrap failed") from e


def seal(state: bytes, recipient: AgentCard, origin_id: bytes, task_id: bytes = None) -> Capsule:
    task_id = task_id or os.urandom(16)
    state_key = os.urandom(32)
    body = aead_enc(state_key, 0, _body_ad(task_id), state)
    chain = extend_chain(genesis_chain(task_id, origin_id), recipient.id, 0)
    return _wrap(recipient.level, task_id, 0, chain, recipient, state_key, body)


def open_capsule(c: Capsule, me: StaticIdentity) -> bytes:
    state_key = _unwrap(c, me)
    try:
        return aead_dec(state_key, 0, _body_ad(c.task_id), c.body)
    except Exception as e:
        raise CapsuleError("state body authentication failed") from e


def rewrap(c: Capsule, me: StaticIdentity, nxt: AgentCard, rotate: bool = False) -> Capsule:
    """Hand the capsule to `nxt`. Without rotate the body is untouched."""
    if nxt.level != c.level:
        raise CapsuleError("next holder uses a different KEM level")
    state_key, body = _unwrap(c, me), c.body
    if rotate:
        state = open_capsule(c, me)
        state_key = os.urandom(32)
        body = aead_enc(state_key, 0, _body_ad(c.task_id), state)
    epoch = c.epoch + 1
    chain = extend_chain(c.chain, nxt.id, epoch)
    return _wrap(c.level, c.task_id, epoch, chain, nxt, state_key, body)


def verify_chain(c: Capsule, origin_id: bytes, hops) -> bool:
    """hops: recipient ids in order, ending with the current holder."""
    if len(hops) != c.epoch + 1 or hops[-1] != c.recipient_id:
        return False
    chain = genesis_chain(c.task_id, origin_id)
    for epoch, rid in enumerate(hops):
        chain = extend_chain(chain, rid, epoch)
    return chain == c.chain
