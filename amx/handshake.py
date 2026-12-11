"""AMX handshake: hybrid X25519 + ML-KEM, KEM-authenticated, 1 round trip.

Pattern (initiator I already holds responder R's AgentCard):

  -> policy, flags, [e_x], wid, ek_e, ct(R.s), AEAD(id_I [, ek_I])
  <- [e_x], ct(ek_e), ct(I.s), AEAD(confirm)

Secrets mixed into the chaining key, in order:
  K1 = Encaps(R.s)    authenticates R, gives an early key for I's identity
  ee = X25519(e, e)   hybrid only; classical security if ML-KEM falls
  K2 = Encaps(ek_e)   forward secrecy (per EphemeralPool window)
  K3 = Encaps(I.s)    authenticates I

The policy bytes seed the chaining key, so tampering with them makes the
first AEAD fail. Identities are sent as 32-byte commitments when the peer
has the card cached; `inline_static=True` sends the full key instead.
"""
from .identity import AgentCard, Directory, EphemeralPool, StaticIdentity
from .primitives import (
    KEM_SIZES,
    Policy,
    aead_dec,
    aead_enc,
    h,
    kem_decaps,
    kem_encaps,
    mix,
    x25519,
    x25519_keygen,
)

PROTOCOL = b"AMX-v1"
FLAG_INLINE_STATIC = 0x01


class HandshakeError(Exception):
    pass


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise HandshakeError("truncated message")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def rest(self) -> bytes:
        out = self.data[self.pos:]
        self.pos = len(self.data)
        return out


class Session:
    """Transport state after the handshake: one key per direction, counter
    nonces, strict in-order delivery."""

    def __init__(self, send_key: bytes, recv_key: bytes, peer: AgentCard, hh: bytes):
        self.send_key, self.recv_key = send_key, recv_key
        self.peer, self.handshake_hash = peer, hh
        self.sn = self.rn = 0

    def encrypt(self, pt: bytes, ad: bytes = b"") -> bytes:
        ct = aead_enc(self.send_key, self.sn, ad, pt)
        self.sn += 1
        return ct

    def decrypt(self, ct: bytes, ad: bytes = b"") -> bytes:
        pt = aead_dec(self.recv_key, self.rn, ad, ct)
        self.rn += 1
        return pt


def _init_state(policy: Policy, responder_id: bytes):
    ck = h(PROTOCOL, policy.encode())
    return ck, h(ck, responder_id)


def _split(ck: bytes, th: bytes):
    return mix(ck, th)  # (initiator->responder, responder->initiator)


class Initiator:
    def __init__(self, me: StaticIdentity, peer: AgentCard, pool: EphemeralPool,
                 policy: Policy = Policy(), inline_static: bool = False):
        if pool.level != policy.level or peer.level != policy.level:
            raise ValueError("pool, peer and policy must use the same KEM level")
        self.me, self.peer, self.pool = me, peer, pool
        self.policy, self.inline_static = policy, inline_static

    def write_msg1(self) -> bytes:
        p = self.policy
        ck, th = _init_state(p, self.peer.id)
        flags = FLAG_INLINE_STATIC if self.inline_static else 0
        out = [p.encode(), bytes([flags])]
        th = h(th, out[0], out[1])

        if p.hybrid:
            self.ex_sk, ex_pk = x25519_keygen()
            out.append(ex_pk)
            th = h(th, ex_pk)

        self.wid, ek_e = self.pool.acquire()
        self._released = False
        out += [self.wid, ek_e]
        th = h(th, self.wid, ek_e)

        k1, ct_s = kem_encaps(p.level, self.peer.ek)
        out.append(ct_s)
        th = h(th, ct_s)
        ck, key = mix(ck, k1)

        payload = self.me.id + (self.me.ek if self.inline_static else b"")
        enc = aead_enc(key, 0, th, payload)
        out.append(enc)
        self.ck, self.th = ck, h(th, enc)
        return b"".join(out)

    def read_msg2(self, msg: bytes) -> Session:
        p, ck, th = self.policy, self.ck, self.th
        _, ct_len = KEM_SIZES[p.level]
        r = _Reader(msg)
        try:
            if p.hybrid:
                ex_r = r.take(32)
                th = h(th, ex_r)
                ck, _ = mix(ck, x25519(self.ex_sk, ex_r))

            ct_e = r.take(ct_len)
            th = h(th, ct_e)
            ck, _ = mix(ck, kem_decaps(p.level, self.pool.dk_for(self.wid), ct_e))

            ct_s = r.take(ct_len)
            th = h(th, ct_s)
            ck, key = mix(ck, kem_decaps(p.level, self.me.dk, ct_s))

            conf = r.rest()
            aead_dec(key, 0, th, conf)
        except HandshakeError:
            raise
        except Exception as e:
            raise HandshakeError("msg2 authentication failed") from e
        # Only a msg2 that authenticates counts as the end of this handshake. Releasing the window on
        # a failed msg2 too would let one forged packet erase an ephemeral key that other handshakes
        # (or this one, when the genuine msg2 follows) still need.
        self._release()
        th = h(th, conf)
        k_i2r, k_r2i = _split(ck, th)
        return Session(k_i2r, k_r2i, self.peer, th)


    def abandon(self):
        """Give up on this handshake (no valid msg2 arrived) and release its ephemeral window, so
        the window's secret key can be erased once all its handshakes are done."""
        self._release()

    def _release(self):
        if not self._released:
            self._released = True
            self.pool.complete(self.wid)


class Responder:
    def __init__(self, me: StaticIdentity, directory: Directory,
                 accept=lambda policy: True):
        self.me, self.directory, self.accept = me, directory, accept

    def read_msg1(self, msg: bytes):
        """Returns (msg2, Session). Raises HandshakeError on any failure."""
        r = _Reader(msg)
        try:
            p = Policy.decode(r.take(2))
        except ValueError as e:
            raise HandshakeError(str(e)) from e
        if p.level != self.me.level or not self.accept(p):
            raise HandshakeError("policy rejected")
        ek_len, ct_len = KEM_SIZES[p.level]
        flags = r.take(1)

        ck, th = _init_state(p, self.me.id)
        th = h(th, p.encode(), flags)
        try:
            ex_i = None
            if p.hybrid:
                ex_i = r.take(32)
                th = h(th, ex_i)
            wid, ek_e = r.take(8), r.take(ek_len)
            th = h(th, wid, ek_e)

            ct_s = r.take(ct_len)
            th = h(th, ct_s)
            ck, key = mix(ck, kem_decaps(p.level, self.me.dk, ct_s))

            enc = r.rest()
            payload = aead_dec(key, 0, th, enc)
        except HandshakeError:
            raise
        except Exception as e:
            raise HandshakeError("msg1 authentication failed") from e
        th = h(th, enc)

        peer_id = payload[:32]
        if flags[0] & FLAG_INLINE_STATIC:
            peer = AgentCard(p.level, payload[32:])
            if peer.id != peer_id:
                raise HandshakeError("inline static key does not match id")
        else:
            peer = self.directory.get(peer_id)
            if peer is None:
                raise HandshakeError("unknown initiator id; retry with inline_static")

        # These steps use values the initiator chose (its X25519 share, ephemeral and static KEM keys);
        # an invalid one must surface as HandshakeError, like every other failure.
        try:
            out = []
            if p.hybrid:
                ex_sk, ex_r = x25519_keygen()
                out.append(ex_r)
                th = h(th, ex_r)
                ck, _ = mix(ck, x25519(ex_sk, ex_i))

            k2, ct_e = kem_encaps(p.level, ek_e)
            out.append(ct_e)
            th = h(th, ct_e)
            ck, _ = mix(ck, k2)

            k3, ct_si = kem_encaps(p.level, peer.ek)
            out.append(ct_si)
            th = h(th, ct_si)
            ck, key = mix(ck, k3)
        except Exception as e:
            raise HandshakeError("invalid initiator key material") from e

        conf = aead_enc(key, 0, th, b"")
        out.append(conf)
        th = h(th, conf)
        k_i2r, k_r2i = _split(ck, th)
        return b"".join(out), Session(k_r2i, k_i2r, peer, th)
