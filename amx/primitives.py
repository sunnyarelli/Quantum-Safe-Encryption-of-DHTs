"""Primitive layer for AMX (Agent Mesh eXchange).

Thin wrappers over FIPS 203 ML-KEM (kyber-py), X25519, HMAC-SHA256 and
ChaCha20-Poly1305. Everything above this module is protocol logic only.
"""
import hashlib
import hmac
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

KEMS = {1: ML_KEM_512, 2: ML_KEM_768, 3: ML_KEM_1024}
KEM_NAMES = {1: "ML-KEM-512", 2: "ML-KEM-768", 3: "ML-KEM-1024"}
# (encapsulation key, ciphertext) sizes in bytes, FIPS 203 Table 3.
KEM_SIZES = {1: (800, 768), 2: (1184, 1088), 3: (1568, 1568)}

TAG_LEN = 16


def h(*parts: bytes) -> bytes:
    """Length-prefixed SHA3-256, so concatenation is unambiguous."""
    m = hashlib.sha3_256()
    for p in parts:
        m.update(struct.pack(">I", len(p)))
        m.update(p)
    return m.digest()


def mix(ck: bytes, ikm: bytes):
    """Noise-style HKDF: returns (new chaining key, derived key)."""
    temp = hmac.new(ck, ikm, hashlib.sha256).digest()
    o1 = hmac.new(temp, b"\x01", hashlib.sha256).digest()
    o2 = hmac.new(temp, o1 + b"\x02", hashlib.sha256).digest()
    return o1, o2


def nonce(n: int) -> bytes:
    return b"\x00" * 4 + struct.pack(">Q", n)


def aead_enc(key: bytes, n: int, ad: bytes, pt: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce(n), pt, ad)


def aead_dec(key: bytes, n: int, ad: bytes, ct: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(nonce(n), ct, ad)


def kem_keygen(level: int):
    return KEMS[level].keygen()


def kem_encaps(level: int, ek: bytes):
    """Returns (shared_secret, ciphertext)."""
    return KEMS[level].encaps(ek)


def kem_decaps(level: int, dk: bytes, ct: bytes) -> bytes:
    return KEMS[level].decaps(dk, ct)


def x25519_keygen():
    sk = X25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return sk, pk


def x25519(sk: X25519PrivateKey, pk: bytes) -> bytes:
    return sk.exchange(X25519PublicKey.from_public_bytes(pk))


@dataclass(frozen=True)
class Policy:
    """Negotiated security policy. Bound into the initial chaining key, so a
    peer that sees a different policy derives different keys (downgrade
    resistance without an extra round trip)."""

    level: int = 2
    hybrid: bool = True

    def encode(self) -> bytes:
        return bytes([self.level, 1 if self.hybrid else 0])

    @classmethod
    def decode(cls, b: bytes) -> "Policy":
        if b[0] not in KEMS or b[1] not in (0, 1):
            raise ValueError("unknown policy")
        return cls(level=b[0], hybrid=bool(b[1]))
