"""KEM suites for sealing records on an agent-centric DHT.

SUITE_CLASSIC: X25519 only. Stands for the sealed-box schemes in use today and
              exists so migration and exposure can be modelled.
SUITE_HYBRID:  X25519 + ML-KEM-768, combined X-Wing style. The shared secret
              hashes both component secrets plus the X25519 ciphertext and
              public key, so it stays secret while either component is unbroken.

Key pairs derive deterministically from a 32-byte agent seed, so a keystore
that already backs up a seed needs no new backup material.

ML-KEM runs on the native OpenSSL-backed implementation in `cryptography`.
The tests cross-check it against an independent pure-Python FIPS 203
implementation (kyber-py) from the same seeds.
"""
import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

SUITE_CLASSIC = 0x01
SUITE_HYBRID = 0x02

_LABEL = b"ACDHT-hybrid-kem-v1"
_RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
_MLKEM_EK, _MLKEM_CT = 1184, 1088

# Public key and ciphertext sizes per suite (bytes).
PK_LEN = {SUITE_CLASSIC: 32, SUITE_HYBRID: _MLKEM_EK + 32}
CT_LEN = {SUITE_CLASSIC: 32, SUITE_HYBRID: _MLKEM_CT + 32}


def hkdf(key: bytes, info: bytes, n: int = 32) -> bytes:
    """HKDF-SHA256 with an all-zero salt."""
    prk = hmac.new(b"\0" * 32, key, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < n:
        block = hmac.new(prk, block + info + bytes([i]), hashlib.sha256).digest()
        out += block
        i += 1
    return out[:n]


@dataclass(frozen=True)
class KemKeyPair:
    suite: int
    pk: bytes
    x_sk: bytes
    mlkem_seed: bytes = b""  # FIPS 203 d||z (64 bytes)


def derive_keypair(suite: int, seed: bytes, context: bytes = b"") -> KemKeyPair:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    x_sk = hkdf(seed, b"x25519" + context)
    x_pk = X25519PrivateKey.from_private_bytes(x_sk).public_key().public_bytes(*_RAW)
    if suite == SUITE_CLASSIC:
        return KemKeyPair(suite, x_pk, x_sk)
    if suite == SUITE_HYBRID:
        dz = hkdf(seed, b"ml-kem-768" + context, 64)
        ek = MLKEM768PrivateKey.from_seed_bytes(dz).public_key().public_bytes_raw()
        return KemKeyPair(suite, ek + x_pk, x_sk, dz)
    raise ValueError(f"unknown suite {suite}")


def _x_part(pk: bytes) -> bytes:
    return pk[-32:]


def _x_encap(x_pk: bytes):
    e = X25519PrivateKey.generate()
    ct = e.public_key().public_bytes(*_RAW)
    return e.exchange(X25519PublicKey.from_public_bytes(x_pk)), ct


def _combine(suite: int, ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(_LABEL + bytes([suite]) + ss_m + ss_x + ct_x + pk_x).digest()


def encap(suite: int, pk: bytes):
    """Returns (shared_secret, ciphertext)."""
    if len(pk) != PK_LEN[suite]:
        raise ValueError("public key length does not match suite")
    pk_x = _x_part(pk)
    ss_x, ct_x = _x_encap(pk_x)
    if suite == SUITE_CLASSIC:
        return _combine(suite, b"", ss_x, ct_x, pk_x), ct_x
    ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk[:_MLKEM_EK]).encapsulate()
    return _combine(suite, ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def decap(kp: KemKeyPair, ct: bytes) -> bytes:
    if len(ct) != CT_LEN[kp.suite]:
        raise ValueError("ciphertext length does not match suite")
    ct_x = ct[-32:]
    ss_x = X25519PrivateKey.from_private_bytes(kp.x_sk).exchange(X25519PublicKey.from_public_bytes(ct_x))
    pk_x = _x_part(kp.pk)
    if kp.suite == SUITE_CLASSIC:
        return _combine(kp.suite, b"", ss_x, ct_x, pk_x)
    ss_m = MLKEM768PrivateKey.from_seed_bytes(kp.mlkem_seed).decapsulate(ct[:_MLKEM_CT])
    return _combine(kp.suite, ss_m, ss_x, ct_x, pk_x)
