"""The capture decoder must derive QUIC v1 Initial keys exactly as RFC 9001, Appendix A.1."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("analyse", ROOT / "transport-probe" / "analyse.py")
analyse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(analyse)


def test_initial_keys_match_rfc9001_vectors():
    keys = analyse.initial_keys(bytes.fromhex("8394c8f03e515708"))
    assert keys["C"] == (bytes.fromhex("1f369613dd76d5467730efcbe3b1a22d"),
                         bytes.fromhex("fa044b2f42a3fd3b46fb255c"),
                         bytes.fromhex("9f50449e04a0e810283a1e9933adedd2"))
    assert keys["S"] == (bytes.fromhex("cf3a5331653c364c88f0f379b6067e37"),
                         bytes.fromhex("0ac1493ca1905853b0bba03e"),
                         bytes.fromhex("c206b8d9b9f0f37644430b490eeaa314"))


def test_varint_rfc9000_examples():
    for enc, val in (("c2197c5eff14e88c", 151288809941952652), ("9d7f3e7d", 494878333),
                     ("7bbd", 15293), ("25", 37)):
        assert analyse.varint(bytes.fromhex(enc), 0) == (val, len(enc) // 2)


def test_crypto_reassembly_survives_overlapping_retransmissions():
    msg = bytes(range(256)) * 6
    in_order = {0: [msg[:1000]], 1000: [msg[1000:]]}
    assert analyse.reassemble(in_order) == msg
    # a resent sub-range (500..700) must not cut the stream short, nor may a shorter repeat at one offset
    resent = {0: [msg[:1000], msg[:10]], 500: [msg[500:700]], 1000: [msg[1000:]]}
    assert analyse.reassemble(resent) == msg
    # a gap stops the stream at the last contiguous byte
    assert analyse.reassemble({0: [msg[:100]], 200: [msg[200:]]}) == msg[:100]
