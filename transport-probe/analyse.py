"""Read the TLS key-exchange groups from a kx-probe capture, independently of rustls.

    python transport-probe/analyse.py transport-probe/captures/*.txt

QUIC Initial packets are protected with keys every observer can derive from the client's
first Destination Connection ID (RFC 9001, Section 5.2). We remove header protection, decrypt
each Initial packet, reassemble the CRYPTO stream in each direction, and parse the ClientHello
(groups offered, key shares sent) and the ServerHello (group selected).
"""
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "X25519",
    0x001E: "X448", 0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
}


def group_name(g):
    return f"{GROUPS.get(g, 'unknown')} (0x{g:04X})"


def hkdf_extract(salt, ikm):
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def hkdf_expand_label(secret, label, length):
    full = b"tls13 " + label.encode()
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    out, block, i = b"", b"", 1
    while len(out) < length:
        h = hmac.HMAC(secret, hashes.SHA256())
        h.update(block + info + bytes([i]))
        block = h.finalize()
        out += block
        i += 1
    return out[:length]


def initial_keys(dcid):
    initial = hkdf_extract(INITIAL_SALT_V1, dcid)
    keys = {}
    for side, label in (("C", "client in"), ("S", "server in")):
        secret = hkdf_expand_label(initial, label, 32)
        keys[side] = (hkdf_expand_label(secret, "quic key", 16),
                      hkdf_expand_label(secret, "quic iv", 12),
                      hkdf_expand_label(secret, "quic hp", 16))
    return keys


def varint(buf, i):
    first = buf[i]
    n = 1 << (first >> 6)
    v = first & 0x3F
    for b in buf[i + 1:i + n]:
        v = (v << 8) | b
    return v, i + n


def long_header_packets(dgram):
    """Yield (type, version, dcid, header_start, pn_offset, end) for each coalesced long-header packet."""
    i = 0
    while i < len(dgram) and dgram[i] & 0x80:
        start = i
        ptype = (dgram[i] >> 4) & 3
        version = int.from_bytes(dgram[i + 1:i + 5], "big")
        i += 5
        dlen = dgram[i]; dcid = dgram[i + 1:i + 1 + dlen]; i += 1 + dlen
        slen = dgram[i]; i += 1 + slen
        if ptype == 3:                      # Retry: no length field, rest of datagram
            yield ptype, version, dcid, start, None, len(dgram)
            return
        if ptype == 0:
            tlen, i = varint(dgram, i); i += tlen
        length, i = varint(dgram, i)
        yield ptype, version, dcid, start, i, i + length
        i += length


def decrypt_initial(dgram, start, pn_offset, end, key, iv, hp):
    pkt = bytearray(dgram[start:end])
    pn_off = pn_offset - start
    sample = bytes(pkt[pn_off + 4:pn_off + 20])
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    pkt[0] ^= mask[0] & 0x0F
    pn_len = (pkt[0] & 3) + 1
    for k in range(pn_len):
        pkt[pn_off + k] ^= mask[1 + k]
    pn = int.from_bytes(pkt[pn_off:pn_off + pn_len], "big")
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    aad = bytes(pkt[:pn_off + pn_len])
    return AESGCM(key).decrypt(nonce, bytes(pkt[pn_off + pn_len:]), aad)


def crypto_frames(payload):
    i = 0
    while i < len(payload):
        ftype, i = varint(payload, i)
        if ftype in (0x00, 0x01):           # PADDING, PING
            continue
        if ftype in (0x02, 0x03):           # ACK
            _, i = varint(payload, i); _, i = varint(payload, i)
            count, i = varint(payload, i); _, i = varint(payload, i)
            for _ in range(count):
                _, i = varint(payload, i); _, i = varint(payload, i)
            if ftype == 0x03:
                for _ in range(3):
                    _, i = varint(payload, i)
            continue
        if ftype == 0x06:                   # CRYPTO
            off, i = varint(payload, i)
            ln, i = varint(payload, i)
            yield off, payload[i:i + ln]
            i += ln
            continue
        if ftype in (0x1C, 0x1D):           # CONNECTION_CLOSE
            return
        raise ValueError(f"unexpected frame 0x{ftype:x} in Initial packet")


def extensions(body, i):
    ext_len = int.from_bytes(body[i:i + 2], "big"); i += 2
    end = i + ext_len
    while i < end:
        etype = int.from_bytes(body[i:i + 2], "big")
        elen = int.from_bytes(body[i + 2:i + 4], "big")
        yield etype, body[i + 4:i + 4 + elen]
        i += 4 + elen


def parse_hello(stream):
    """Return (msg_type, info) for the first handshake message in a reassembled CRYPTO stream."""
    mtype, mlen = stream[0], int.from_bytes(stream[1:4], "big")
    body = stream[4:4 + mlen]
    i = 2
    random = body[i:i + 32]; i += 32
    i += 1 + body[i]                        # session id
    info = {}
    if mtype == 1:                          # ClientHello
        i += 2 + int.from_bytes(body[i:i + 2], "big")
        i += 1 + body[i]
        for etype, data in extensions(body, i):
            if etype == 0x000A:
                info["offered"] = [int.from_bytes(data[k:k + 2], "big") for k in range(2, len(data), 2)]
            elif etype == 0x0033:
                shares, k = [], 2
                while k < len(data):
                    g = int.from_bytes(data[k:k + 2], "big")
                    ln = int.from_bytes(data[k + 2:k + 4], "big")
                    shares.append((g, ln)); k += 4 + ln
                info["key_shares"] = shares
    elif mtype == 2:                        # ServerHello or HelloRetryRequest
        info["hrr"] = random == HRR_RANDOM
        i += 2 + 1
        for etype, data in extensions(body, i):
            if etype == 0x0033:
                info["selected"] = int.from_bytes(data[:2], "big")
                if len(data) > 2:
                    info["share_len"] = int.from_bytes(data[2:4], "big")
    return mtype, info


def reassemble(frames):
    """Contiguous CRYPTO stream from {offset: [data, ...]}. Frames may repeat or overlap (a
    retransmission can resend any sub-range); only bytes past the current end are appended."""
    buf = b""
    for off in sorted(frames):
        for data in frames[off]:
            if off <= len(buf) < off + len(data):
                buf += data[len(buf) - off:]
    return buf


def analyse(path):
    lines = [l.split() for l in Path(path).read_text().splitlines() if l.strip()]
    dgrams = [(side, bytes.fromhex(h)) for side, h in lines]
    keys, version, streams = None, None, {"C": {}, "S": {}}
    for side, d in dgrams:
        for ptype, ver, dcid, start, pn_off, end in long_header_packets(d):
            if ptype == 3:
                raise ValueError("Retry packet seen; re-derivation after Retry is not implemented")
            if ptype != 0:
                continue
            if keys is None:
                if side != "C":
                    continue
                keys, version = initial_keys(dcid), ver
            payload = decrypt_initial(d, start, pn_off, end, *keys[side])
            for off, data in crypto_frames(payload):
                streams[side].setdefault(off, []).append(data)
    result = {"version": f"0x{version:08x}" if version is not None else None}
    for side in ("C", "S"):
        buf = reassemble(streams[side])
        if buf:
            mtype, info = parse_hello(buf)
            result.update(info)
    return result


def main(paths):
    summary = {}
    for p in sorted(paths):
        r = analyse(p)
        print(f"== {Path(p).name}  (QUIC version {r['version']})")
        print("   offered   :", ", ".join(group_name(g) for g in r.get("offered", [])))
        print("   key shares:", ", ".join(f"{group_name(g)} {n} B" for g, n in r.get("key_shares", [])))
        sel = r.get("selected")
        hrr = " via HelloRetryRequest" if r.get("hrr") else ""
        print("   SELECTED  :", (group_name(sel) + hrr) if sel is not None else "not found")
        case = Path(p).stem.rsplit("-", 1)[0]
        summary.setdefault(case, []).append(group_name(sel) + hrr if sel is not None else "not found")
    print("\n| configuration | handshakes | negotiated group |\n|---|---|---|")
    for case, sels in summary.items():
        print(f"| {case} | {len(sels)} | {', '.join(sorted(set(sels)))} |")


if __name__ == "__main__":
    main(sys.argv[1:])
