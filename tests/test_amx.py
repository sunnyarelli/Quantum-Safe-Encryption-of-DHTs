import os

import pytest

from amx import (
    Capsule, CapsuleError, Directory, EphemeralPool, HandshakeError, Initiator,
    Policy, Responder, StaticIdentity, open_capsule, rewrap, seal, verify_chain,
)

LEVEL = 1  # ML-KEM-512 keeps the pure-Python tests fast


@pytest.fixture(scope="module")
def agents():
    return [StaticIdentity.generate(LEVEL) for _ in range(4)]


def handshake(i_id, r_id, policy=Policy(LEVEL, True), pool=None, inline=False, known=True):
    d = Directory()
    if known:
        d.add(i_id.card)
    pool = pool or EphemeralPool(LEVEL)
    ini = Initiator(i_id, r_id.card, pool, policy, inline_static=inline)
    resp = Responder(r_id, d)
    m1 = ini.write_msg1()
    m2, rs = resp.read_msg1(m1)
    return ini.read_msg2(m2), rs


@pytest.mark.parametrize("hybrid", [True, False])
def test_handshake_establishes_matching_keys(agents, hybrid):
    a, b = agents[:2]
    s_a, s_b = handshake(a, b, Policy(LEVEL, hybrid))
    assert s_a.handshake_hash == s_b.handshake_hash
    assert s_b.decrypt(s_a.encrypt(b"task: summarise")) == b"task: summarise"
    assert s_a.decrypt(s_b.encrypt(b"done")) == b"done"
    assert s_b.peer.id == a.id and s_a.peer.id == b.id


def test_inline_static_for_unknown_initiator(agents):
    a, b = agents[:2]
    with pytest.raises(HandshakeError, match="unknown initiator"):
        handshake(a, b, known=False)
    s_a, s_b = handshake(a, b, known=False, inline=True)
    assert s_b.decrypt(s_a.encrypt(b"x")) == b"x"


def test_wrong_responder_key_fails(agents):
    a, b, c = agents[:3]
    ini = Initiator(a, b.card, EphemeralPool(LEVEL), Policy(LEVEL))
    d = Directory()
    d.add(a.card)
    with pytest.raises(HandshakeError):
        Responder(c, d).read_msg1(ini.write_msg1())


def test_policy_downgrade_is_detected(agents):
    a, b = agents[:2]
    d = Directory()
    d.add(a.card)
    ini = Initiator(a, b.card, EphemeralPool(LEVEL), Policy(LEVEL, hybrid=True))
    m1 = bytearray(ini.write_msg1())
    m1[1] = 0  # attacker flips hybrid -> pq-only
    with pytest.raises(HandshakeError):
        Responder(b, d).read_msg1(bytes(m1))


def test_tampered_msg2_fails(agents):
    a, b = agents[:2]
    d = Directory()
    d.add(a.card)
    ini = Initiator(a, b.card, EphemeralPool(LEVEL), Policy(LEVEL))
    m2, _ = Responder(b, d).read_msg1(ini.write_msg1())
    bad = bytearray(m2)
    bad[40] ^= 1
    with pytest.raises(HandshakeError):
        ini.read_msg2(bytes(bad))


def test_ephemeral_window_reuse_and_erasure(agents):
    a, b = agents[:2]
    pool = EphemeralPool(LEVEL, max_uses=3)
    for _ in range(3):
        handshake(a, b, pool=pool)
    assert pool.keygens == 1
    assert pool.windows == {}  # dk erased once every user completed
    handshake(a, b, pool=pool)
    assert pool.keygens == 2


def test_ephemeral_window_expiry():
    t = [0.0]
    pool = EphemeralPool(LEVEL, max_uses=10, max_age=5, clock=lambda: t[0])
    wid, _ = pool.acquire()
    t[0] = 6
    with pytest.raises(KeyError):
        pool.dk_for(wid)


def test_capsule_delegation_chain(agents):
    origin, a, b, c = agents
    state = os.urandom(50_000)
    cap = seal(state, a.card, origin.id)
    cap_b = rewrap(cap, a, b.card)
    cap_c = rewrap(Capsule.from_bytes(cap_b.to_bytes()), b, c.card)
    assert cap_c.body == cap.body  # O(1) handoff: body untouched
    assert open_capsule(cap_c, c) == state
    assert verify_chain(cap_c, origin.id, [a.id, b.id, c.id])
    assert not verify_chain(cap_c, origin.id, [b.id, a.id, c.id])
    with pytest.raises(CapsuleError):
        open_capsule(cap_c, b)


def test_capsule_rotate_changes_body(agents):
    origin, a, b, _ = agents
    cap = seal(b"secret state", a.card, origin.id)
    rot = rewrap(cap, a, b.card, rotate=True)
    assert rot.body != cap.body
    assert open_capsule(rot, b) == b"secret state"


def test_capsule_header_tamper(agents):
    origin, a, _, _ = agents
    raw = bytearray(seal(b"s", a.card, origin.id).to_bytes())
    raw[10] ^= 1  # task_id byte
    with pytest.raises(CapsuleError):
        open_capsule(Capsule.from_bytes(bytes(raw)), a)


@pytest.mark.parametrize("attack", ["low-order x25519", "invalid ephemeral KEM key"])
def test_malicious_initiator_key_material_is_a_handshake_error(agents, monkeypatch, attack):
    import amx.handshake as hs
    i_id, r_id = agents[0], agents[1]
    d = Directory()
    d.add(i_id.card)
    pool = EphemeralPool(LEVEL)
    if attack == "low-order x25519":
        real = hs.x25519_keygen
        monkeypatch.setattr(hs, "x25519_keygen", lambda: (real()[0], bytes(32)))
    else:
        acquire = pool.acquire
        monkeypatch.setattr(pool, "acquire", lambda: (lambda w, ek: (w, b"\xff" * len(ek)))(*acquire()))
    m1 = Initiator(i_id, r_id.card, pool, Policy(LEVEL, True)).write_msg1()
    monkeypatch.undo()
    with pytest.raises(HandshakeError):
        Responder(r_id, d).read_msg1(m1)


def test_forged_msg2_does_not_erase_a_shared_ephemeral_window(agents):
    # Two initiators share one window (max_uses=2). Garbage sent to the first one must not count as
    # a finished handshake: both genuine replies still complete, and only then is the key erased.
    a, b = agents[:2]
    d = Directory()
    d.add(a.card)
    pool = EphemeralPool(LEVEL, max_uses=2)
    i1, i2 = (Initiator(a, b.card, pool, Policy(LEVEL)) for _ in range(2))
    m1a, m1b = i1.write_msg1(), i2.write_msg1()
    assert i1.wid == i2.wid
    m2a, _ = Responder(b, d).read_msg1(m1a)
    m2b, _ = Responder(b, d).read_msg1(m1b)
    with pytest.raises(HandshakeError):
        i1.read_msg2(b"\0" * 10)
    i1.read_msg2(m2a)
    i2.read_msg2(m2b)
    assert pool.windows == {}


def test_abandoned_handshake_releases_its_window(agents):
    a, b = agents[:2]
    pool = EphemeralPool(LEVEL, max_uses=1)
    ini = Initiator(a, b.card, pool, Policy(LEVEL))
    ini.write_msg1()
    assert len(pool.windows) == 1
    ini.abandon()
    ini.abandon()                                         # idempotent
    assert pool.windows == {}
