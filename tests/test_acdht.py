import os
from dataclasses import replace

import pytest
from kyber_py.ml_kem import ML_KEM_768

from acdht import (
    SIG_CLASSIC, SIG_HYBRID, SUITE_CLASSIC, SUITE_HYBRID, Agent, GroupAdmin, GroupError, GroupView,
    StorageNode, decap, derive_keypair, encap,
)
from acdht import group as g
from acdht.sim import Scenario


# ---------------------------------------------------------------- suite

@pytest.mark.parametrize("suite", [SUITE_CLASSIC, SUITE_HYBRID])
def test_suite_roundtrip_and_determinism(suite):
    seed = os.urandom(32)
    kp = derive_keypair(suite, seed)
    assert derive_keypair(suite, seed) == kp
    ss, ct = encap(suite, kp.pk)
    assert decap(kp, ct) == ss
    assert decap(derive_keypair(suite, os.urandom(32)), ct) != ss


def test_suite_rejects_wrong_lengths():
    kp = derive_keypair(SUITE_HYBRID, os.urandom(32))
    with pytest.raises(ValueError):
        encap(SUITE_CLASSIC, kp.pk)
    with pytest.raises(ValueError):
        decap(kp, b"\0" * 32)


def test_native_mlkem_matches_independent_implementation():
    """Same FIPS 203 seed -> same keys; ciphertexts interoperate both ways."""
    for _ in range(5):
        kp = derive_keypair(SUITE_HYBRID, os.urandom(32))
        ek, dk = ML_KEM_768.key_derive(kp.mlkem_seed)
        assert kp.pk[:1184] == ek
        ss, ct = ML_KEM_768.encaps(ek)
        from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
        assert MLKEM768PrivateKey.from_seed_bytes(kp.mlkem_seed).decapsulate(ct) == ss


# ---------------------------------------------------------------- group basics

@pytest.fixture
def group():
    admin, alice, bob = Agent(), Agent(), Agent()
    ga = GroupAdmin(admin)
    e0 = ga.create([alice.card, bob.card])
    views = {}
    for a in (alice, bob):
        v = GroupView(a, ga.policy)
        v.ingest_epoch(e0)
        views[a] = v
    return ga, admin, alice, bob, views


def test_members_share_records(group):
    ga, _, alice, bob, views = group
    rec = views[alice].seal(b"shared state")
    assert views[bob].open(rec) == b"shared state"
    assert ga.view.open(rec) == b"shared state"
    assert len(rec.to_bytes()) == len(b"shared state") + g.DATA_OVERHEAD


def test_outsider_cannot_read(group):
    ga, _, alice, _, views = group
    outsider = GroupView(Agent(), ga.policy)
    outsider.ingest_epoch(ga.records[0])
    with pytest.raises(GroupError):
        outsider.open(views[alice].seal(b"x"))


def test_join_with_and_without_history(group):
    ga, _, alice, _, views = group
    old = views[alice].seal(b"before join")
    for history in (True, False):
        carol = Agent()
        out = ga.add(carol.card, history=history)
        v = GroupView(carol, ga.policy)
        for e in ga.records:
            v.ingest_epoch(e)
        if history:
            v.ingest_grant(out)
            assert v.open(old) == b"before join"
        else:
            views[alice].ingest_epoch(out)
            with pytest.raises(GroupError):
                v.open(old)
        assert views[alice].open(v.seal(b"hi")) == b"hi"


def test_removal_rotates_forward_only(group):
    ga, _, alice, bob, views = group
    old = views[alice].seal(b"old")
    e1 = ga.remove(bob.id)
    for v in views.values():
        v.ingest_epoch(e1)
    new = views[alice].seal(b"new")
    assert new.epoch == 1
    with pytest.raises(GroupError):
        views[bob].open(new)
    assert views[bob].open(old) == b"old"


def test_inconsistent_keys_from_admin_are_detected(group):
    ga, _, alice, bob, _ = group
    key, other = os.urandom(32), os.urandom(32)
    rec = ga.build_epoch(key=key, wrap_key=lambda mid: other if mid == bob.id else key)
    va, vb = GroupView(alice, ga.policy), GroupView(bob, ga.policy)
    for v in (va, vb):
        v.ingest_epoch(ga.records[0])
    va.ingest_epoch(rec)
    with pytest.raises(GroupError, match="commitment"):
        vb.ingest_epoch(rec)


def test_forged_and_reordered_epochs_rejected(group):
    ga, _, alice, _, views = group
    rec = ga.records[0]
    with pytest.raises(GroupError, match="signature"):
        views[alice].ingest_epoch(replace(rec, sigs=((0, bytes(g.SIG_LEN[SIG_HYBRID])),)))
    bad = replace(rec, epoch=1, prev=os.urandom(32), wraps=())
    bad = replace(bad, sigs=ga.sign(bad.digest()))
    with pytest.raises(GroupError, match="chain"):
        views[alice].ingest_epoch(bad)


def test_migration_from_classic_to_hybrid():
    admin, alice = Agent(), Agent()
    ga = GroupAdmin(admin, suite=SUITE_CLASSIC, sig_suite=SIG_CLASSIC)
    v = GroupView(alice, ga.policy)
    v.ingest_epoch(ga.create([alice.card]))
    legacy = v.seal(b"legacy")
    e1 = ga.migrate(SUITE_HYBRID)
    v.ingest_epoch(e1)
    assert e1.suite == SUITE_HYBRID and v.seal(b"pq").epoch == 1
    assert v.open(legacy) == b"legacy"


# ---------------------------------------------------------------- signatures and policy

def test_hybrid_signature_requires_both_components(group):
    ga, _, alice, _, _ = group
    rec = ga.records[0]
    (i, sig), = rec.sigs
    for broken in (bytes(64) + sig[64:], sig[:64] + bytes(len(sig) - 64)):
        with pytest.raises(GroupError, match="signature"):
            GroupView(alice, ga.policy).ingest_epoch(replace(rec, sigs=((i, broken),)))


def test_signature_suite_downgrade_rejected(group):
    ga, admin, alice, _, _ = group
    rec = ga.records[0]
    down = replace(rec, sig_suite=SIG_CLASSIC)
    down = replace(down, sigs=((0, admin.sign(SIG_CLASSIC, down.digest())),))
    with pytest.raises(GroupError, match="suite"):
        GroupView(alice, ga.policy).ingest_epoch(down)


def test_threshold_admins():
    admins = [Agent() for _ in range(3)]
    alice = Agent()
    ga = GroupAdmin(admins, threshold=2)
    e0 = ga.create([alice.card])
    v = GroupView(alice, ga.policy)
    v.ingest_epoch(e0)                                   # signed by admins 0 and 1
    lone = replace(e0, sigs=e0.sigs[:1])
    with pytest.raises(GroupError, match="2 required"):
        GroupView(alice, ga.policy).ingest_epoch(lone)
    dup = replace(e0, sigs=(e0.sigs[0], e0.sigs[0]))     # same admin twice does not count
    with pytest.raises(GroupError, match="2 required"):
        GroupView(alice, ga.policy).ingest_epoch(dup)


def test_group_id_binds_policy(group):
    ga, *_ = group
    other = GroupAdmin(Agent())
    rec = replace(ga.records[0], policy_hash=other.policy.hash)
    with pytest.raises(GroupError, match="policy"):
        GroupView(Agent(), ga.policy).ingest_epoch(rec)
    assert ga.policy.group_id != other.policy.group_id


# ---------------------------------------------------------------- storage nodes and forks

def test_storage_node_validates_without_keys(group):
    ga, _, alice, _, views = group
    node = StorageNode()
    node.put_policy(ga.policy)
    assert node.put_epoch(ga.records[0]) is None
    assert node.put_epoch(ga.records[0]) is None          # replica re-put is idempotent
    node.put_data(views[alice].seal(b"x"))
    with pytest.raises(GroupError, match="unknown epoch"):
        node.put_data(replace(views[alice].seal(b"x"), epoch=7))
    intruder = GroupAdmin(Agent())
    forged = replace(ga.records[0], sigs=intruder.sign(ga.records[0].digest()))
    with pytest.raises(GroupError):
        node.put_epoch(forged)


def test_fork_detected_by_storage_and_members(group):
    ga, admin, alice, bob, views = group
    a = ga.build_epoch()
    b = ga.build_epoch()                                  # same slot, different content
    node = StorageNode()
    node.put_policy(ga.policy)
    node.put_epoch(ga.records[0])
    assert node.put_epoch(a) is None
    proof = node.put_epoch(b)
    assert proof is not None
    assert len(proof.to_bytes()) < 2 * 4000                # compact and transferable
    # Any member can verify the proof with the policy alone and learns the culprits.
    views[alice].ingest_epoch(a)
    assert views[alice].ingest_fork(proof) == frozenset({0})
    with pytest.raises(GroupError, match="forked"):
        views[alice].open(g.DataRecord(ga.group_id, 1, os.urandom(16), b"\0" * 32))
    # A member that sees both records directly derives the same proof.
    vb = views[bob]
    vb.ingest_epoch(a)
    assert vb.ingest_epoch(b) is not None and 1 in vb.forked
    with pytest.raises(GroupError, match="forked"):
        node.put_data(g.DataRecord(ga.group_id, 1, os.urandom(16), bytes(32)))


def test_fork_culprits_follow_quorum_intersection():
    # n=3, k=2 (> n/2): disjoint quorums are impossible, so some admin must sign both.
    ga = GroupAdmin([Agent() for _ in range(3)], threshold=2)
    ga.create([])
    a, b = ga.build_epoch(signers=[0, 1]), ga.build_epoch(signers=[1, 2])
    assert g.ForkProof.of(a, b).verify(ga.policy) == frozenset({1})
    # n=4, k=2 (<= n/2): two honest disjoint quorums can fork; the proof names no one.
    ga4 = GroupAdmin([Agent() for _ in range(4)], threshold=2)
    ga4.create([])
    a, b = ga4.build_epoch(signers=[0, 1]), ga4.build_epoch(signers=[2, 3])
    assert g.ForkProof.of(a, b).verify(ga4.policy) == frozenset()


def test_fork_proof_rejects_non_forks(group):
    ga, *_ = group
    a = ga.build_epoch()
    with pytest.raises(GroupError, match="identical"):
        g.ForkProof.of(a, a).verify(ga.policy)


def test_two_grants_are_not_a_fork(group):
    # Two honest grants for one joiner share type tag, group and the joiner id's first bytes;
    # dressed up as a fork proof they must not name the administrators who signed them.
    ga, *_ = group
    card = Agent().card
    x, y = ga.add(card), ga.add(card)
    dx, dy = x.digest(), y.digest()
    proof = g.ForkProof(dx[:-32], dx[-32:], x.sigs, dy[:-32], dy[-32:], y.sigs)
    with pytest.raises(GroupError, match="not epoch records"):
        proof.verify(ga.policy)


# ---------------------------------------------------------------- sizes

def test_size_formulas_match_records(group):
    ga, *_ = group
    assert len(ga.records[0].to_bytes()) == g.epoch_record_size(3, SUITE_HYBRID)
    grant = ga.add(Agent().card)
    assert len(grant.to_bytes()) == g.grant_record_size(1, SUITE_HYBRID)
    ga2 = GroupAdmin([Agent(), Agent()], threshold=2)
    assert len(ga2.create([]).to_bytes()) == g.epoch_record_size(2, SUITE_HYBRID, SIG_HYBRID, 2)


def test_epoch_scheme_beats_per_record_pq():
    s = Scenario(readers=20, records=10_000)
    assert s.pq_epoch() < s.pq_per_record() / 10
    assert s.pq_epoch() < s.classic_per_record()
    assert s.classic_epoch() < s.pq_epoch()           # fair baseline: PQ does cost something
    assert s.pq_premium() < 0.05                      # ...but under 5 % at 20 readers
