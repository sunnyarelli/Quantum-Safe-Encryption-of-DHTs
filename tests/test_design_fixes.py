"""Attacks found in design review, and the countermeasures that close them."""
import copy

import pytest

from acdht.group import (AdminSigner, Agent, GroupAdmin, GroupError, GroupView, QuorumIncomplete,
                         StorageNode, proposer_for)


def group(n_members=3, **kw):
    admin = Agent()
    members = [Agent() for _ in range(n_members)]
    ga = GroupAdmin(admin, **kw)
    e0 = ga.create([m.card for m in members])
    return ga, members, e0


# 1. Stale epoch -----------------------------------------------------------------------------

def test_stale_epoch_record_refused_after_removal():
    ga, (alice, bob, mallory), e0 = group()
    node = StorageNode()
    node.put_policy(ga.policy)
    node.put_epoch(e0)
    alice_view = GroupView(alice, ga.policy)
    alice_view.ingest_epoch(e0)
    mallory_view = GroupView(mallory, ga.policy)
    mallory_view.ingest_epoch(e0)

    e1 = ga.remove(mallory.id)                 # Alice is never shown e1 (withheld)
    node.put_epoch(e1)
    stale = alice_view.seal(b"after removal")
    assert stale.epoch == 0
    assert mallory_view.open(stale) == b"after removal"      # the attack, if the record were stored
    with pytest.raises(GroupError, match="superseded"):
        node.put_data(stale)                                   # ...but honest replicas refuse it

    alice_view.ingest_epoch(e1)                                # Alice fetches e1 and seals again
    fresh = alice_view.seal(b"after removal")
    node.put_data(fresh)
    with pytest.raises(GroupError):
        mallory_view.open(fresh)


def test_freshness_quorum_read_before_sealing():
    ga, (alice, bob, mallory), e0 = group()
    alice_view = GroupView(alice, ga.policy)
    alice_view.ingest_epoch(e0)
    e1 = ga.remove(mallory.id)
    # q = 3 replicas of slot (G, 1): one withholds e1, two honest ones return it
    assert alice_view.refresh([None, e1, e1]) is False
    assert alice_view.current == 1
    assert alice_view.seal(b"x").epoch == 1
    assert alice_view.refresh([None, None, None]) is True      # nothing newer than epoch 1


# 2. Membership privacy ----------------------------------------------------------------------

def test_anonymous_wraps_hide_member_ids_and_still_work():
    ga, members, e0 = group(5, anonymous=True)
    ids = {m.id for m in members} | {ga.admins[0].id}
    assert not ids & {w.member_id for w in e0.wraps}
    for m in members:
        v = GroupView(m, ga.policy, anonymous=True)
        v.ingest_epoch(e0)
        assert 0 in v.keys
    outsider = GroupView(Agent(), ga.policy, anonymous=True)
    outsider.ingest_epoch(e0)
    assert 0 not in outsider.keys
    e1 = ga.build_epoch()
    assert {w.member_id for w in e0.wraps}.isdisjoint(w.member_id for w in e1.wraps)  # unlinkable


def test_anonymous_mode_still_detects_a_selectively_wrong_key():
    admin, victim, other = Agent(), Agent(), Agent()
    ga = GroupAdmin(admin, anonymous=True)
    ga.members = {c.id: c for c in (admin.card, victim.card, other.card)}
    key = b"\x02" * 32
    bad = ga.build_epoch(key=key, wrap_key=lambda mid: b"\x01" * 32 if mid == victim.id else key)
    with pytest.raises(GroupError, match="commitment"):
        GroupView(victim, ga.policy, anonymous=True).ingest_epoch(bad)
    honest = GroupView(other, ga.policy, anonymous=True)
    honest.ingest_epoch(bad)
    assert honest.keys[0] == key


# 3. Post-compromise security ----------------------------------------------------------------

def test_kem_rotation_locks_out_a_copied_keystore():
    ga, (alice, bob, carol), e0 = group()
    stolen = copy.deepcopy(alice)               # attacker copies Alice's keystore
    card = alice.rotate_kem()
    e1 = ga.update_card(card)

    alice_view = GroupView(alice, ga.policy)
    alice_view.ingest_epoch(e0)                 # old epochs still readable with the retired key
    alice_view.ingest_epoch(e1)
    assert {0, 1} <= set(alice_view.keys)

    thief = GroupView(stolen, ga.policy)
    thief.ingest_epoch(e0)
    with pytest.raises(GroupError, match="unwrap"):
        thief.ingest_epoch(e1)
    assert 0 in thief.keys and 1 not in thief.keys
    assert Agent(alice.seed).kem(2).pk != card.kem_pks[2]      # not re-derivable from the seed


# 6. Designated proposer and co-signing --------------------------------------------------------

def admins_and_signers(n=3, k=2):
    admins = [Agent() for _ in range(n)]
    ga = GroupAdmin(admins, threshold=k)
    e0 = ga.create([Agent().card])
    signers = [AdminSigner(a, i, ga.policy) for i, a in enumerate(admins)]
    for s in signers:
        s.learn(e0)
    return ga, admins, signers


def proposal(ga, admins, by):
    rec = ga.propose_epoch()
    return rec.__class__(**{**rec.__dict__, "sigs": ((by, admins[by].sign(ga.policy.sig_suite, rec.digest())),)})


def test_honest_concurrent_proposals_cannot_fork():
    ga, admins, signers = admins_and_signers()
    lead = proposer_for(ga.policy, 1)
    other = (lead + 1) % 3
    a, b = proposal(ga, admins, lead), proposal(ga, admins, other)
    for s in signers:
        if s.index != lead:
            s.cosign(a)                                        # leader's proposal: co-signed
        with pytest.raises(GroupError):
            s.cosign(b)                                        # non-leader's: refused by everyone


def test_signer_refuses_second_digest_for_same_slot():
    ga, admins, signers = admins_and_signers()
    lead = proposer_for(ga.policy, 1)
    a, b = proposal(ga, admins, lead), proposal(ga, admins, lead)   # equivocating leader
    honest = signers[(lead + 1) % 3]
    honest.cosign(a)
    with pytest.raises(GroupError, match="already signed"):
        honest.cosign(b)


def test_equivocation_needs_colluders_and_names_them():
    ga, admins, signers = admins_and_signers()
    lead = proposer_for(ga.policy, 1)
    colluder = (lead + 1) % 3
    a, b = proposal(ga, admins, lead), proposal(ga, admins, lead)
    sig_a = signers[colluder].cosign(a)
    bad = admins[colluder].sign(ga.policy.sig_suite, b.digest())    # colluder ignores its own rule
    rec_a = a.__class__(**{**a.__dict__, "sigs": a.sigs + (sig_a,)})
    rec_b = b.__class__(**{**b.__dict__, "sigs": b.sigs + ((colluder, bad),)})
    node = StorageNode()
    node.put_policy(ga.policy)
    node.put_epoch(ga.records[0])
    node.put_epoch(rec_a)
    proof = node.put_epoch(rec_b)
    assert proof.verify(ga.policy) == frozenset({lead, colluder})


# 5. Strict quorum read ----------------------------------------------------------------------

def forked_epoch(ga):
    """Two validly signed, different records for epoch 1 (an equivocating administrator)."""
    return ga.build_epoch(), ga.build_epoch()


def test_quorum_accepts_only_when_all_q_replicas_agree():
    ga, (alice, *_), e0 = group()
    view = GroupView(alice, ga.policy)
    assert view.ingest_quorum([e0, e0, e0], q=3) is None
    assert view.current == 0


def test_quorum_withholding_replica_only_delays_acceptance():
    ga, (alice, *_), e0 = group()
    view = GroupView(alice, ga.policy)
    with pytest.raises(QuorumIncomplete):
        view.ingest_quorum([e0, None, None], q=3)
    assert view.current == -1                                  # nothing accepted yet
    view.ingest_quorum([e0, e0, e0], q=3)                      # retry
    assert view.current == 0


def test_quorum_garbled_reply_does_not_count():
    ga, (alice, *_), e0 = group()
    view = GroupView(alice, ga.policy)
    bad = e0.__class__(**{**e0.__dict__, "sigs": ((0, bytes(len(e0.sigs[0][1]))),)})
    with pytest.raises(QuorumIncomplete):
        view.ingest_quorum([e0, e0, bad], q=3)
    assert view.current == -1


def test_quorum_split_view_yields_fork_proof_and_refuses_key():
    ga, (alice, *_), e0 = group()
    view = GroupView(alice, ga.policy)
    view.ingest_epoch(e0)
    a, b = forked_epoch(ga)
    proof = view.ingest_quorum([a, a, b], q=3)
    assert proof is not None and proof.verify(ga.policy) == frozenset({0})
    assert 1 in view.forked and view.current == 0              # the forked key is never used


def test_quorum_detects_fork_against_a_record_already_held():
    ga, (alice, *_), e0 = group()
    view = GroupView(alice, ga.policy)
    view.ingest_epoch(e0)
    a, b = forked_epoch(ga)
    view.ingest_epoch(a)                                       # accepted earlier from one replica
    assert view.current == 1
    view.ingest_quorum([b, a, a], q=3)
    assert 1 in view.forked and view.current == 0


# 6. Review regressions ------------------------------------------------------------------------

def test_anonymous_group_admin_holds_keys_and_grants_history():
    ga, members, e0 = group(2, anonymous=True)
    assert ga.view.current == 0                                # admin finds its own anonymous wrap
    joiner = Agent()
    grant = ga.add(joiner.card, history=True)
    view = GroupView(joiner, ga.policy, anonymous=True)
    view.ingest_epoch(e0)
    view.ingest_grant(grant)
    assert view.current == 0


def test_refresh_ignores_a_forged_reply_but_does_not_report_fresh():
    ga, (alice, *_), e0 = group()
    view = GroupView(alice, ga.policy)
    view.ingest_epoch(e0)
    e1 = ga.build_epoch()
    forged = e1.__class__(**{**e1.__dict__, "sigs": ((0, bytes(len(e1.sigs[0][1]))),)})
    assert view.refresh([None, None, forged]) is False         # no exception: one replica cannot block
    assert view.current == 0                                   # and the forged record is not used


def test_remove_non_member_is_a_group_error():
    ga, _, _ = group()
    with pytest.raises(GroupError, match="not a member"):
        ga.remove(b"\0" * 32)


def test_storage_node_refuses_malformed_data_records():
    from acdht.group import DataRecord
    ga, (alice, *_), e0 = group()
    node = StorageNode()
    node.put_policy(ga.policy)
    node.put_epoch(e0)
    with pytest.raises(GroupError, match="malformed"):
        node.put_data(DataRecord(ga.group_id, 0, b"", b""))
    view = GroupView(alice, ga.policy)
    view.ingest_epoch(e0)
    node.put_data(view.seal(b"ok"))                            # a well-formed record is still stored
