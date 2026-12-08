"""Regressions for trust-boundary bugs found in the second review pass."""
import os

import pytest

from acdht.group import (SIG_HYBRID, Agent, Card, GroupAdmin, GroupError, GroupView,
                         PolicyRecord, StorageNode)
from acdht import wire


def test_policy_threshold_must_be_between_1_and_n():
    admin = Agent()
    for k in (0, 2):
        with pytest.raises(GroupError, match="threshold"):
            PolicyRecord((admin.card,), k, SIG_HYBRID, os.urandom(16))


def test_decoded_policy_with_bad_threshold_is_rejected():
    good = GroupAdmin(Agent()).policy.to_bytes()
    bad = good[:5] + bytes([0]) + good[6:]                     # threshold byte set to 0
    with pytest.raises(GroupError, match="threshold"):
        wire.decode_policy(bad)


def test_stale_rule_covers_gaps_in_the_epoch_chain():
    ga = GroupAdmin(Agent())
    m = Agent()
    e0 = ga.create([m.card])
    ga._new_epoch()
    e2 = ga._new_epoch()
    node = StorageNode()
    node.put_policy(ga.policy)
    node.put_epoch(e0)
    node.put_epoch(e2)                                         # epoch 1 not (yet) held
    view = GroupView(m, ga.policy)
    view.ingest_epoch(e0)
    with pytest.raises(GroupError, match="superseded"):
        node.put_data(view.seal(b"x"))


def test_storage_node_refuses_epoch_off_the_stored_chain():
    ga = GroupAdmin(Agent())
    e0 = ga.create([Agent().card])
    e1 = ga._new_epoch()
    other = ga.build_epoch()                                   # a validly signed epoch 2...
    node = StorageNode()
    node.put_policy(ga.policy)
    node.put_epoch(e1)                                         # node holds 1 but not 0
    forged0 = e0.__class__(**{**e0.__dict__, "commit": other.commit})
    forged0 = forged0.__class__(**{**forged0.__dict__, "sigs": ga.sign(forged0.digest())})
    with pytest.raises(GroupError, match="chain broken"):
        node.put_epoch(forged0)                                # ...epoch 1 does not link to it


def test_card_without_kem_key_is_a_group_error():
    c = Agent().card
    with pytest.raises(GroupError, match="no key for KEM suite"):
        GroupAdmin(Agent()).create([Card(c.sign_pk, c.dsa_pk, {})])


def _signed_grant(ga, card, first, last, keys):
    from dataclasses import replace
    from acdht.group import GrantRecord, _kem_pk, _wrap
    base = GrantRecord(ga.group_id, card.id, ga.suite, ga.policy.sig_suite, ga.policy.hash,
                       first, last, b"", b"")
    ct, sealed = _wrap(ga.suite, _kem_pk(card, ga.suite), base.header(), keys)
    rec = replace(base, kem_ct=ct, sealed_keys=sealed)
    return replace(rec, sigs=ga.sign(rec.digest()))


def test_grant_with_empty_or_mismatched_range_is_rejected():
    admin, carol = Agent(), Agent()
    ga = GroupAdmin(admin)
    ga.create([])
    ga.migrate(ga.suite)                                   # two epochs: 0 and 1
    view = GroupView(carol, ga.policy)
    for r in ga.records:
        view.ingest_epoch(r)
    k0, k1 = ga.view.keys[0], ga.view.keys[1]
    with pytest.raises(GroupError, match="no epochs"):
        view.ingest_grant(_signed_grant(ga, carol.card, 1, 0, b""))
    with pytest.raises(GroupError, match="key count"):
        view.ingest_grant(_signed_grant(ga, carol.card, 0, 1, k0))
    with pytest.raises(GroupError, match="key count"):
        view.ingest_grant(_signed_grant(ga, carol.card, 0, 0, k0 + k1))
    assert view.keys == {}
    view.ingest_grant(_signed_grant(ga, carol.card, 0, 1, k0 + k1))
    assert view.keys == {0: k0, 1: k1}


def test_grant_for_unknown_epoch_accepts_nothing():
    admin, carol = Agent(), Agent()
    ga = GroupAdmin(admin)
    ga.create([])
    ga.migrate(ga.suite)
    view = GroupView(carol, ga.policy)
    view.ingest_epoch(ga.records[0])                       # epoch 1 not fetched yet
    keys = ga.view.keys[0] + ga.view.keys[1]
    with pytest.raises(GroupError, match="fetch epoch record 1"):
        view.ingest_grant(_signed_grant(ga, carol.card, 0, 1, keys))
    assert view.keys == {}


def test_seal_never_falls_back_to_an_older_epoch():
    # Epoch 1 removes bob. If alice learns that epoch 1 is forked, she must not seal under
    # epoch 0, whose key bob still holds; bob, removed in epoch 1, must not seal under epoch 0 either.
    admin, alice, bob = Agent(), Agent(), Agent()
    ga = GroupAdmin(admin)
    e0 = ga.create([alice.card, bob.card])
    views = {}
    for a in (alice, bob):
        views[a] = GroupView(a, ga.policy)
        views[a].ingest_epoch(e0)
    a1 = ga.remove(bob.card.id)
    ga.records.pop()
    b1 = ga.build_epoch()                                  # a conflicting record for slot 1
    views[alice].ingest_epoch(a1)
    views[alice].ingest_epoch(b1)
    assert 1 in views[alice].forked and views[alice].current == 0
    with pytest.raises(GroupError, match="forked"):
        views[alice].seal(b"x")
    views[bob].ingest_epoch(a1)
    with pytest.raises(GroupError, match="no key for the newest epoch 1"):
        views[bob].seal(b"x")
    old = GroupView(alice, ga.policy)
    old.ingest_epoch(e0)
    assert views[bob].open(old.seal(b"history")) == b"history"   # reading old epochs still works
