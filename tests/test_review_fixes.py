"""Regressions for trust-boundary bugs found in the second review pass."""
import os

import pytest

from acdht.group import (SIG_HYBRID, Agent, Card, DataRecord, GroupAdmin, GroupError, GroupView,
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
