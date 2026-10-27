import pytest

from acdht.group import Agent, GroupAdmin, GroupError, GroupView, SIG_CLASSIC, SIG_HYBRID, StorageNode
from acdht.suite import SUITE_CLASSIC, SUITE_HYBRID
from acdht.wire import decode_epoch, decode_fork, decode_policy


@pytest.mark.parametrize("suite,sig", [(SUITE_HYBRID, SIG_HYBRID), (SUITE_CLASSIC, SIG_CLASSIC)])
def test_round_trip_and_still_valid(suite, sig):
    admins = [Agent(), Agent(), Agent()]
    member = Agent()
    ga = GroupAdmin(admins, suite=suite, sig_suite=sig, threshold=2)
    e0 = ga.create([member.card])
    policy = decode_policy(ga.policy.to_bytes())
    assert policy == ga.policy and policy.group_id == ga.group_id
    rec = decode_epoch(e0.to_bytes(), len(e0.wraps))
    assert rec == e0
    view = GroupView(member, policy)
    view.ingest_epoch(rec)
    assert 0 in view.keys

    a, b = ga.build_epoch(), ga.build_epoch(signers=[1, 2])
    node = StorageNode()
    node.put_policy(policy)
    node.put_epoch(e0)
    node.put_epoch(a)
    proof = node.put_epoch(b)
    back = decode_fork(proof.to_bytes())
    assert back == proof and back.verify(policy) == frozenset({1})


def test_rejects_truncated_and_padded():
    ga = GroupAdmin(Agent())
    e0 = ga.create([Agent().card])
    raw = e0.to_bytes()
    with pytest.raises(GroupError):
        decode_epoch(raw[:-1], len(e0.wraps))
    with pytest.raises(GroupError):
        decode_epoch(raw + b"\0", len(e0.wraps))
    with pytest.raises(GroupError):
        decode_epoch(raw, len(e0.wraps) + 1)
