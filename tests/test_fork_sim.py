import pytest

from acdht import Agent, GroupAdmin, GroupError, StorageNode
from acdht.fork_sim import run


def test_gossiped_fork_proof_is_verified_and_deduplicated():
    ga = GroupAdmin(Agent())
    ga.create([])
    a, b = ga.build_epoch(), ga.build_epoch()
    src, dst = StorageNode(), StorageNode()
    for n in (src, dst):
        n.put_policy(ga.policy)
        n.put_epoch(ga.records[0])
    src.put_epoch(a)
    proof = src.put_epoch(b)
    assert dst.put_fork(proof) is True
    assert dst.put_fork(proof) is False
    other = GroupAdmin(Agent())
    with pytest.raises(GroupError):
        StorageNode().put_fork(proof)                 # unknown group
    n = StorageNode()
    n.put_policy(other.policy)
    with pytest.raises(GroupError):
        n.put_fork(proof)                              # proof does not match that policy


def test_fork_is_detected_network_wide_and_quorum_reads_help():
    single = run(replicas=6, members=12, b_fraction=0.5, seed=1, quorum=1)
    quorum = run(replicas=6, members=12, b_fraction=0.5, seed=1, quorum=3)
    for r in (single, quorum):
        assert r.replicas_all_proof is not None and r.members_all_revoked is not None
    assert quorum.accepted_fraction <= single.accepted_fraction
