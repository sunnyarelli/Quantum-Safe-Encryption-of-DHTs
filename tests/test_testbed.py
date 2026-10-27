from acdht.group import Agent, GroupAdmin, StorageNode
from testbed.testbed import decode_state, encode_state


def test_state_framing_round_trip():
    ga = GroupAdmin(Agent())
    e0 = ga.create([Agent().card, Agent().card])
    a, b = ga.build_epoch(), ga.build_epoch()
    node = StorageNode()
    node.put_policy(ga.policy)
    node.put_epoch(e0)
    node.put_epoch(a)
    proof = node.put_epoch(b)
    assert decode_state(encode_state(a, proof)) == (a, proof)
    assert decode_state(encode_state(None, None)) == (None, None)
    assert decode_state(encode_state(a, None)) == (a, None)
