"""Property-based tests: random membership histories must preserve the access invariants.

Invariant: a member can open a record iff it held the record's epoch key, i.e. it was a member
of that epoch or later received a history grant covering it. Removed or non-history joiners
can never open records from epochs they were not entitled to.
"""
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from acdht import Agent, EpochRecord, GroupAdmin, GroupError, GroupView, SIG_CLASSIC

OPS = st.lists(st.tuples(st.sampled_from(["add_hist", "add_fwd", "remove", "post"]),
                         st.integers(0, 50)), min_size=1, max_size=12)


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(OPS)
def test_random_histories_respect_access(ops):
    admin = Agent()
    ga = GroupAdmin(admin, sig_suite=SIG_CLASSIC)
    pool = [Agent() for _ in range(6)]
    ga.create([pool[0].card])
    entitled = {pool[0].id: {0}}           # member id -> epochs it should be able to read
    history_access = {}                    # member id -> grant record
    posts = []                             # (epoch, record)

    for op, n in ops:
        agent = pool[n % len(pool)]
        current = len(ga.records) - 1
        if op == "post":
            posts.append((current, ga.view.seal(b"p%d" % len(posts))))
        elif op.startswith("add") and agent.id not in ga.members:
            out = ga.add(agent.card, history=(op == "add_hist"))
            if isinstance(out, EpochRecord):
                for mid in ga.members:
                    entitled.setdefault(mid, set()).add(len(ga.records) - 1)
            else:
                history_access[agent.id] = out
                entitled[agent.id] = set(range(current + 1))
        elif op == "remove" and agent.id in ga.members and agent is not admin:
            ga.remove(agent.id)
            for mid in ga.members:
                entitled.setdefault(mid, set()).add(len(ga.records) - 1)

    for agent in pool:
        v = GroupView(agent, ga.policy)
        for rec in ga.records:
            v.ingest_epoch(rec)
        if agent.id in history_access:
            v.ingest_grant(history_access[agent.id])
        allowed = entitled.get(agent.id, set())
        for epoch, rec in posts:
            if epoch in allowed:
                assert v.open(rec).startswith(b"p")
            else:
                try:
                    v.open(rec)
                except GroupError:
                    continue
                raise AssertionError(f"member opened epoch {epoch} without entitlement")
