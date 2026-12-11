from acdht.harvest_mc import max_abs_error, simulate


def test_closed_form_harvest_model_tracks_simulation():
    res = simulate(nodes=400, records=400, years=2, adversary=0.05, seed=3)
    assert res.empirical == sorted(res.empirical)  # harvest only accumulates
    assert max_abs_error(res) < 0.06


def test_duplicate_node_ids_are_redrawn():
    # seed 355 draws a repeated id among the first nodes; it used to raise KeyError during churn.
    r = simulate(records=200, years=3, seed=355)
    assert len(r.months) == 37
