from acdht.harvest_mc import max_abs_error, simulate


def test_closed_form_harvest_model_tracks_simulation():
    res = simulate(nodes=400, records=400, years=2, adversary=0.05, seed=3)
    assert res.empirical == sorted(res.empirical)  # harvest only accumulates
    assert max_abs_error(res) < 0.06
