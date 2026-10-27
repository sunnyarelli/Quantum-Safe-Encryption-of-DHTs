# Symbolic protocol model (ProVerif)

`acdht.pv` models group-epoch sealing with a hybrid KEM whose classical component is broken
(the attacker holds every X25519 secret key), one honest and one corrupted administrator, two members
and storage nodes. It checks three properties:

1. secrecy of a data-record payload;
2. key consistency: members accepting keys for the same epoch header accept the same key;
3. fork accountability: a storage node blames only corrupted administrators.

`acdht-sanity.pv` breaks both KEM components; ProVerif must then report an attack on property 1,
which shows the secrecy result depends on the post-quantum component. `acdht-sanity2.pv` lets the
honest administrator sign two records for one epoch slot; ProVerif must then report an attack on
property 3, which shows the one-digest-per-slot rule is essential.

Results (ProVerif 2.05): see `bench/proverif.md` — all three properties hold for `acdht.pv`, and
each sanity variant fails exactly the property it targets.

Run with ProVerif 2.05 (https://bblanche.gitlabpages.inria.fr/proverif/):

    proverif acdht.pv          # expected: 3 x "is true"
    proverif acdht-sanity.pv   # expected: query 1 "is false", queries 2 and 3 "is true"
    proverif acdht-sanity2.pv  # expected: query 3 "is false", queries 1 and 2 "is true"

Scope: symbolic (Dolev–Yao) model; hashes are free constructors, so collision resistance is assumed,
and the one-digest-per-slot rule is modelled by a fresh slot per honest signing session.
