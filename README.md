# Quantum-Safe State Encryption for Agent-Centric DHT Networks

Agent-centric peer-to-peer networks replicate every published record to the
peers nearest its DHT address and can never recall it. Group-shared state sealed with
X25519 is therefore harvestable by anyone who runs a node, and decryptable once a
quantum computer exists. This project provides:

| Package | What it does |
|---|---|
| `acdht/` | **Group-epoch sealing** on native ML-KEM-768 / ML-DSA-65. Hybrid X25519+ML-KEM suite with keys derived from the agent seed (cross-checked against an independent FIPS 203 implementation); self-certifying group policy (k-of-n admins); one hash-chained epoch record per membership change with hybrid Ed25519+ML-DSA signatures; per-record keys *derived*, not stored (fixed 56 B overhead); replicated key commitments that catch inconsistent keys; storage-node validation with compact **fork proofs**; history grants sized by epochs, not records; classical→hybrid migration; harvest-exposure planner (`exposure.py`) validated by Monte Carlo (`harvest_mc.py`); storage simulator (`sim.py`). |
| `pqaudit/` | Static analyser for Cargo projects that **silently fall back to classical key exchange** (iroh/rustls provider precedence under additive feature unification). Rules PQ001–PQ004 (PQ000 flags a Cargo.toml it could not read; a wrong path is an error, not a clean audit); `--resolve` confirms against `cargo metadata`; `--json` or `--sarif` (GitHub code scanning); exits 1 on high findings for CI, or set the threshold with `--fail-on`; `--write-baseline`/`--baseline` accept today's findings so CI fails only on new ones; `# pqaudit: ignore PQ00x` accepts one in place; `--markdown` for PR comments; findings point at the dependency's line. |
| `amx/` | Supporting component: 1-RTT hybrid KEM-authenticated handshake for agent links, plus state capsules. |

**Paper:** S. G. Arelli, *Harvest Now, Decrypt Later in Agent-Centric DHTs: Quantum-Safe State Encryption at Near-Classical Cost*, preprint, Zenodo, 2026. [doi:10.5281/zenodo.24756097](https://doi.org/10.5281/zenodo.24756097)

## Results

**Ecosystem:** of 178 iroh-based crates on crates.io whose transport policy is determinable,
**98.3 % negotiate classical key exchange only** (`study/ecosystem.py`, aggregates in `bench/ecosystem.md`).

**Fair cost of quantum safety:** compared with the best *classical* epoch design, PQ group epochs cost
+2.7 % storage at 20 readers and +10.7 % at 100 (+48.5 % at 500).

**Fork detection** (`python -m acdht.fork_sim --large`, real signed records, 100 members, 100 runs per row):
proofs reach every replica within 3.4 gossip rounds on average for up to 20 replicas (2.0–4.2 at 50).
**Testbed** (`python -m testbed.sweep`, one OS process per node and member, TCP, injected delay/loss/churn):
strict quorum reads (q = 3) cut acceptance of an equivocated key from 56 % to 24 % on a lossy network (20 runs per row).
The first, lenient rule (`python -m testbed.sweep --lenient`, `bench/testbed-lenient.md`) accepted more
often with q = 3 than with q = 1 under harsh conditions (74 % against 58 %).

**Design review** (`tests/test_design_fixes.py`, `bench/design-fixes.md`): freshness check before sealing
and a storage-node stale-epoch rule; optional anonymous wraps; member KEM key rotation for
post-compromise security; designated-proposer co-signing; a two-level cost model for large groups.

Network-wide storage, 10,000 × 1 KiB records, replication 5 (`python -m acdht.sim`):

| Readers | Classical per-record (HNDL-exposed) | PQ per-record | **Group epochs** |
|---|---|---|---|
| 20 | 165 MB | 1,253 MB | **55.6 MB** |
| 100 | 613 MB | 6,053 MB | **60.4 MB** |
| 500 | 2,853 MB | 30,053 MB | **84.4 MB** |

(Group epochs include post-quantum signatures on key distribution.) Native costs: seal/open a
1 KiB record in about 9–14 µs; a 1,000-member epoch is created in 0.2 s and validated by a storage node in 11 ms.

Migration (synthetic 200-epoch legacy corpus): with a 10 % re-encryption budget, exposure-ordered
planning removes **37.9 %** of modelled harvest exposure, against 11.5 % / 7.0 % / 8.4 % for
oldest-first / largest-first / random, and it stays ahead of every naive ordering in all 270 settings of
`bench/planner_sensitivity.py` (2.1–92.5 points). The planner optimises the *modelled* exposure; the
simulation validates the harvest part of the model, which tracks it to within 3.1 percentage points.

Reproduce everything: `python reproduce.py` (pinned versions in `requirements-lock.txt`).

## Layout

```
acdht/  pqaudit/  amx/      code
tests/                      86 tests (pytest + hypothesis property tests)
bench/                      benchmarks and generated results (*.md)
testbed/                    multi-process fork-detection testbed (TCP, delay/loss/churn)
transport-probe/            Rust probe + decoder: negotiated TLS group observed on the wire
study/                      crates.io ecosystem study (per-crate results kept private)
bench-rs/                   Rust (aws-lc-rs) re-implementation of the core operations, for timing
proverif/                   symbolic protocol model (ProVerif): secrecy, consistency, accountability
```

## Run

From the repository root:

```sh
python -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
python -m acdht.sim
python -m pqaudit path/to/cargo/workspace
python -m pqaudit path/to/cargo/workspace --sarif --fail-on never > pqaudit.sarif
```

In GitHub Actions, upload the SARIF file with `github/codeql-action/upload-sarif` and the
findings appear under the repository's Security tab and as annotations on pull requests.
To adopt pqaudit in a project that already has findings, record them once with
`--write-baseline pqaudit-baseline.json`, commit that file, and run CI with
`--baseline pqaudit-baseline.json`: only new findings are reported, and entries that have
since been fixed are listed so the baseline can shrink.
A single finding can instead be accepted where it is declared, with a comment in that
Cargo.toml such as `# pqaudit: ignore PQ002` (list the rule ids; PQ002 also covers PQ002R).
Findings carry the line of the dependency entry, which SARIF viewers use for inline
annotations, and `--markdown` prints a report for a pull request comment or
`$GITHUB_STEP_SUMMARY`.
`--list-rules` prints the rules and their severities. `--select PQ001,PQ002` or
`--ignore PQ004` restricts a run to some rules, and `--exclude vendor --exclude "examples/*"`
skips manifests below matching directories (by name at any depth, or by path from the root).
`--github` prints GitHub Actions annotations (`::error file=...,line=...::`), which show up on
the pull request without a SARIF upload; `--output FILE` writes any report to a file instead of
standard output; and `--explain PQ001` describes one rule: what it means, why it matters and
how to fix it.

## Caveats

Research prototype; not independently audited. Python cannot reliably zeroise memory. Agent
identities and record authorship still use Ed25519 (epoch and grant records use hybrid signatures).

## Citing

If you use this code, please cite the preprint (see also [`CITATION.cff`](CITATION.cff)):

> S. G. Arelli, "Harvest Now, Decrypt Later in Agent-Centric DHTs: Quantum-Safe State Encryption
> at Near-Classical Cost," preprint, Zenodo, 2026, doi: [10.5281/zenodo.24756097](https://doi.org/10.5281/zenodo.24756097).

## Licence

Proprietary, all rights reserved (see `LICENSE`), except `pqaudit/` and `transport-probe/`, which are under the Apache License 2.0.
