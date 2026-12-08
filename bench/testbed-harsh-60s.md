<!-- 20 runs per row, 60 s per run, 30 members, gossip every 1 s, members poll every 3 s; mean ± 95% CI in gossip intervals over runs that converged -->
| network | delay (ms) | loss | churn | replicas | split | quorum read | all replicas hold proof | members accepted | all members revoked | not converged | messages lost |
|---|---|---|---|---|---|---|---|---|---|---|---|
| harsh | 50–300 | 15% | 25% | 10 | even split | 1 | 7.19 ± 1.79 (max 18.24) | 29 % | 20.46 ± 2.49 (max 31.72) | 0 | 14.9% |
| harsh | 50–300 | 15% | 25% | 20 | one replica | 1 | 16.96 ± 3.00 (max 28.74) | 61 % | 31.60 ± 3.52 (max 50.19) | 0 | 14.9% |
| harsh | 50–300 | 15% | 25% | 20 | one replica | 3 | 16.45 ± 2.99 (max 30.60) | 16 % | 14.37 ± 1.27 (max 18.86) | 0 | 14.9% |
