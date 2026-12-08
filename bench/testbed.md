<!-- 20 runs per row, 30 members, gossip every 1 s, members poll every 3 s; mean ± 95% CI in gossip intervals over runs that converged -->
| network | delay (ms) | loss | churn | replicas | split | quorum read | all replicas hold proof | members accepted | all members revoked | not converged | messages lost |
|---|---|---|---|---|---|---|---|---|---|---|---|
| LAN | 1–5 | 0% | 0% | 10 | even split | 1 | 1.29 ± 0.21 (max 2.49) | 19 % | 3.89 ± 0.23 (max 5.21) | 0 | 0.0% |
| LAN | 1–5 | 0% | 0% | 20 | one replica | 1 | 3.16 ± 0.20 (max 4.02) | 57 % | 5.70 ± 0.25 (max 6.68) | 0 | 0.0% |
| LAN | 1–5 | 0% | 0% | 20 | one replica | 3 | 3.03 ± 0.23 (max 3.84) | 30 % | 4.50 ± 0.21 (max 5.25) | 0 | 0.0% |
| WAN | 20–150 | 5% | 10% | 10 | even split | 1 | 5.06 ± 1.89 (max 16.99) | 22 % | 11.07 ± 2.08 (max 24.27) | 0 | 4.7% |
| WAN | 20–150 | 5% | 10% | 20 | one replica | 1 | 8.37 ± 1.93 (max 17.59) | 56 % | 14.50 ± 1.80 (max 24.11) | 0 | 4.9% |
| WAN | 20–150 | 5% | 10% | 20 | one replica | 3 | 8.41 ± 2.22 (max 21.90) | 24 % | 8.12 ± 0.72 (max 12.29) | 0 | 5.0% |
| harsh | 50–300 | 15% | 25% | 10 | even split | 1 | 7.02 ± 1.69 (max 17.91) | 27 % | 19.83 ± 2.03 (max 28.67) | 4 | 14.7% |
| harsh | 50–300 | 15% | 25% | 20 | one replica | 1 | 15.41 ± 2.76 (max 28.81) | 60 % | 25.83 ± 1.86 (max 30.38) | 6 | 14.9% |
| harsh | 50–300 | 15% | 25% | 20 | one replica | 3 | 14.99 ± 2.66 (max 25.18) | 15 % | 13.88 ± 1.32 (max 22.29) | 1 | 14.8% |
