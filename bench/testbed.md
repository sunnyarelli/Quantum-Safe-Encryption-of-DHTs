<!-- 5 runs per row, 30 members, gossip every 1 s, members poll every 3 s; mean ± 95% CI in gossip intervals -->
| network | delay (ms) | loss | churn | replicas | split | quorum read | all replicas hold proof | members accepted | all members revoked | not converged | messages lost |
|---|---|---|---|---|---|---|---|---|---|---|---|
| LAN | 1–5 | 0% | 0% | 10 | even split | 1 | 1.45 ± 0.45 (max 2.35) | 24 % | 4.08 ± 0.45 (max 4.95) | 0 | 0.0% |
| LAN | 1–5 | 0% | 0% | 20 | one replica | 1 | 2.53 ± 0.31 (max 2.89) | 47 % | 5.18 ± 0.44 (max 5.86) | 0 | 0.0% |
| LAN | 1–5 | 0% | 0% | 20 | one replica | 3 | 2.70 ± 0.50 (max 3.48) | 28 % | 4.31 ± 0.69 (max 5.49) | 0 | 0.0% |
| WAN | 20–150 | 5% | 10% | 10 | even split | 1 | 7.48 ± 3.69 (max 12.04) | 38 % | 13.14 ± 3.14 (max 18.67) | 0 | 5.1% |
| WAN | 20–150 | 5% | 10% | 20 | one replica | 1 | 9.91 ± 4.28 (max 14.96) | 51 % | 15.88 ± 4.60 (max 25.00) | 0 | 4.8% |
| WAN | 20–150 | 5% | 10% | 20 | one replica | 3 | 8.48 ± 2.75 (max 12.07) | 14 % | 7.90 ± 1.05 (max 9.86) | 0 | 5.8% |
| harsh | 50–300 | 15% | 25% | 10 | even split | 1 | 5.79 ± 1.91 (max 8.55) | 23 % | 20.74 ± 5.59 (max 26.25) | 0 | 15.4% |
| harsh | 50–300 | 15% | 25% | 20 | one replica | 1 | 12.90 ± 4.62 (max 20.82) | 63 % | 23.37 ± 5.24 (max 28.72) | 2 | 15.3% |
| harsh | 50–300 | 15% | 25% | 20 | one replica | 3 | 15.64 ± 6.42 (max 25.57) | 15 % | 14.21 ± 2.38 (max 18.47) | 0 | 15.7% |
