<!-- 20 runs per row, harsh network, 20 replicas, one equivocating replica, 30 members; times are means over runs that converged -->
| quorum read | rule | members accepted | all members revoked | not converged |
|---|---|---|---|---|
| 1 | (same for q = 1) | 58 % | 26.10 ± 1.71 (max 30.31) | 6 |
| 3 | lenient (first implementation) | 74 % | 14.90 ± 1.62 (max 23.13) | 0 |
| 3 | strict | 12 % | 13.64 ± 1.39 (max 21.70) | 0 |
