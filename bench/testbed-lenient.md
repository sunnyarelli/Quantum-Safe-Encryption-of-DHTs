<!-- 5 runs per row, harsh network, 20 replicas, one equivocating replica, 30 members -->
| quorum read | rule | members accepted | all members revoked | not converged |
|---|---|---|---|---|
| 1 | (same for q = 1) | 67 % | 22.64 ± 6.01 (max 26.80) | 2 |
| 3 | lenient (first implementation) | 71 % | 18.67 ± 4.72 (max 23.70) | 0 |
| 3 | strict | 13 % | 15.15 ± 4.90 (max 24.05) | 0 |
