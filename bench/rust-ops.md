<!-- aws-lc-rs 1.18.2, release build, one core; median of repeated runs after warm-up -->
| operation | members | time (ms) | record bytes |
|---|---|---|---|
| create epoch | 10 | 0.58 | 15497 |
| member verify + unwrap | 10 | 0.118 | — |
| storage-node validate | 10 | 0.085 | — |
| seal 1 KiB record | 10 | 3.1 µs | 1080 |
| open 1 KiB record | 10 | 1.3 µs | — |
| create epoch | 100 | 4.67 | 123497 |
| member verify + unwrap | 100 | 0.618 | — |
| storage-node validate | 100 | 0.329 | — |
| seal 1 KiB record | 100 | 3.1 µs | 1080 |
| open 1 KiB record | 100 | 1.3 µs | — |
| create epoch | 1000 | 55.97 | 1203497 |
| member verify + unwrap | 1000 | 2.197 | — |
| storage-node validate | 1000 | 2.138 | — |
| seal 1 KiB record | 1000 | 3.1 µs | 1080 |
| open 1 KiB record | 1000 | 1.3 µs | — |
