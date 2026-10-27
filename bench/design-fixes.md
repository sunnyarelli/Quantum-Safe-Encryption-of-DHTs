<!-- Intel64 Family 6 Model 170 Stepping 4, GenuineIntel, Python 3.9.5; median ms -->
| members | named wrap: verify + unwrap | anonymous wrap: verify + trial unwrap (mean position) | anonymous, worst case (last wrap) |
|---|---|---|---|
| 10 | 0.66 | 1.77 | 2.43 |
| 100 | 2.08 | 16.48 | 22.96 |
| 1000 | 50.25 | 205.67 | 301.23 |

| operation | time (ms) | extra bytes |
|---|---|---|
| KEM key rotation (fresh hybrid key pair) | 0.185 | 32 B of new key material to back up per rotation |
| epoch rotation to the new key, N = 100 | 21.1 | one epoch record |
