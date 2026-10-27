<!-- Intel64 Family 6 Model 170 Stepping 4, GenuineIntel, Python 3.9.5; median ms; named and anonymous interleaved over random members (random wrap positions) -->
| members | named wrap: verify + unwrap | anonymous wrap: verify + trial unwrap | ratio | extra per wrap tried |
|---|---|---|---|---|
| 10 | 2.12 | 5.25 | 2.5x | 0.627 ms |
| 100 | 6.78 | 48.30 | 7.1x | 0.830 ms |
| 1000 | 84.24 | 737.94 | 8.8x | 1.307 ms |

| operation | time (ms) | extra bytes |
|---|---|---|
| KEM key rotation (fresh hybrid key pair) | 0.846 | 32 B of new key material to back up per rotation |
| epoch rotation to the new key, N = 100 | 83.9 | one epoch record |
