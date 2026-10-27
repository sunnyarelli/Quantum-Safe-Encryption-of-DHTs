<!-- Intel64 Family 6 Model 170 Stepping 4, GenuineIntel, Python 3.9.5; median ms; named and anonymous interleaved over random members (random wrap positions) -->
| members | named wrap: verify + unwrap | anonymous wrap: verify + trial unwrap | ratio | extra per wrap tried |
|---|---|---|---|---|
| 10 | 0.72 | 2.35 | 3.3x | 0.327 ms |
| 100 | 2.46 | 14.74 | 6.0x | 0.246 ms |
| 1000 | 19.45 | 179.33 | 9.2x | 0.320 ms |

| operation | time (ms) | extra bytes |
|---|---|---|
| KEM key rotation (fresh hybrid key pair) | 0.190 | 32 B of new key material to back up per rotation |
| epoch rotation to the new key, N = 100 | 20.9 | one epoch record |
