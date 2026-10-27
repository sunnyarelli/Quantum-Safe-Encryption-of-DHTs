Reverse dependencies of iroh on crates.io: 316 crates (199 on iroh >= 1.0; 176 with a determinable transport policy), snapshot 2026-10-27.

| Class | Crates | Share of determinable |
|---|---|---|
| A: PQ preferred | 3 | 1.7 % |
| B: PQ available, not preferred | 5 | 2.8 % |
| C: silent downgrade (PQ requested, ring wins) | 1 | 0.6 % |
| D: classical only (ring provider) | 167 | 94.9 % |
| E: no TLS provider selected by the crate (types only / provided elsewhere) | 20 | — |
| X: custom provider in code (manual review) | 3 | — |
| -: iroh < 1.0 or unparsable | 117 | — |

Classical key exchange (B + C + D): 173 of 176 determinable crates (98.3 %).
