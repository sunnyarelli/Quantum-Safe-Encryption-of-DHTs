Reverse dependencies of iroh on crates.io: 316 crates (199 on iroh >= 1.0; 178 with a determinable transport policy).
Crate default features are followed, including iroh features forwarded through `[features]`.

| Class | Crates | Share of determinable |
|---|---|---|
| A: PQ preferred | 3 | 1.7 % |
| B: PQ available, not preferred | 6 | 3.4 % |
| C: silent downgrade (PQ requested, ring wins) | 1 | 0.6 % |
| D: classical only (ring provider) | 168 | 94.4 % |
| E: no TLS provider selected by the crate (types only / provided elsewhere) | 18 | — |
| X: custom provider in code (manual review) | 3 | — |
| -: iroh < 1.0 or unparsable | 117 | — |

Classical key exchange (B + C + D): 175 of 178 determinable crates (98.3 %).
With every optional crate feature enabled, class C (silent downgrade) rises to 3.
