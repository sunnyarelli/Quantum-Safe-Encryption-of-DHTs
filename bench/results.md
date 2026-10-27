## Handshake bytes on the wire

| scheme | msg1 | msg2 | total |
|---|---|---|---|
| Noise IK, X25519 (classical baseline) | 96 | 48 | 144 |
| AMX ML-KEM-512 hybrid, cached card | 1659 | 1584 | 3243 |
| AMX ML-KEM-512 hybrid, inline static | 2459 | 1584 | 4043 |
| AMX ML-KEM-512 pq-only, cached card | 1627 | 1552 | 3179 |
| AMX ML-KEM-512 pq-only, inline static | 2427 | 1552 | 3979 |
| AMX ML-KEM-768 hybrid, cached card | 2363 | 2224 | 4587 |
| AMX ML-KEM-768 hybrid, inline static | 3547 | 2224 | 5771 |
| AMX ML-KEM-768 pq-only, cached card | 2331 | 2192 | 4523 |
| AMX ML-KEM-768 pq-only, inline static | 3515 | 2192 | 5707 |
| AMX ML-KEM-1024 hybrid, cached card | 3227 | 3184 | 6411 |
| AMX ML-KEM-1024 hybrid, inline static | 4795 | 3184 | 7979 |
| AMX ML-KEM-1024 pq-only, cached card | 3195 | 3152 | 6347 |
| AMX ML-KEM-1024 pq-only, inline static | 4763 | 3152 | 7915 |

## State capsule overhead (ML-KEM-768)

- state 1000 B -> header 1225 B, body 1016 B
- state 100000 B -> header 1225 B, body 100016 B

## Primitive timing, pure Python, mean of 20 (relative only)

| KEM | keygen ms | encaps ms | decaps ms |
|---|---|---|---|
| ML-KEM-512 | 2.2 | 3.2 | 4.1 |
| ML-KEM-768 | 3.2 | 4.1 | 5.2 |
| ML-KEM-1024 | 4.9 | 6.3 | 8.4 |

## Ephemeral keygens for 32 outbound handshakes (ML-KEM-768)

- window=1: 32 keygens, 35.6 ms/handshake (both sides)
- window=4: 8 keygens, 33.1 ms/handshake (both sides)
- window=16: 2 keygens, 36.2 ms/handshake (both sides)

