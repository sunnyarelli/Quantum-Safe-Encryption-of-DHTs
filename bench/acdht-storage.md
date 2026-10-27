| readers | records | scheme | network bytes (x R) | overhead vs plaintext | HNDL-exposed |
|---|---|---|---|---|---|
| 5 | 10000 | classic-per-record | 81.2 MB | 1.59x | all |
| 5 | 10000 | pq-per-record | 353.2 MB | 6.90x | none* |
| 5 | 10000 | classic-epoch | 54.1 MB | 1.06x | all |
| 5 | 10000 | pq-epoch | 54.7 MB | 1.07x | none* |
| 5 | 10000 | *PQ premium over classic-epoch* | +1.2 % | | |
| 20 | 10000 | classic-per-record | 165.2 MB | 3.23x | all |
| 20 | 10000 | pq-per-record | 1,253.2 MB | 24.48x | none* |
| 20 | 10000 | classic-epoch | 54.1 MB | 1.06x | all |
| 20 | 10000 | pq-epoch | 55.6 MB | 1.09x | none* |
| 20 | 10000 | *PQ premium over classic-epoch* | +2.7 % | | |
| 100 | 10000 | classic-per-record | 613.2 MB | 11.98x | all |
| 100 | 10000 | pq-per-record | 6,053.2 MB | 118.23x | none* |
| 100 | 10000 | classic-epoch | 54.6 MB | 1.07x | all |
| 100 | 10000 | pq-epoch | 60.4 MB | 1.18x | none* |
| 100 | 10000 | *PQ premium over classic-epoch* | +10.7 % | | |
| 500 | 10000 | classic-per-record | 2,853.2 MB | 55.73x | all |
| 500 | 10000 | pq-per-record | 30,053.2 MB | 586.98x | none* |
| 500 | 10000 | classic-epoch | 56.8 MB | 1.11x | all |
| 500 | 10000 | pq-epoch | 84.4 MB | 1.65x | none* |
| 500 | 10000 | *PQ premium over classic-epoch* | +48.5 % | | |

*assuming at least one of X25519 / ML-KEM-768 holds; R = 5, 1024-byte records, 10 epochs, 10 joins

Two-level epochs (cost model; one removal per epoch):

| readers | PQ flat (x R) | PQ two-level (x R) | best classical (x R) | PQ flat premium | PQ two-level premium |
|---|---|---|---|---|---|
| 5 | 54.7 MB | 54.9 MB | 54.1 MB | +1.2 % | +1.6 % |
| 20 | 55.6 MB | 55.3 MB | 54.1 MB | +2.8 % | +2.2 % |
| 100 | 60.4 MB | 56.5 MB | 54.2 MB | +11.4 % | +4.2 % |
| 500 | 84.4 MB | 60.5 MB | 54.6 MB | +54.7 % | +10.9 % |
| 1000 | 114.4 MB | 64.8 MB | 55.0 MB | +108.1 % | +17.8 % |
| 5000 | 354.4 MB | 93.9 MB | 57.7 MB | +514.6 % | +62.9 % |
