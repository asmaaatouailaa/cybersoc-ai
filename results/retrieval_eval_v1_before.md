## Retrieval evaluation

### All questions

| mode | recall@1 | recall@3 | recall@5 | recall@10 | MRR | latency p50 (ms) | latency p95 (ms) |
|---|---|---|---|---|---|---|---|
| none | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0 | 0 |
| vector | 0.62 | 0.77 | 0.79 | 0.82 | 0.70 | 33 | 59 |
| graph | 0.38 | 0.59 | 0.61 | 0.73 | 0.50 | 122 | 216 |
| hybrid | 0.52 | 0.76 | 0.77 | 0.82 | 0.64 | 123 | 195 |

66 questions. 

### By question type (recall@5 / MRR)

| type | n | none | vector | graph | hybrid |
|---|---|---|---|---|---|
| alert | 38 | 0.00 / 0.00 | 0.95 / 0.83 | 0.82 / 0.62 | 0.92 / 0.79 |
| concept | 8 | 0.00 / 0.00 | 1.00 / 0.94 | 1.00 / 0.94 | 1.00 / 0.75 |
| cwe | 8 | 0.00 / 0.00 | 0.75 / 0.62 | 0.00 / 0.00 | 0.75 / 0.51 |
| relation | 12 | 0.00 / 0.00 | 0.17 / 0.17 | 0.08 / 0.12 | 0.17 / 0.18 |
