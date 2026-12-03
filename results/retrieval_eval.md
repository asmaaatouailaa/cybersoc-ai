## Retrieval evaluation

### All questions

| mode | recall@1 | recall@3 | recall@5 | recall@10 | MRR | latency p50 (ms) | latency p95 (ms) |
|---|---|---|---|---|---|---|---|
| none | 0.00 | 0.00 | 0.00 | 0.00 | 0.00 | 0 | 0 |
| vector | 0.62 | 0.77 | 0.79 | 0.82 | 0.70 | 27 | 49 |
| graph | 0.59 | 0.82 | 0.82 | 0.83 | 0.70 | 89 | 129 |
| hybrid | 0.64 | 0.88 | 0.88 | 0.95 | 0.76 | 87 | 131 |

66 questions. 

### By question type (recall@5 / MRR)

| type | n | none | vector | graph | hybrid |
|---|---|---|---|---|---|
| alert | 38 | 0.00 / 0.00 | 0.95 / 0.83 | 0.76 / 0.61 | 0.87 / 0.76 |
| concept | 8 | 0.00 / 0.00 | 1.00 / 0.94 | 1.00 / 0.94 | 1.00 / 0.75 |
| cwe | 8 | 0.00 / 0.00 | 0.75 / 0.62 | 0.75 / 0.62 | 0.75 / 0.62 |
| relation | 12 | 0.00 / 0.00 | 0.17 / 0.17 | 0.92 / 0.88 | 0.92 / 0.89 |
