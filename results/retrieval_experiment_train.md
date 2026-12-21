## Retrieval variants (train split, 168 true-positive alerts)

Share of alerts whose gold technique is in the top k.

| variant | top 1 | top 3 | top 5 | top 10 | top 20 |
|---|---|---|---|---|---|
| A baseline | 0.15 | 0.29 | 0.44 | 0.59 | 0.73 |
| B noprefix | 0.26 | 0.44 | 0.52 | 0.60 | 0.67 |
| C bm25 | 0.22 | 0.43 | 0.51 | 0.64 | 0.71 |
| D rrf(A,C) | 0.33 | 0.48 | 0.58 | 0.76 | 0.81 |
| E rrf(B,C) | 0.36 | 0.48 | 0.55 | 0.65 | 0.76 |
| F vector_kw | 0.29 | 0.45 | 0.55 | 0.72 | 0.83 |
