## Retrieval variants (val split, 36 true-positive alerts)

Share of alerts whose gold technique is in the top k.

| variant | top 1 | top 3 | top 5 | top 10 | top 20 |
|---|---|---|---|---|---|
| A baseline | 0.33 | 0.50 | 0.53 | 0.67 | 0.78 |
| B noprefix | 0.44 | 0.64 | 0.67 | 0.75 | 0.78 |
| C bm25 | 0.47 | 0.69 | 0.72 | 0.83 | 0.83 |
| D rrf(A,C) | 0.50 | 0.67 | 0.78 | 0.86 | 0.92 |
| E rrf(B,C) | 0.53 | 0.61 | 0.67 | 0.72 | 0.92 |
| F vector_kw | 0.39 | 0.67 | 0.67 | 0.81 | 0.89 |
