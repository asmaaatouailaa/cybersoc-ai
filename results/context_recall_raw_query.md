## Gold technique in the retrieved context (true-positive alerts, k=5)

exact = same technique id; family = same parent technique (T1003 for T1003.001). Old Sigma tags that were renumbered in ATT&CK are not counted, so these numbers are a lower bound.

| mode | split | alerts | exact | family |
|---|---|---|---|---|
| none | train | 168 | 0.00 | 0.00 |
| none | val | 36 | 0.00 | 0.00 |
| none | test | 36 | 0.00 | 0.00 |
| none | all | 240 | 0.00 | 0.00 |
| vector | train | 168 | 0.33 | 0.38 |
| vector | val | 36 | 0.42 | 0.44 |
| vector | test | 36 | 0.19 | 0.25 |
| vector | all | 240 | 0.32 | 0.37 |
| graph | train | 168 | 0.16 | 0.22 |
| graph | val | 36 | 0.31 | 0.36 |
| graph | test | 36 | 0.14 | 0.17 |
| graph | all | 240 | 0.18 | 0.23 |
| hybrid | train | 168 | 0.29 | 0.33 |
| hybrid | val | 36 | 0.33 | 0.36 |
| hybrid | test | 36 | 0.17 | 0.22 |
| hybrid | all | 240 | 0.28 | 0.32 |
