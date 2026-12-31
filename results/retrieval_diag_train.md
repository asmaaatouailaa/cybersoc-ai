## Retrieval diagnosis (train split, mode vector, query fields, 168 true-positive alerts)

### Recall at k (gold technique in the top k)

| k | alerts | share |
|---|---|---|
| 1 | 26 | 0.15 |
| 3 | 49 | 0.29 |
| 5 | 74 | 0.44 |
| 10 | 99 | 0.59 |
| 20 | 123 | 0.73 |
| 50 | 139 | 0.83 |

### Why the misses (top 5)

| cause | alerts |
|---|---|
| found_6_to_50 | 65 |
| not_found | 29 |

### Techniques with the most misses

| technique | alerts | missed |
|---|---|---|
| T1548.002 | 29 | 24 |
| T1003.001 | 16 | 6 |
| T1564.004 | 4 | 4 |
| T1218.011 | 12 | 3 |
| T1021.003 | 5 | 3 |
| T1547.010 | 3 | 3 |
| T1003 | 3 | 3 |
| T1548 | 3 | 3 |
| T1036.005 | 5 | 3 |
| T1036.003 | 3 | 3 |
| T1547.008 | 2 | 2 |
| T1543.003 | 2 | 2 |

### Misses by Sysmon event id

| event id | alerts | missed |
|---|---|---|
| 1 | 96 | 58 |
| 11 | 13 | 10 |
| 13 | 17 | 10 |
| 10 | 10 | 6 |
| 8 | 13 | 2 |
| 7 | 9 | 2 |
| 6 | 2 | 2 |
| 16 | 2 | 2 |
| 12 | 2 | 1 |
| 18 | 2 | 1 |
| 20 | 1 | 0 |
| 17 | 1 | 0 |
