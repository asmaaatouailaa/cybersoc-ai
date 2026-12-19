# E3 report (test split)

60 alerts per mode (36 true positives). Dataset: soc_alerts_labeled.jsonl

## 1. Verdict quality

| Mode | Accuracy (3 classes) | Macro-F1 | Recall true_positive | Recall false_positive | Recall benign | Invalid JSON |
|---|---|---|---|---|---|---|
| none | 0.70 [0.57-0.80] | 0.53 | 0.92 | 0.00 | 0.75 | 0 |
| vector | 0.67 [0.54-0.77] | 0.43 | 1.00 | 0.00 | 0.33 | 0 |
| graph | 0.70 [0.57-0.80] | 0.50 | 0.97 | 0.00 | 0.58 | 0 |
| hybrid | 0.65 [0.52-0.76] | 0.39 | 1.00 | 0.00 | 0.25 | 0 |

Intervals are 95% Wilson intervals. With 60 alerts one alert is 1.7 points.

## 2. Change compared with mode none (same alerts, paired)

| Mode | Right in none, wrong here | Wrong in none, right here | McNemar p | Macro-F1 difference [95% bootstrap] |
|---|---|---|---|---|
| vector | 5 | 3 | 0.727 | -0.11 [-0.22, -0.00] |
| graph | 2 | 2 | 1.000 | -0.04 [-0.11, +0.01] |
| hybrid | 6 | 3 | 0.508 | -0.14 [-0.26, -0.02] |

A p-value above 0.05 means the difference could be chance. The comparison uses the verdict only.

## 3. Technique on the true positives (n = 36)

| Mode | Exact technique | Same family | Answered NONE | Right in none, wrong here | Wrong in none, right here | McNemar p |
|---|---|---|---|---|---|---|
| none | 0.11 [0.04-0.25] | 0.19 [0.10-0.35] | 3 | | | |
| vector | 0.11 [0.04-0.25] | 0.22 [0.12-0.38] | 0 | 3 | 3 | 1.000 |
| graph | 0.17 [0.08-0.32] | 0.19 [0.10-0.35] | 1 | 1 | 3 | 0.625 |
| hybrid | 0.14 [0.06-0.29] | 0.25 [0.14-0.41] | 0 | 2 | 3 | 1.000 |

## 4. Did the context contain the right technique, and did the model use it? (true positives)

| Mode | Context has the exact technique | Context has the family | Technique right when it was there | Technique right when it was not | Wrong technique copied from the context |
|---|---|---|---|---|---|
| vector | 12/36 | 12/36 | 3/12 | 1/24 | 5/36 |
| graph | 6/36 | 7/36 | 3/6 | 3/30 | 8/36 |
| hybrid | 10/36 | 11/36 | 4/10 | 1/26 | 10/36 |

If the technique is right as often when the context lacks it as when it has it, the model is not using the context.

## 5. How the verdicts moved compared with mode none

| Mode | Changed verdict | Became correct | Became wrong |
|---|---|---|---|
| vector | 8 | 3 | 5 |
| graph | 4 | 2 | 2 |
| hybrid | 9 | 3 | 6 |

