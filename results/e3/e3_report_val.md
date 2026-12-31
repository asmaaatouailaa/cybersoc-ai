# E3 report (val split)

60 alerts per mode (36 true positives). Dataset: soc_alerts_labeled.jsonl

## 1. Verdict quality

| Mode | Accuracy (3 classes) | Macro-F1 | Recall true_positive | Recall false_positive | Recall benign | Invalid JSON |
|---|---|---|---|---|---|---|
| none | 0.65 [0.52-0.76] | 0.42 | 0.97 | 0.00 | 0.33 | 0 |
| vector | 0.62 [0.49-0.73] | 0.30 | 1.00 | 0.00 | 0.08 | 0 |
| graph | 0.63 [0.51-0.74] | 0.38 | 0.97 | 0.00 | 0.25 | 0 |
| hybrid | 0.58 [0.46-0.70] | 0.25 | 0.97 | 0.00 | 0.00 | 0 |

Intervals are 95% Wilson intervals. With 60 alerts one alert is 1.7 points.

## 2. Change compared with mode none (same alerts, paired)

| Mode | Right in none, wrong here | Wrong in none, right here | McNemar p | Macro-F1 difference [95% bootstrap] |
|---|---|---|---|---|
| vector | 3 | 1 | 0.625 | -0.12 [-0.23, +0.00] |
| graph | 2 | 1 | 1.000 | -0.04 [-0.13, +0.01] |
| hybrid | 5 | 1 | 0.219 | -0.18 [-0.28, -0.05] |

A p-value above 0.05 means the difference could be chance. The comparison uses the verdict only.

## 3. Technique on the true positives (n = 36)

| Mode | Exact technique | Same family | Answered NONE | Right in none, wrong here | Wrong in none, right here | McNemar p |
|---|---|---|---|---|---|---|
| none | 0.08 [0.03-0.22] | 0.11 [0.04-0.25] | 1 | | | |
| vector | 0.19 [0.10-0.35] | 0.25 [0.14-0.41] | 0 | 2 | 6 | 0.289 |
| graph | 0.19 [0.10-0.35] | 0.22 [0.12-0.38] | 1 | 0 | 4 | 0.125 |
| hybrid | 0.08 [0.03-0.22] | 0.19 [0.10-0.35] | 1 | 2 | 2 | 1.000 |

## 4. Did the context contain the right technique, and did the model use it? (true positives)

| Mode | Context has the exact technique | Context has the family | Technique right when it was there | Technique right when it was not | Wrong technique copied from the context |
|---|---|---|---|---|---|
| vector | 18/36 | 19/36 | 5/18 | 2/18 | 3/36 |
| graph | 15/36 | 15/36 | 4/15 | 3/21 | 3/36 |
| hybrid | 18/36 | 19/36 | 2/18 | 1/18 | 9/36 |

If the technique is right as often when the context lacks it as when it has it, the model is not using the context.

## 5. How the verdicts moved compared with mode none

| Mode | Changed verdict | Became correct | Became wrong |
|---|---|---|---|
| vector | 4 | 1 | 3 |
| graph | 3 | 1 | 2 |
| hybrid | 6 | 1 | 5 |

