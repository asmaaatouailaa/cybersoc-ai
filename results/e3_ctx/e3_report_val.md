# E3 report (val split)

60 alerts per mode (36 true positives). Dataset: soc_alerts_labeled.jsonl

## 1. Verdict quality

| Mode | Accuracy (3 classes) | Macro-F1 | Recall true_positive | Recall false_positive | Recall benign | Invalid JSON |
|---|---|---|---|---|---|---|
| none | 0.52 [0.39-0.64] | 0.33 | 0.75 | 0.00 | 0.33 | 0 |
| vector | 0.53 [0.41-0.65] | 0.35 | 0.75 | 0.00 | 0.42 | 0 |

Intervals are 95% Wilson intervals. With 60 alerts one alert is 1.7 points.

## 2. Change compared with mode none (same alerts, paired)

| Mode | Right in none, wrong here | Wrong in none, right here | McNemar p | Macro-F1 difference [95% bootstrap] |
|---|---|---|---|---|
| vector | 8 | 9 | 1.000 | +0.02 [-0.10, +0.15] |

A p-value above 0.05 means the difference could be chance. The comparison uses the verdict only.

## 3. Technique on the true positives (n = 36)

| Mode | Exact technique | Same family | Answered NONE | Right in none, wrong here | Wrong in none, right here | McNemar p |
|---|---|---|---|---|---|---|
| none | 0.00 [0.00-0.10] | 0.00 [0.00-0.10] | 9 | | | |
| vector | 0.19 [0.10-0.35] | 0.25 [0.14-0.41] | 9 | 0 | 7 | 0.016 |

## 4. Did the context contain the right technique, and did the model use it? (true positives)

| Mode | Context has the exact technique | Context has the family | Technique right when it was there | Technique right when it was not | Wrong technique copied from the context |
|---|---|---|---|---|---|
| vector | 18/36 | 19/36 | 7/18 | 0/18 | 4/36 |

If the technique is right as often when the context lacks it as when it has it, the model is not using the context.

## 5. How the verdicts moved compared with mode none

| Mode | Changed verdict | Became correct | Became wrong |
|---|---|---|---|
| vector | 17 | 9 | 8 |

