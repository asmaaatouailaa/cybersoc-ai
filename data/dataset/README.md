# CyberSOC AI alert dataset (v1)

A frozen benchmark of 400 Sysmon alerts for testing language models on SOC triage: is the alert a real attack, which ATT&CK technique is it, how severe is it, and what should an analyst do. Every module of the project (model benchmark, retrieval, agents) is measured on this file.


## 1. Files

All files are in `data/eval/`.

| File | Content |
|---|---|
| `soc_alerts_labeled.jsonl` | The dataset: one JSON alert per line, 400 lines. This is the benchmark. |
| `soc_alerts_labeled.manifest.json` | Row count and checksum of the dataset file |
| `contexts.jsonl`, `contexts.manifest.json` | Retrieved context for every alert in four retrieval modes (`none`, `vector`, `graph`, `hybrid`), used by experiment E3. Built with the same retriever for all splits: 5 items per alert, at most 450 characters per item. The search query is built only from the alert fields, never from the label. |
| `retrieval_questions.jsonl` | 66 questions with a known answer, used to test the retriever |
| `soc_alerts_batch1_50.jsonl` | First batch of 50 alerts, an input of the build. |
| `soc_alerts_blind40.jsonl`, `blind40_sheet.csv`| 40-alert sample prepared for a second, blind labeler. The second labeling was dropped (section 8), so these files are not part of the benchmark. |
| `poison_heldout.jsonl` | Poisoned knowledge-base documents used only to test the guard (not alerts) |
| `slm/guide_prompt.txt` (outside `data/`) | The labeling rules in short form, as given to the language models. There is no separate labeling-guide document (see section 8). |

### Checksum

SHA-256 of `soc_alerts_labeled.jsonl`, computed on the raw bytes of the file as stored in Git (Unix line endings):

```
4d9c671d021e1a654be6100ff0105c2ce478999011015680ad4ce1ef68c69776
```

Check it before every experiment:

```powershell
Get-FileHash data/eval/soc_alerts_labeled.jsonl -Algorithm SHA256
```

A file saved with other line endings gives another value. The same 400 alerts saved with Windows line endings (CRLF) hash to `d5cf7fd5a11e69e48bb5ebf28818a29b111f275d18c6c899ec63ac8ac6278537`. That is the value the builder first wrote into the manifest, before Git stored the file with Unix line endings. Both describe identical content. The Git version is the reference, and `.gitattributes` marks `data/eval/*.jsonl` as `-text` so that no machine changes it.

## 2. Composition

| Verdict | Rows | Origin |
|---|---|---|
| `true_positive` | 240 | Public EVTX attack recordings, detected with Chainsaw and Sigma rules |
| `false_positive` | 80 | Our own administrator captures: legitimate tools that look like attacks |
| `benign` | 80 | Normal activity from the same captures |

Only Sysmon events are used. IDs run from `CS-0001` to `CS-0400`.

## 3. Sources and licences

| Source | Used for | Version / date | Licence |
|---|---|---|---|
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (public recordings of attack techniques) | True-positive events | Downloaded 2026-11-04. | GPL-3.0 |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) detection rules | Detection and severity (`sigma_rule`, `sigma_level`) | | Detection Rule License (DRL) 1.1: keep the attribution |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) (WithSecure) | Running the Sigma rules on the recordings | 2.18.1 | (expected GPL-3.0) |
| [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) Enterprise | Technique and tactic names, renumbering of old technique ids | Downloaded 2026-10-20. | MITRE ATT&CK Terms of Use |
| Our own captures (isolated Windows VM, Sysmon) | False positives and benign rows | November 2026 | Created by the team |

How to settle the markers (run from the repository root):

```powershell
git -C data\raw\sigma rev-parse HEAD
git -C data\raw\sigma log -1 --format=%cd --date=short
git -C data\raw\evtx-attack-samples rev-parse HEAD
python -c "import json; d=json.load(open('data/raw/enterprise-attack.json',encoding='utf-8')); print([(o.get('name'), o.get('x_mitre_version')) for o in d['objects'] if o.get('type')=='x-mitre-collection'])"
```

For the licence of Chainsaw, open the `LICENSE` file of the repository linked above.

The captures were made on an isolated virtual machine with scripted administrator actions. The names of the machine, user and domain were replaced (section 6). No malware was run to make this dataset.

**Licence of this dataset [CONFIRM with your supervisor].** The true-positive events are derived from recordings under GPL-3.0, and the rules come from Sigma under the DRL 1.1. Until the supervisor decides otherwise, treat the file as: for academic use in this project, with attribution to both sources, and no redistribution outside the project without checking those two licences.

## 4. Fields

| Field | Meaning |
|---|---|
| `id` | `CS-0001` to `CS-0400` |
| `source` | Log source (Sysmon) |
| `raw_log` | The event as one line of `Key=Value` pairs, Sysmon keys in alphabetical order. Contains no rule name and no technique |
| `host`, `user`, `ip`, `timestamp` | Event context. Randomised (section 6) |
| `verdict` | `true_positive`, `false_positive` or `benign` |
| `mitre_technique`, `tactic` | ATT&CK technique id and tactic of the label |
| `severity` | Severity of the alert |
| `recommended_action`, `acceptable_actions` | Best action, and the set of actions accepted as correct (`no_action` for non-attacks) |
| `explanation_keypoints` | Points a good explanation should contain |
| `sigma_rule`, `sigma_level`, `sigma_technique` | Rule that detected the event, its level and its technique tag. These are labels and must never be given to a model as input. |
| `group_id` | Source recording; alerts with the same `group_id` are never split apart |
| `label_confidence`, `label_status` | How sure the label is, and whether it was reviewed. `severity` and `recommended_action` are the least reliable labels (section 8). |
| `split` | `train`, `val` or `test` |

## 5. Splits

The split is made by `group_id` (one group per source recording), stratified by verdict, with seed 42. A recording never appears in two splits, so a model cannot see the same attack in training and in the test.

| Split | Rows | True positives |
|---|---|---|
| train | 280 | 168 |
| val | 60 | 36 |
| test | 60 | 36 |

Each of val and test has 36 true positives, 12 false positives and 12 benign alerts. Tune on `train` and `val`. Use `test` once, for the final number.

## 6. Protection against shortcuts

A model should not be able to score well by reading things that have nothing to do with security.

- Timestamps, SIDs, IPs, PIDs and GUIDs are randomised, and hosts are drawn at random for each row.
- Field order is fixed, so the order reveals nothing.
- Tool names that identify one attack recording are replaced by neutral tokens.
- Each rule must match the event id it was written for.
- `leak_scan` searches for identifying strings, and `validate()` checks the schema, the split and the label consistency before the checksum is written.

## 7. Baselines and model results

Without a language model:

| Baseline | Val accuracy | Test accuracy |
|---|---|---|
| Always the majority class (true positive) | 0.60 | 0.60 |
| TF-IDF + logistic regression | 0.68 (macro-F1 0.49) | 0.78 (macro-F1 0.72) |
| Structure-only features | 0.35 | 0.43 |
| Metadata-only features | 0.38 | 0.58 |

A model that scores below 0.60 is not a useful classifier. Accuracy alone is misleading because 60% of rows are true positives, so report recall per class and macro-F1. The gap between validation and test for TF-IDF shows how noisy 60-row splits are.

For comparison, the served fine-tuned model `cybersoc-slm-adv` (Qwen2.5-1.5B, QLoRA) reaches about 0.70 to 0.72 test accuracy and 0.92 to 0.94 recall on true positives. Its recall on `false_positive` is 0.00: no language model tested so far predicts that class. Details are in `slm/README.md` and `results/e3/`.

## 8. Known limits

- **Sysmon only.** There are no Windows Security or network logs.
- **Shortcuts that remain.** Event type 8 (CreateRemoteThread) appears only in attacks, and OneDrive and Edge activity appears only in benign rows. A model can use them.
- **Small false-positive class.** It comes from about 12 administrator recordings, so it is small and uniform, and results on it vary a lot.
- **Leftover name.** A `jdoe` user artifact remains in a few rows.
- **Severity and action labels are provisional defaults.** The build scripts mention a "guide v1" (for example "guide v1 §3" for severity), but no such document is in the repository, and the rules are only in the code. In practice:
  - The **verdict** follows from where a row comes from: an attack recording detected by a Sigma rule (true positive), or one of our own administrator or normal captures (false positive, benign).
  - The **technique and tactic** of a true positive come from the ATT&CK tag of the Sigma rule that fired. For false positives and benign rows they are `NONE`.
  - For **false positives and benign rows**, severity is always `low` and the action `no_action`. `validate()` enforces this, so a model gets these fields right by learning one rule.
  - For **true positives**, severity comes from the Sigma rule level (attack builder) or from a default table per ATT&CK tactic (batch 1), and the recommended action from default rules per tactic. These defaults were set by the builders and not checked row by row. The builders mark such rows as needing review, and `review_labels.py` exists to correct them, but only part of the rows went through it (71 rows still have low confidence).
  - The same rules are summarised for the language models in `slm/guide_prompt.txt`. The served model reaches only about 0.43 to 0.45 accuracy on severity and 0.68 on action, so treat these two fields as weak labels, and rely on the verdict and the technique for conclusions.
- **No second labeler.** There is no agreement statistic such as Cohen's kappa. Labels come from Sigma rule output, our own captures and the rules above. The blind second labeling was dropped because it does not change the application.
- **Small splits.** With 60 rows, one alert is 1.7 points and a difference of 6 alerts looks like 10 points. Report confidence intervals, use paired tests, and avoid ranking models by small gaps.
- **Shared source with the retrieval index.** The true-positive labels come from Sigma rules, and Sigma rules are also in the retrieval index. Retrieval results on these alerts partly measure the lookup of the rule's own technique, so they are optimistic compared with unseen real alerts.
- **Old technique ids.** Sigma rules may carry ATT&CK ids that have since been renumbered. `data/processed/vector/technique_aliases.json` maps 149 old ids to the current ones.

## 9. Reproduce

Run from the repository root with the virtual environment active. Rebuilding needs the raw data, which is not in Git. Most users only need to read the file and check its checksum.

```powershell
python src/cybersoc/ingestion/build_attack_alerts_sigma.py
python src/cybersoc/ingestion/prepare_capture.py
python src/cybersoc/ingestion/build_fp_alerts.py
python src/cybersoc/ingestion/build_batch1.py
python src/cybersoc/ingestion/build_final_dataset.py
python src/cybersoc/ingestion/review_labels.py make
```

**[CONFIRM the order and the arguments of these scripts]**, for example with `python <script> --help`. A rebuild must write the file with Unix line endings (`open(path, "w", encoding="utf-8", newline="\n")`), otherwise the checksum above will differ.

## 10. Version history

| Version | Date | Change |
|---|---|---|
| v1 | 1 Dec 2026 (commit `0c574b5`) | First frozen version, 400 alerts |
| v1, checksum corrected | 19 Dec 2026 | Same content. The manifest and this file now give the checksum of the file as stored in Git (Unix line endings). |

Do not edit the file after other people have started to use it. Any change makes a new version with a new checksum, and everyone must know which version they used.