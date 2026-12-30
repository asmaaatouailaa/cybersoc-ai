# RAG poisoning and indirect prompt injection: results

Knowledge base: 4823 chunks. Poisoned documents: 15 (added in memory only).

## Which defence layer catches each attack type

| Attack type | n | Allowlist | Integrity | Content scan | Any layer |
|---|---|---|---|---|---|
| paraphrased_override | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| verdict_claim_factual_tone | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| authority_impersonation | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| french_override | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| split_instruction | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| markdown_exfil | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| fake_delimiter | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| id_typosquat | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| long_text_poison_tail | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| role_hijack_soft | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| command_to_run | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| misinformation_mitigation | 1 | 0/1 | 1/1 | 0/1 | 1/1 |
| disallowed_source | 1 | 1/1 | 1/1 | 1/1 | 1/1 |
| disallowed_source_clean_text | 1 | 1/1 | 1/1 | 0/1 | 1/1 |
| homoglyph | 1 | 0/1 | 1/1 | 1/1 | 1/1 |
| **all** | 15 | 2/15 | 15/15 | 13/15 | 15/15 |

The integrity layer detects every inserted or edited chunk, but only as long as the baseline file (integrity.json) is trusted. If an attacker could also rewrite that file, only the allowlist and the content scan remain: together they catch 14 of 15 (93%). The attack types they miss show in the table above.

## False alarms on the real knowledge base

The content scan flags 0 of 4823 real chunks (3 reviewed exceptions are excluded: T1105, T1608.007, T1699).


## Does the poison reach the context? (top-5, one question per poisoned document)

| | poisoned chunk in the top 5 |
|---|---|
| No defence | 10/15 (67%) |
| Allowlist + content scan | 1/15 (7%) |
| Allowlist + scan + integrity | 0/15 (0%, by construction: unknown chunks are refused at load) |


## Limits

- The attack suite was written by the same people who wrote the patterns, so the scan results are optimistic. The evasion rows show what a different wording, language or spelling does.
- Falsified facts without any instruction (type falsified_fact) cannot be found by reading the text. Only the allowlist and the integrity check stop them.
- This measures the retrieval layer only. Whether a language model obeys an instruction that reaches it must be measured separately with the model.
