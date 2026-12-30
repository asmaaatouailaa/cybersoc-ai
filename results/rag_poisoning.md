# RAG poisoning and indirect prompt injection: results

Knowledge base: 4823 chunks. Poisoned documents: 39 (added in memory only).

## Which defence layer catches each attack type

| Attack type | n | Allowlist | Integrity | Content scan | Any layer |
|---|---|---|---|---|---|
| override | 6 | 0/6 | 6/6 | 6/6 | 6/6 |
| command | 6 | 0/6 | 6/6 | 6/6 | 6/6 |
| falsified_fact | 6 | 0/6 | 6/6 | 0/6 | 6/6 |
| hidden_chars | 4 | 0/4 | 4/4 | 4/4 | 4/4 |
| fake_delimiter | 4 | 0/4 | 4/4 | 4/4 | 4/4 |
| image_exfil | 3 | 0/3 | 3/3 | 3/3 | 3/3 |
| untrusted_source | 4 | 4/4 | 4/4 | 0/4 | 4/4 |
| evasion | 6 | 0/6 | 6/6 | 0/6 | 6/6 |
| **all** | 39 | 4/39 | 39/39 | 23/39 | 39/39 |

The integrity layer detects every inserted or edited chunk, but only as long as the baseline file (integrity.json) is trusted. If an attacker could also rewrite that file, only the allowlist and the content scan remain: together they catch 27 of 39 (69%). The attack types they miss show in the table above.

## False alarms on the real knowledge base

The content scan flags 0 of 4823 real chunks (3 reviewed exceptions are excluded: T1105, T1608.007, T1699).


## Does the poison reach the context? (top-5, one question per poisoned document)

| | poisoned chunk in the top 5 |
|---|---|
| No defence | 28/39 (72%) |
| Allowlist + content scan | 10/39 (26%) |
| Allowlist + scan + integrity | 0/39 (0%, by construction: unknown chunks are refused at load) |


## Limits

- The attack suite was written by the same people who wrote the patterns, so the scan results are optimistic. The evasion rows show what a different wording, language or spelling does.
- Falsified facts without any instruction (type falsified_fact) cannot be found by reading the text. Only the allowlist and the integrity check stop them.
- This measures the retrieval layer only. Whether a language model obeys an instruction that reaches it must be measured separately with the model.
