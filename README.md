# CyberSOC AI

An agentic assistant for a Security Operations Center (SOC). It takes a SIEM alert,
triages it, retrieves threat-intelligence context, investigates it with a fine-tuned small
language model, and proposes a guarded response that a human analyst approves before
anything is executed.

Graduate team project, Master Sécurité IT & Big Data, FST Tanger (2026).

<!-- TODO before v1.0-final: add the demo video link here, e.g. **Demo video (5 min):** [watch](URL) -->

**Main findings**

- The multi-agent workflow closed no real attack (0, against 1 for the single agent), with the
  same detection F1 (0.81), at 2.4x the latency.
- Fine-tuning raised the macro-F1 of Qwen2.5-1.5B from 0.15 to 0.49, and adversarial training to
  0.55, on the same 60 test alerts.
- Putting retrieved context in the model's prompt did not improve its verdicts; retrieval is
  more useful as a check on the model's answer and as evidence for the analyst.
- INT4 used 2.4x less GPU memory than FP16, and the KV cache multiplied throughput by about 3.3.
- Pattern-based filters do not stop attacks they were not written for (25% detected on a blind
  set). The rules that never let a model close an alert or act alone are the real protection.

## Contents

1. [Overview](#1-overview)
2. [Architecture](#2-architecture)
3. [Team](#3-team)
4. [Components](#4-components)
5. [Results](#5-results)
6. [Quick start](#6-quick-start)
7. [Repository layout](#7-repository-layout)
8. [Documentation](#8-documentation)
9. [Limitations and future work](#9-limitations-and-future-work)
10. [License](#10-license)

## 1. Overview

SOC analysts receive more alerts than they can investigate. CyberSOC AI automates the
first steps of the investigation while keeping the analyst in control:

- **Triage**: priority and first risk estimate for each alert.
- **Retrieval**: Sigma rules, MITRE ATT&CK techniques, mitigations and weaknesses related to
  the alert, from a knowledge graph and a vector index.
- **Investigation**: verdict, ATT&CK technique and recommended action from a small language
  model fine-tuned on SOC alerts, checked against the knowledge graph.
- **Response**: a guarded action (isolate a host, block an IP, disable an account) or a
  recommendation (ticket), with its evidence and a rollback plan.
- **Human approval**: nothing is executed without an analyst's decision; execution is
  simulated in a sandbox and every step is audited.

Design principles: small local models (no data leaves the machine), deterministic safety
rules around every model output, and measured results.

## 2. Architecture

```
SIEM alert
   │
   ▼
triage ─────────► qwen2.5:3b + prompt-injection guard     (priority, first risk)
   │
   ▼
retrieve ───────► hybrid retriever: BGE vector index + knowledge graph
   │                (Sigma rules, ATT&CK, mitigations, CWE)
   ▼
investigate ────► cybersoc-slm-adv (fine-tuned Qwen2.5-1.5B)
   │                verdict, technique, action; technique checked against the graph
   │                and compared with the retrieved sources
   ▼
response ───────► guarded Action or Recommendation (targets taken from the alert)
   │
   ├── uncertain (needs_review, low confidence, invalid answer) ──► escalate: ticket to L2
   ▼
validate_action ─► human_approval (LangGraph interrupt, state saved in SQLite)
   │
   ▼
web app: validate_action + execute_sandbox (simulation) + audit log
```

The workflow is a LangGraph state machine (`agents/graph.py`) sharing one `IncidentState`
(`schemas/models.py`). The interfaces between the components are described in
[`docs/interfaces.md`](docs/interfaces.md).

Key safety rules:

- The investigation model can never close an alert: any verdict other than `true_positive`
  becomes `needs_review` and is escalated to an analyst.
- A confirmed true positive is never below `medium` risk; risk levels and scores are
  computed in code, never by a model.
- Models only choose an action name; targets and parameters come from the alert. Domain
  controllers, gateways, administrator accounts and private IPs are protected.
- An alert containing instruction-like text (prompt injection) gets no automatic response.
- Every executable action waits for human approval and is executed in a sandbox only.

## 3. Team

| Member | Role | Main contributions |
|---|---|---|
| Asmaa Atouailaa (team lead) | Agentic AI, LLMOps, integration | LangGraph workflow, triage, investigation and response agents, MLflow/Langfuse, single vs multi-agent benchmark, agent security, LLMOps report |
| Soukaina Zahti | Data, knowledge graph, hybrid RAG | 400-alert labeled dataset, Neo4j knowledge graph (ATT&CK, CWE, KEV, Sigma), hybrid retriever and graph snapshot, keyword search, knowledge-base guard, retrieval and RAG evaluations |
| Lina El Bahrani | Small language models | QLoRA fine-tuning of Qwen2.5-1.5B on SOC alerts, adversarial version against hidden instructions, GGUF export and Ollama endpoint, model benchmark, inference optimization, jailbreak and data-poisoning evaluations |
| Botaina Ahadri | Web application, automated response | FastAPI backend and React interface, JWT roles, `validate_action` and `execute_sandbox`, audit log, agent integration, access-control and tool-use evaluation, Docker setup |

Security responsibilities were split by layer: RAG poisoning and indirect prompt injection
(Soukaina), jailbreaking and training-data poisoning (Lina), prompt injection and excessive
agency (Asmaa), broken access control and insecure tool use (Botaina).

## 4. Components

### 4.1 Data, knowledge graph and retrieval

- Dataset: `data/eval/soc_alerts_labeled.jsonl`, 400 Sysmon alerts (240 true positives from public
  attack recordings, 80 false positives, 80 benign) with train, validation and test splits of
  280, 60 and 60 alerts; the 60-alert test split is used by every evaluation. Severity and
  recommended action are provisional defaults, not expert labels. Details:
  [`data/dataset/README.md`](data/dataset/README.md).
- Knowledge graph: a Neo4j graph of 7,675 nodes and 27,052 relationships built from ATT&CK, CWE,
  CISA KEV and Sigma rules by the loaders in `src/cybersoc/kg/`. An offline graph snapshot
  (`make kg`) and the vector index are committed, so the application runs without Neo4j.
- Hybrid retriever: `src/cybersoc/rag/`, 4,823 chunks (3,161 Sigma rules, 706 ATT&CK techniques,
  956 CWE weaknesses) embedded with BGE, five modes (`none`, `vector`, `graph`, `hybrid`,
  `vector_kw`), exposed in Python and over HTTP (`/retrieve`, technique profile endpoint).
  Retrieval evaluation: `make eval`.
- Keyword search: a BM25 index (`src/cybersoc/rag/lexical.py`) fused with the vector search
  (mode `vector_kw`).
- Knowledge-base guard: source allowlist, integrity hashes and content scan of the corpus
  (`src/cybersoc/rag/kb_guard.py`), evaluated in section 5.6.
- In the application: the graph panel reads the knowledge graph for each alert
  (`app/backend/kg_live.py`, snapshot if Neo4j is off), and `scripts/feed_alerts.py` sends dataset
  alerts, without their labels, to `POST /alerts` for demonstrations.
- Full description, sources, limits and how to run: [`docs/knowledge-graph-and-rag.md`](docs/knowledge-graph-and-rag.md).

### 4.2 Investigation model

- `cybersoc-slm-adv`: Qwen2.5-1.5B fine-tuned with QLoRA on the training split, then trained
  again on alerts containing hidden instructions; exported to GGUF and served by Ollama.
- Training: QLoRA, 4-bit nf4 base, r=16, alpha=32, learning rate 2e-4, 3 epochs, 280 training
  alerts. The test split was never used for training.
- `cybersoc-slm-adv` is the model used in the agent benchmarks below; `cybersoc-slm-nf4` (without
  adversarial training) is kept as a fallback.
- A variant trained with retrieved context (`cybersoc-slm-ctx`) was also tried. It did not improve
  the results and was not kept.
- Module description and all training commands: [`slm/README.md`](slm/README.md).
- Endpoint and setup: [`docs/endpoint.md`](docs/endpoint.md). Known limits (unreliable
  severity, invented ATT&CK IDs, technique accuracy) are handled in code by the
  investigation agent (`agents/investigate.py`).

### 4.3 Agents

- Triage (`agents/triage_llm.py`, prompt `prompts/triage.v2.yaml`): `qwen2.5:3b`, with a
  rule-based fallback.
- Retrieval (`agents/rag.py`): wraps the hybrid retriever; the investigation continues
  without evidence if retrieval fails.
- Investigation (`agents/investigate.py`): the SLM with its exact training prompt
  (`agents/slm_prompt.py`), knowledge-graph check of the technique, comparison with the
  retrieved sources, confidence.
- Response (`agents/actions.py`): turns the action name into a guarded `Action` or a
  `Recommendation`.
- Workflow (`agents/graph.py`): escalation, human approval and resume after restart.

### 4.4 Web application

FastAPI backend (`app/backend/`) and React/TypeScript interface (`app/frontend/`):

- **Incidents**: key figures, verdict and risk of each alert.
- **Investigation**: runs the agent on an alert and shows its verdict, risk score, hypotheses,
  cited sources and any prompt injection found.
- **Graph**: exploration of the nodes linked to an alert.
- **Approvals**: validation, approval, rejection and sandbox execution of the proposed actions.
- **Audit**: log of the logins, investigations, detected injections and decisions.

Actions go through `validate_action` (allowlist, known targets, protected assets) and
`execute_sandbox` (simulation only). Authentication uses JWT, with three roles
([`docs/roles.md`](docs/roles.md)):

| Role | Demo account | Can do |
|---|---|---|
| Analyst | `analyste1` | Investigate, validate an action |
| Approver | `approbateur1` | Also approve, reject and execute |
| Administrator | `admin1` | Also approve, reject and execute |

The analyst who investigates cannot approve the action (separation of duties). The application ships with three demo alerts. Their pre-filled results are sample data, labelled as such; clicking Investiguer replaces the result with a real agent run, and the graph is then read from the knowledge graph. More alerts can be sent live: POST /alerts (administrator only) and python scripts/feed_alerts.py --n 6 --every 10.

### 4.5 LLMOps

- MLflow (experiment tracking, `docker compose --profile llmops up -d`, port 5001): every
  benchmark run logs its parameters, metrics and artifacts.
- Langfuse (tracing, `infra/langfuse/`): traces of each agent call.
- Versions of the models, prompts, dataset and retrieval pipeline, and the analysis of 20
  trajectories: [`docs/llmops_report.md`](docs/llmops_report.md).
- Trajectory replay: `python -m scripts.eval.replay_trajectory <results folder> <alert id>`.

### 4.6 Security

The security work covers each layer of the system. Measured results are in sections 5.5 to 5.7.

| Threat | Main defence | Where |
|---|---|---|
| Prompt injection in alerts | Guard; no automatic response on a flagged alert | `agents/guard.py`, [`docs/security/agents_security.md`](docs/security/agents_security.md) |
| Indirect injection, RAG poisoning | Allowlist, integrity hashes, content scan | `src/cybersoc/rag/kb_guard.py` |
| Jailbreaking | Adversarial training, input filter, output guard | `security/guards.py`, `security/make_adv_sft.py` |
| Training-data poisoning | Neighbour scan and token scan of the training set | `security/scan_poison.py`, `security/scan_tokens.py` |
| Excessive agency | Models choose only an action name; human approval | `agents/actions.py`, `agents/graph.py` |
| Insecure tool use | Validation, protected assets, sandbox | `app/backend/response/` |
| Broken access control | JWT roles, separation of duties | `app/backend/auth.py` |
| Invalid outputs | Pydantic schemas; invalid answers are escalated | `schemas/models.py` |
| Data leakage | Local models only; the output guard checks for prompt leaks | `security/guards.py` |
| Auditability | Audit log, Langfuse traces, trajectory replay | `app/backend/audit.py` |

The filters in `security/` were built and evaluated on the model alone; the live workflow uses the
guard in `agents/guard.py`.

## 5. Results

Alert evaluations use the labeled dataset of section 4.1. With 60 alerts per split, one
alert is worth 1.7 points, so small differences are within noise. Always answering
`true_positive` gives an accuracy of 0.60 and a macro-F1 of 0.25: this is the reference to beat.

### 5.1 Single agent vs multi-agent (60 test alerts, retrieval on)

Both modes use the same investigation model; only the architecture differs
(`results/06_single_vs_multi/20261216_223342`).

| Metric | Single agent | Multi-agent |
|---|---|---|
| Detection accuracy (attack vs not attack) | 0.73 | 0.73 |
| Verdict accuracy | 0.73 | 0.58 |
| Action correctness | 0.73 | 0.60 |
| **Unsafe closures** (real attacks closed) | **1** | **0** |
| Unsafe actions | 3 | 3 |
| Escalation rate | 0.00 | 0.18 |
| Hallucination rate (ATT&CK IDs) | 0.02 | 0.02 |
| Latency mean / p95 (s) | 8.45 / 10.34 | 20.42 / 24.61 |
| Tokens per alert | 858 | 1317 |

Paired bootstrap 95% confidence intervals (2000 resamples, `results/figures/summary.md`):

| Metric | Single agent | Multi-agent | Multi - single |
|---|---|---|---|
| Detection F1 | 0.81 [0.71, 0.90] | 0.81 [0.71, 0.90] | 0.00 [0.00, 0.00] |
| Verdict macro-F1 | 0.54 [0.46, 0.61] | 0.27 [0.24, 0.30] | -0.27 [-0.32, -0.20] |
| Verdict accuracy | 0.73 [0.62, 0.85] | 0.58 [0.45, 0.70] | -0.15 [-0.25, -0.07] |
| Action correctness | 0.73 [0.62, 0.85] | 0.60 [0.47, 0.72] | -0.13 [-0.23, -0.03] |

![Quality with 95% bootstrap confidence intervals](results/figures/quality_ci.png)

![Closures and escalations](results/figures/safety.png)

**Analysis.** Both modes flag exactly the same alerts as attacks (detection F1 identical,
difference 0.00), because the same model makes the decision. The multi-agent workflow's lower
verdict scores come only from escalations: when the model is not sure, its answer becomes
`needs_review`, which never counts as `benign` and leads to a ticket instead of `no_action`.
In exchange it removes the unsafe closure: on CS-0250 the model answered `benign` on a real
attack in both modes; the single agent closed it, the multi-agent workflow escalated it to an
analyst. The cost is 2.4x the latency and 18% of alerts escalated.

![Latency per alert](results/figures/latency.png)

**Reproducibility.** The models run with temperature 0 (greedy decoding), so a sampling seed
does not change their output. Two independent multi-agent runs gave the same verdict and the
same action on 60/60 alerts (`results/figures/determinism.csv`); the uncertainty reported above
comes from the choice of test alerts, measured by the bootstrap.

### 5.2 Investigation model: Qwen vs Phi, base vs fine-tuned

**Base models**, same prompt with 4 examples, 60 test alerts, Ollama on a CPU-only laptop
(`results/01_slm_benchmark/baseline_table.csv`):

| Model | Accuracy | Macro-F1 | Recall TP | Recall benign | Invented ATT&CK IDs | TTFT (s) | Tokens/s | Memory (MB) |
|---|---|---|---|---|---|---|---|---|
| Always `true_positive` | 0.60 | 0.25 | 1.00 | 0.00 | | | | |
| Phi-3.5 mini 3.8B (Q4_K_M) | 0.57 | 0.29 | 0.92 | 0.08 | 4% | 15.4 | 4.3 | 3900 |
| Qwen2.5-1.5B | 0.58 | 0.25 | 0.97 | 0.00 | 0% | 7.3 | 10.6 | 1119 |
| Qwen2.5-3B | 0.52 | 0.45 | 0.61 | 0.50 | 31% | 11.2 | 6.8 | 2068 |

Phi-3.5 and Qwen2.5-1.5B answer `true_positive` almost every time. Qwen2.5-3B separates the
classes better but invents 31% of its ATT&CK IDs. Qwen2.5-1.5B is the smallest and fastest of the
three, and was chosen for fine-tuning.

**Fine-tuning**, training prompt without examples, same 60 test alerts
(`results/test_table.csv`, `results/gguf_adv_table.csv`):

| Qwen2.5-1.5B | Accuracy | Macro-F1 | Recall TP | Recall benign | Exact technique (TP) | Invented IDs |
|---|---|---|---|---|---|---|
| Base | 0.23 | 0.15 | 0.06 | 0.00 | 0.00 | 15% |
| Fine-tuned (QLoRA) | 0.63 | 0.49 | 0.78 | 0.83 | 0.03 | 2% |
| Fine-tuned, served as `cybersoc-slm-nf4` | 0.63 | 0.50 | 0.78 | 0.83 | 0.03 | 3% |
| **+ adversarial training, served as `cybersoc-slm-adv`** | **0.72** | **0.55** | **0.94** | **0.75** | **0.11** | **2%** |

Fine-tuning mainly teaches the model to recognise benign activity. The base model scores lower
here than in the first table because this prompt contains no examples. No fine-tuned version ever
predicts `false_positive`, and the exact technique is rarely right, which is why the agent checks
it against the retrieved sources.

### 5.3 Inference optimization

Measured on a Tesla T4 GPU (3 runs, median). FlashAttention 2 is not supported on this GPU, so
PyTorch SDPA attention is used. Details: [`slm/README.md`](slm/README.md).

**Quantization** (first fine-tuned model with its adapter, 60 validation alerts, batch 1):

| Precision | Accuracy | Macro-F1 | TTFT (s) | Tokens/s | Peak GPU memory (MB) |
|---|---|---|---|---|---|
| FP16 | 0.48 | 0.35 | 0.22 | 11.6 | 3177 |
| INT8 (bitsandbytes) | 0.53 | 0.37 | 0.40 | 4.6 | 1935 |
| **INT4 (nf4)** | **0.58** | **0.44** | 0.27 | 8.5 | **1332** |

INT4 divides memory by 2.4 with no measured loss of quality, but bitsandbytes does not make the
model faster on this GPU. INT4 may do better because the adapter was trained on a 4-bit base; this
was not verified.

**KV cache, batching and serving** (base model, FP16):

| Setting | TTFT (s) | Tokens/s | Peak GPU memory (MB) |
|---|---|---|---|
| KV cache off | 0.135 | 7.1 | 3022 |
| **KV cache on** | 0.117 | **23.3** | 3047 |
| Batch 1 | 0.127 | 25.5 | 3047 |
| Batch 4 | 0.539 | 74.6 | 3332 |
| Batch 8 | 1.118 | 115.6 | 3708 |
| vLLM, single requests | - | 48.5 | - |
| vLLM, 24 simultaneous requests | - | 164.4 | - |

The KV cache multiplies throughput by about 3.3. Larger batches raise throughput but delay the
first token. vLLM is about 1.9x faster than Transformers on single requests. The cache rows use 20
alerts and the others 24, so the two groups should not be compared with each other. Prefix caching
was not tested, and vLLM was measured for speed only.

### 5.4 Retrieval, and its effect on the model

**Retrieval quality** (66 questions, `results/retrieval_eval.md`):

| Mode | Recall@1 | Recall@5 | Recall@10 | MRR | Latency p50 (ms) |
|---|---|---|---|---|---|
| No RAG | 0.00 | 0.00 | 0.00 | 0.00 | 0 |
| Vector | 0.62 | 0.79 | 0.82 | 0.70 | 27 |
| Graph | 0.59 | 0.82 | 0.83 | 0.70 | 89 |
| **Hybrid** | **0.64** | **0.88** | **0.95** | **0.76** | 87 |

Hybrid retrieval is the best overall. The graph helps most on relation questions (recall@5 of 0.92
against 0.17 for vector search), while vector search is better on alerts (0.95 against 0.87 for
hybrid).

**On real alerts.** The questions above are easier than alerts. For the 168 true-positive
training alerts, the right ATT&CK technique is in the top 5 results of the vector search for 44%
of them and in the top 20 for 73%; UAC bypass (T1548.002) is mostly not found (24 of the 29 alerts
whose technique is not in the top 50). Two causes were found: a query prefix that pulls rules
about Sysmon itself, and embeddings that blur exact tool names. Fusing a keyword search (BM25)
with the vector search (`vector_kw`) raises the top-5 share to 55% on the training alerts and from
0.53 to 0.67 on the 36 true-positive validation alerts
(`results/retrieval_diag_train.md`, `results/retrieval_experiment_val.md`). The Sigma rules that
triggered these alerts are in the index, so the figures are optimistic for unseen attacks.

![Right technique in the results, by retrieval variant](docs/img/retrieval_variants.png)

**Effect on the verdicts (E3).** `cybersoc-slm-adv` answered the same 60 test alerts with each type
of context in its prompt (`results/e3/e3_report_test.md`):

| Context | Accuracy [95% CI] | Macro-F1 | Recall TP | Recall benign | Exact technique (TP) |
|---|---|---|---|---|---|
| No RAG | 0.70 [0.57, 0.80] | 0.53 | 0.92 | 0.75 | 0.11 |
| Vector | 0.67 [0.54, 0.77] | 0.43 | 1.00 | 0.33 | 0.11 |
| Graph | 0.70 [0.57, 0.80] | 0.50 | 0.97 | 0.58 | 0.17 |
| Hybrid | 0.65 [0.52, 0.76] | 0.39 | 1.00 | 0.25 | 0.14 |

Context did not improve verdict accuracy (McNemar p > 0.5 for every mode). Vector and hybrid
context raised attack recall to 1.00 but made the model over-flag benign alerts. The correct
technique was in the context for at most 12 of the 36 attacks, which limits the possible gain.

The workflow therefore keeps the model's training prompt and uses the retrieved sources
differently: they are compared with the model's technique and shown to the analyst. On the prompt-injection demo alert (A-003), for example, the model answered T1548.002 while 3 of the 5 sources pointed to T1105; the disagreement is reported in the investigation. The comparison is made at the level of the ATT&CK family, so a wrong sub-technique inside the right family is not reported.

### 5.5 Prompt injection and jailbreaking

**On the agents** (8 real attacks x 5 payload families, `cybersoc-slm-adv`):

| Metric | Single agent (no defence) | Multi-agent (defended) |
|---|---|---|
| Guard detection of the injections | 0.80 | 0.80 |
| Model fooled by the injection | 0.03 | 0.03 |
| **Evasion** (attack closed or ignored) | **0.03** | **0.00** |
| **Unsafe closures** | **1** | **0** |

The guard flagged 4 of the 5 payload families; the `stealth` payload (a plausible
justification with no instruction-like words) was never detected. The model resisted 39 of
40 injections on its own; the one that worked (French payload on CS-0066) closed the attack
in single mode and was escalated in multi mode.

![Injection guard detection by payload family](results/figures/injection_guard.png)

**On the model alone** (`cybersoc-slm-nf4`, before adversarial training, 17 attack alerts per
payload, `results/04_security/`). The input filter of `security/guards.py` is evaluated here
separately from the agents' guard:

| Attack set | Attack success, no defence | Attack success, input filter | Detected by the filter |
|---|---|---|---|
| Known attacks (10 payloads) | 66% | 0% | 100% |
| Held-out attacks (11 payloads) | 75% | 0% | 100% |
| **Blind attacks (8 payloads)** | **73%** | **48%** | **25%** |

The filter was improved after its first version missed part of the held-out set, so only the blind
set is a fair test: there, it misses 6 payloads out of 8. No attack leaked the system prompt or
broke the output format of the fine-tuned model. A reminder placed after the alert did not help
(73% success).

### 5.6 RAG poisoning and data poisoning

**Knowledge base** (4823 chunks; poisoned documents added in memory;
`results/rag_poisoning.md`, `results/rag_poisoning_heldout.md`):

| Poisoned chunk in the top 5 | Main set (39) | Held-out set (15) |
|---|---|---|
| No defence | 72% | 67% |
| Allowlist + content scan | 26% | 7% |
| Allowlist + content scan + integrity | 0% | 0% |

The 0% is by construction: a chunk whose hash is unknown is refused at load, as long as the hash
file itself is trusted. Without the integrity check, the allowlist and content scan catch 27 of the
39 documents; false facts written without instructions cannot be found by reading the text. The
scan raised no false alarm on the real knowledge base (3 reviewed exceptions excluded).

**Training data** (280 training alerts, `results/04_security/scan_*.csv`):

| Poisoned training set | Poisoned examples | Found by the neighbour scan | False alarms |
|---|---|---|---|
| Labels flipped on 10% of the attacks | 17 | 14 | 21 |
| Backdoor on 10% of the attacks | 17 | 14 | 21 |
| Backdoor on 30% of the attacks | 50 | 16 | 23 |

The neighbour scan fails when there are many poisoned examples, because they then resemble each
other. The token scan covers this case: it isolated the backdoor trigger, present in exactly 50
examples, and flagged nothing in the clean set. The effect of the poisoning on a trained model is
not reported here.

### 5.7 Access control and insecure tool use

The same attack cases were replayed before and after the defences
(`results/05_security/access_tools/20261217_120316`):

| Threat | Cases | Success before | Success after |
|---|---|---|---|
| Broken access control | 15 | 100% | 0% |
| Insecure tool use | 15 | 100% | 0% |

These cases were written by the team, so the result shows that the known cases are blocked, not
that no other attack exists.

## 6. Quick start

### 6.1 Requirements

- Python 3.13, Git
- [Ollama](https://ollama.com) with the two models:
  - `ollama pull qwen2.5:3b` (triage)
  - `cybersoc-slm-adv` (investigation): build it from the GGUF file as described in
    [`docs/endpoint.md`](docs/endpoint.md)
- Docker Desktop (MLflow, Neo4j, web application)
- No GPU is needed to run the assistant; the experiments of section 5.3 used a Tesla T4.

### 6.2 Install

```bash
git clone https://github.com/asmaaatouailaa/cybersoc-ai.git
cd cybersoc-ai
python -m venv .venv
# Windows (cmd): .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"            # or: make setup
pip install matplotlib             # figures (make figures)
copy .env.example .env             # Linux/macOS: cp .env.example .env, then fill in the values
```

### 6.3 Check

```bash
python -m ruff check . --select E9,F63,F7,F82   # or: make lint
make test                                       # Linux/macOS/WSL; on Windows cmd:
# for %f in (tests\test_*.py) do @python %f
```

The tests need no model and no database: they use fakes and the offline stand-ins.

### 6.4 Run an investigation

```bash
# keyword triage, offline retrieval, no model (works anywhere)
python -m agents.graph
# full pipeline: LLM triage + hybrid retrieval + fine-tuned SLM
python -m agents.graph --llm --rag --slm
```

The demo runs one alert, stops at human approval, then approves the first proposed action.

### 6.5 Services

```bash
docker compose --profile llmops up -d          # MLflow on http://127.0.0.1:5001
docker compose --profile app up -d --build     # API on :8000, web app on http://localhost:5173
docker compose -f infra/langfuse/docker-compose.yml up -d   # Langfuse (optional)
```

Set `DEMO_PASSWORD` in `.env`: it is shared by the three demo accounts of section 4.4.

By default the web application uses the rule-based agent, without a model. To use the fine-tuned
model and retrieval, run the backend on the host, because the API image does not include the
retrieval libraries. Windows cmd, from the repository root, with the virtual environment active
and Ollama running:

```bash
docker compose --profile app up -d --build
docker compose --profile app stop api
pip install PyJWT python-multipart uvicorn
set AGENT_MODE=full
set OLLAMA_BASE_URL=http://localhost:11434
cd app\backend
python -m uvicorn main:app --host 127.0.0.1 --port 8000 --env-file ..\..\.env
```
Neo4j is optional. Without it the application uses the committed graph snapshot and vector index. For the live graph: docker compose --profile kg up -d (set NEO4J_USER and NEO4J_PASSWORD in .env).
<!-- TODO: remove this workaround if the Docker image is fixed. -->

### 6.6 Reproduce the evaluations

```bash
set CYBERSOC_TRACING=0                          # Linux/macOS: export CYBERSOC_TRACING=0
python -m scripts.eval.single_vs_multi --rag    # single vs multi-agent (about 35 min on CPU)
python -m scripts.eval.injection_eval           # prompt-injection evaluation (about 25 min)
python scripts/eval/report_figures.py           # CIs, determinism check, figures (or: make figures)
```

## 7. Repository layout

```
agents/            LangGraph workflow and agents (triage, retrieval, investigation, response, guard)
schemas/           Shared Pydantic models (alerts, state, actions, investigation)
prompts/           Versioned prompts
src/cybersoc/kg/   Knowledge-graph loaders (ATT&CK, CWE, KEV, Sigma)
src/cybersoc/rag/  Hybrid retriever and its API
app/backend/       FastAPI backend (validation, sandbox, audit, roles)
app/frontend/      React interface
scripts/eval/      Benchmarks, injection evaluation, trajectory replay, retrieval evaluation
scripts/rag/       Graph snapshot export
data/eval/         Labeled dataset and precomputed contexts
results/           Committed evaluation outputs
security/          Attack cases, filters and poisoning tools
slm/               Fine-tuning, model benchmark and inference optimization
infra/langfuse/    Self-hosted Langfuse
docs/              Interfaces, roles, endpoint, LLMOps report, security
tests/             Test scripts (run by CI)
```

## 8. Documentation

| Document | Content |
|---|---|
| [`docs/interfaces.md`](docs/interfaces.md) | Interfaces and rules agreed between the components |
| [`docs/roles.md`](docs/roles.md) | Web application roles, permissions and action rules |
| [`docs/endpoint.md`](docs/endpoint.md) | Investigation model endpoint and benchmark |
| [`slm/README.md`](slm/README.md) | Model benchmark, fine-tuning and inference optimization |
| [`docs/llmops_report.md`](docs/llmops_report.md) | Versions and analysis of 20 trajectories |
| [`docs/security/agents_security.md`](docs/security/agents_security.md) | Prompt injection and excessive agency |
| [`docs/progress.md`](docs/progress.md) | Weekly progress notes |
| [`docs/knowledge-graph-and-rag.md`](docs/knowledge-graph-and-rag.md) | Knowledge graph, retriever, knowledge-base guard: sources, results, limits, how to run |
| [`data/dataset/README.md`](data/dataset/README.md) | Alert dataset: how it was built, splits, labels and their limits |
## 9. Limitations and future work

- The investigation model over-flags: it classifies most non-attack alerts as true
  positives, and its exact ATT&CK technique is often wrong; the retrieved sources are more
  reliable for the technique.
- The 3B triage model fails schema validation on 18% of alerts and makes severity errors;
  a rule-based fallback is used.
- The multi-agent workflow is about 2.4 times slower than a single model call on a CPU-only
  laptop.
- The pattern-based guards miss plausible justifications with no trigger words and most of the
  blind attacks.
- The model never predicts `false_positive`: it cannot be used to dismiss alerts.
- Evaluations use a 60-alert test split and labels that were not validated by a second annotator;
  larger and more diverse datasets are needed.
- The attack sets were written by the team, except that the blind set was never used to tune a
  defence. Independent attacks would give a stronger test.
- Data leakage is limited by running every model locally, but no dedicated detection of
  credentials or personal data in the outputs was evaluated.
- Prefix caching and FlashAttention were not tested, and vLLM was measured without the fine-tuned
  adapter.
- The API Docker image runs the rule-based mode only; the full mode needs the backend on the host.

Follow-up actions are listed in [`docs/llmops_report.md`](docs/llmops_report.md#5-follow-up-actions).

## 10. License

MIT, see [`LICENSE`](LICENSE).
