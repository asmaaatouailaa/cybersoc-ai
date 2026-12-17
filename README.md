# CyberSOC AI

An agentic assistant for a Security Operations Center (SOC). It takes a SIEM alert,
triages it, retrieves threat-intelligence context, investigates it with a fine-tuned small
language model, and proposes a guarded response that a human analyst approves before
anything is executed.

Graduate team project, Master Sécurité IT & Big Data, FST Tanger (2026).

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
| Soukaina Zahti | Data, knowledge graph, hybrid RAG | 400-alert labeled dataset, Neo4j knowledge graph (ATT&CK, CWE, KEV, Sigma), hybrid retriever and graph snapshot, retrieval evaluation |
| Lina El Bahrani | Small language models | QLoRA fine-tuning of Qwen2.5-1.5B on SOC alerts, adversarial version against hidden instructions, GGUF export and Ollama endpoint, model benchmark |
| Botaina Ahadri | Web application, automated response | FastAPI backend and React interface, JWT roles, `validate_action` and `execute_sandbox`, audit log, Docker setup |

Security responsibilities were split by layer: RAG poisoning and indirect prompt injection
(Soukaina), jailbreaking and training-data poisoning (Lina), prompt injection and excessive
agency (Asmaa), broken access control and insecure tool use (Botaina).

## 4. Components

### 4.1 Data, knowledge graph and retrieval

- Dataset: `data/eval/soc_alerts_labeled.jsonl`, 400 labeled alerts (verdict, ATT&CK
  technique, recommended and acceptable actions) with train/test splits; the 60-alert test
  split is used by every evaluation.
- Knowledge graph: loaders in `src/cybersoc/kg/` (ATT&CK nodes and relationships, CWE, CISA
  KEV, Sigma rules) into Neo4j; an offline graph snapshot is exported for use without a
  running database (`make kg`).
- Hybrid retriever: `src/cybersoc/rag/` (BGE embeddings + graph), exposed in Python and over
  HTTP (`/retrieve`, technique profile endpoint). Retrieval evaluation: `make eval`.

### 4.2 Investigation model

- `cybersoc-slm-adv`: Qwen2.5-1.5B fine-tuned with QLoRA on the training split, then trained
  again on alerts containing hidden instructions; exported to GGUF and served by Ollama.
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

FastAPI backend (`app/backend/`) and React interface (`app/frontend/`): incidents,
investigation, knowledge-graph exploration, approvals and audit screens. Roles (analyst,
approver, administrator) with JWT authentication; actions go through `validate_action`
(allowlist, known targets, protected assets) and `execute_sandbox` (simulation only). See
[`docs/roles.md`](docs/roles.md).

### 4.5 LLMOps

- MLflow (experiment tracking, `docker compose --profile llmops up -d`, port 5001): every
  benchmark run logs its parameters, metrics and artifacts.
- Langfuse (tracing, `infra/langfuse/`): traces of each agent call.
- Versions of the models, prompts, dataset and retrieval pipeline, and the analysis of 20
  trajectories: [`docs/llmops_report.md`](docs/llmops_report.md).
- Trajectory replay: `python -m scripts.eval.replay_trajectory <results folder> <alert id>`.

### 4.6 Security

Prompt injection and excessive agency in the agent layer: threat model, defences, tests and
evaluation in [`docs/security/agents_security.md`](docs/security/agents_security.md).

## 5. Results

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

### 5.2 Prompt-injection evaluation (8 real attacks x 5 payload families)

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

### 5.3 Investigation model

On the test split, the first fine-tuned model (`cybersoc-slm-nf4`) reached an accuracy of
0.63 and a macro-F1 of 0.50 (see `docs/endpoint.md` for the full benchmark).

## 6. Quick start

### 6.1 Requirements

- Python 3.13, Git
- [Ollama](https://ollama.com) with the two models:
  - `ollama pull qwen2.5:3b` (triage)
  - `cybersoc-slm-adv` (investigation): build it from the GGUF file as described in
    [`docs/endpoint.md`](docs/endpoint.md)
- Docker Desktop (MLflow, Neo4j, web application)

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
| [`docs/llmops_report.md`](docs/llmops_report.md) | Versions and analysis of 20 trajectories |
| [`docs/security/agents_security.md`](docs/security/agents_security.md) | Prompt injection and excessive agency |
| [`docs/progress.md`](docs/progress.md) | Weekly progress notes |

## 9. Limitations and future work

- The investigation model over-flags: it classifies most non-attack alerts as true
  positives, and its exact ATT&CK technique is often wrong; the retrieved sources are more
  reliable for the technique.
- The 3B triage model fails schema validation on 18% of alerts and makes severity errors;
  a rule-based fallback is used.
- The multi-agent workflow is about 2.4 times slower than a single model call on a CPU-only
  laptop.
- The pattern-based injection guard misses plausible justifications with no trigger words.
- Evaluations use a 60-alert test split; larger and more diverse datasets are needed.

Follow-up actions are listed in [`docs/llmops_report.md`](docs/llmops_report.md#5-follow-up-actions).

## 10. License

MIT, see [`LICENSE`](LICENSE).
