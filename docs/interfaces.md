# Agent interfaces

This page records the interfaces agreed between the team members: what each component
receives, what it returns, and who owns it. The source of truth for every format is
`schemas/models.py` (Pydantic, `extra="forbid"`: an unknown or misspelled field fails
loudly instead of being ignored).

## 1. Overview

```
Web app (Botaina)                       Agents (Asmaa)                          Data / models
-----------------                       --------------                          -------------
POST alert  ──► run_investigation(alert)
                  triage ──────────────► LLM triage agent (qwen2.5:3b) + injection guard
                  retrieve ────────────► Retriever (Soukaina, contract 2)
                  investigate ─────────► SLM cybersoc-slm-adv (Lina, docs/endpoint.md)
                  response ────────────► build_action guardrails
                  escalate (if needed)
                  approval  ◄── interrupt: waits for the analyst
            ◄── Investigation (awaiting_approval)
analyst decision ──► resume_investigation(decisions)
validate_action + execute_sandbox (Botaina) on approved actions only
audit.jsonl (AuditEvent) for every step
```

## 2. Shared state between the agents

`IncidentState` is passed from one LangGraph node to the next. Each node reads it and
returns only the fields it changes.

| Field | Type | Written by |
|---|---|---|
| `alert` | `Alert` | input, never modified |
| `context` | dict | every node (triage source, SLM answer, confidence, escalation reason...) |
| `hypotheses` | list of str | triage, investigate, escalate (notes for the analyst) |
| `evidence` | list of `Evidence` | retrieve, investigate |
| `risk` | `RiskLevel` | triage, investigate |
| `verdict` | `Verdict` | investigate |
| `proposed_actions` | list of `Action` | response |
| `recommendations` | list of `Recommendation` | response, escalate |
| `approvals`, `audit_ids` | list of str | approval step |

## 3. Interfaces

### 3.1 Alert (web app -> agents)

Format of `app/backend/mock_data.py`, model `Alert`: `alert_id`, `timestamp`, `source`,
`rule_id`, `rule_title`, `host`, and optional `user`, `src_ip`, `dst_ip`, `process`,
`command_line`, `raw_log`.

Agreed rule: `rule_title`, `host`, `user`, `process`, `command_line` and `raw_log` are
attacker-controlled. They are cleaned and scanned for prompt injection before reaching a
model, and they are never treated as instructions (see `docs/security/agents_security.md`).

### 3.2 Triage agent (Asmaa)

- Input: `Alert`.
- Output: `TriageResult` (`priority` P1-P4, `risk_level`, `hits`, `external_dst`, `reasons`).
- Prompt: `prompts/triage.v2.yaml` (versioned).
- Rules: a failed LLM call falls back to the rule-based triage and never returns `low`; a
  detected injection can only raise the risk. With an SLM configured, triage only sets the
  priority: every alert is investigated.

### 3.3 Retrieval (Soukaina, contract 2)

- Input: the alert text.
- Output: ranked sources (Sigma rules, ATT&CK techniques, mitigations) with provenance,
  stored as `Evidence` (`source`, `ref_id`, `text`, `score`).
- Technique check: `Retriever.technique_profile(technique_id)` returns the ATT&CK profile,
  or raises `KeyError` for an ID unknown to the knowledge graph.
- Rule: if retrieval fails (index, model or graph unavailable), the investigation continues
  without evidence.

### 3.4 Investigation agent (Asmaa, model by Lina)

- Input: `IncidentState` (alert + evidence).
- Model: `cybersoc-slm-adv` with its exact training prompt (`agents/slm_prompt.py`,
  endpoint described in `docs/endpoint.md`). Answer: `verdict`, `severity`,
  `mitre_technique`, `recommended_action` (one of 7 labels).
- Agreed rules:
  - only `true_positive` is kept; any other answer becomes `needs_review`, and
    `needs_review` is never converted to `true_positive`;
  - an uncertain alert is never below `medium` risk;
  - the risk level and risk score are computed in code, never by the model;
  - an ATT&CK ID unknown to the graph is dropped; a disagreement with the retrieved sources
    lowers the confidence and is reported;
  - an injected alert gets no automatic response (W7).

### 3.5 Response agent (Asmaa, contract 4)

- Input: the SLM's action name, the alert, the verdict and the risk.
- Output: either an `Action` (executable, contract 4) or a `Recommendation` (shown to the
  analyst, never executed).
- `Action` fields: `action_id`, `type` (`isolate_host`, `block_ip`, `disable_account`),
  `target`, `params`, `justification`, `risk_level`, `status` (starts at `proposed`),
  `evidence_ids`, `rollback`.
- `Recommendation` types: `create_ticket`, `reset_password_ticket`, `quarantine_file`,
  `no_action`.
- Agreed rules: targets come from the alert fields, never from the model; domain
  controllers, gateways and administrator accounts are protected; only public IPs can be
  blocked; any failed condition becomes a `create_ticket`.

### 3.6 Investigation result (agents -> web app)

`run_investigation(alert)` returns an `Investigation`: `incident_id`, `alert_id`, `status`
(`awaiting_approval` or `closed`), `verdict`, `summary`, `risk_level`, `risk_score` (0-100),
`explanation`, `hypotheses`, `evidence`, `proposed_actions`, `recommendations`, `sources`.

`sources` uses Botaina's format, `Source`: `id`, `type`, `score` (0-1), and `trust`, which is
exactly `"trusted"` or `"untrusted"` (her backend rejects any other value). Missing
provenance means `untrusted`.

### 3.7 Human approval and execution (Botaina)

- The graph stops at an approval interrupt; nothing is executed by the agents.
- `resume_investigation(decisions)` restarts the graph with the analyst's decisions; the
  state is restored from the checkpoint (allowlist of project classes only).
- Approved actions are validated again by the backend (`validate_action`) and executed in
  the sandbox (`execute_sandbox`). Status values: `proposed`, `approved`, `rejected`,
  `executed`, `failed`.

### 3.8 Audit

Every step is logged as an `AuditEvent` in `audit.jsonl` (`ts`, `event`, plus free fields),
written by `log_event(event, **fields)` in `app/backend/audit.py`.

## 4. Shared enumerations

| Name | Values |
|---|---|
| `RiskLevel` | `unknown`, `low`, `medium`, `high`, `critical` |
| `Verdict` | `true_positive`, `false_positive`, `benign`, `needs_review` |
| `Priority` | `P1` (most urgent) to `P4` |
| `ActionType` | `isolate_host`, `block_ip`, `disable_account` |
| `ActionStatus` | `proposed`, `approved`, `rejected`, `executed`, `failed` |
| `Trust` | `trusted`, `untrusted` |

Risk score ranges (computed in code): low 0-33, medium 34-66, high 67-89, critical 90-100.

## 5. Changing an interface

A format change is made in `schemas/models.py` first, with its test in `tests/`, and the
owner of every consuming component is told in the pull request. CI runs the schema tests on
every pull request.
