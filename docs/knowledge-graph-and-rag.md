# Knowledge graph and hybrid RAG

Author: Soukaina Zahti. This page describes the "memory" of CyberSOC AI: the labeled alert
dataset, the knowledge graph, the retriever, the guard that protects the knowledge base, and how
they appear in the web application. The team overview is in the main [`README.md`](../README.md);
the dataset has its own page, [`data/dataset/README.md`](../data/dataset/README.md).


## 1. What was built

| Part | What it is | Where |
|---|---|---|
| Knowledge graph | Neo4j graph of ATT&CK, CWE, CISA KEV and Sigma rules: 7,675 nodes, 27,052 relationships | `src/cybersoc/kg/` |
| Vector index | 4,823 text chunks embedded with `bge-small-en-v1.5`, stored as local files | `data/processed/vector/`, `src/cybersoc/rag/build_vector_index.py` |
| Offline graph snapshot | Profile of each of 704 techniques, so the graph can be used without a running database | `data/processed/graph/graph_snapshot.json.gz`, `scripts/rag/export_graph_snapshot.py` |
| Retriever | Five modes: `none`, `vector`, `graph`, `hybrid`, `vector_kw` | `src/cybersoc/rag/retriever.py` |
| Keyword search | BM25 index built in memory from the verified chunks | `src/cybersoc/rag/lexical.py` |
| Knowledge-base guard | Allowlist, integrity hashes and content scan; the retriever refuses to start on a modified index | `src/cybersoc/rag/kb_guard.py` |
| Live graph in the app | The graph panel reads Neo4j for each alert (snapshot if Neo4j is off) | `app/backend/kg_live.py`, route `GET /kg/{alert_id}` |
| Live alert feed (demo) | Sends dataset alerts, without their labels, to the running app | `app/backend/ingest.py`, `scripts/feed_alerts.py` |

### 1.1 The knowledge graph

![Neo4j database information and node counts](img/kg_node_types.png)

| Node type | Count | Source |
|---|---|---|
| Rule (Sigma) | 3,161 | Sigma rules |
| CVE | 1,760 | CISA Known Exploited Vulnerabilities |
| CWE | 969 | CWE catalogue |
| Software | 842 | ATT&CK |
| Technique | 706 | ATT&CK (techniques and sub-techniques) |
| Group | 178 | ATT&CK |
| Mitigation | 44 | ATT&CK |
| Tactic | 15 | ATT&CK |

Relationship types: `USES`, `DETECTS`, `MITIGATES`, `SUBTECHNIQUE_OF`, `CHILD_OF`, `PART_OF`,
`HAS_WEAKNESS`.

![Neighbourhood of T1059.001 (PowerShell) in Neo4j](img/kg_t1059_001.png)

Sources, read from `data/raw/` by the loaders (this folder is not committed):

| Data | File | Version |
|---|---|---|
| MITRE ATT&CK Enterprise (STIX) | `enterprise-attack.json` | v20.2 |
| CWE catalogue | `cwec_v4.20.xml` | 4.20 |
| CISA Known Exploited Vulnerabilities | `kev.json` | catalogue (download date not recorded) |
| Sigma rules | `sigma/rules/**/*.yml` | 2026-11-04 |

Only Sigma rules, ATT&CK techniques and CWE weaknesses are in the vector index (3,161 + 706 +
956 = 4,823 chunks). The CVE nodes are in the graph only.

### 1.2 Alert entities in the application

The graph stored in Neo4j describes knowledge, not events. The alert-level entities (Alert, Host,
User, IP) are not stored: `kg_live.py` builds them for each alert from the investigation result
and links them to the techniques found in the evidence (`USES_TECHNIQUE`, `ON_HOST`, `LOGGED_ON`,
`CONNECTED_TO`), next to the related rules, mitigations, groups and software read from Neo4j.
File, process and vulnerability-to-technique links are not modelled (see section 6).

## 2. Retrieval modes

| Mode | What it does |
|---|---|
| `none` | No retrieval (reference). |
| `vector` | Nearest chunks by BGE embedding. |
| `graph` | Vector search first; the hits are then expanded through the knowledge graph. The kind of question (technique, rule, mitigation, group…) decides which graph results come first, followed by one anchor technique from the vector hits and the remaining graph results. If there is nothing to expand, it returns the vector results. |
| `hybrid` | The same graph expansion, with the vector results and the graph results fused by reciprocal-rank fusion after the results that match the kind of question. |
| `vector_kw` | Reciprocal-rank fusion of the vector top 50 and the BM25 keyword top 50. Added after the diagnosis in section 3.2. |

`graph` and `hybrid` need Neo4j: if it cannot be reached, they return the vector results with a
warning.

The web application's agent uses `vector` with k = 5. `vector_kw` is available but is not the
default.

Every chunk returned is labelled `untrusted` in the interface: retrieved text is data for the
analyst, never an instruction for a model.

## 3. Results

The test split is never used to tune retrieval. Tuning and diagnosis use the training split, and
the validation split is used for checks.

### 3.1 Benchmark of 66 questions

From `results/retrieval_eval.md`.

| Mode | Recall@1 | Recall@5 | Recall@10 | MRR | Latency p50 (ms) |
|---|---|---|---|---|---|
| No RAG | 0.00 | 0.00 | 0.00 | 0.00 | 0 |
| Vector | 0.62 | 0.79 | 0.82 | 0.70 | 27 |
| Graph | 0.59 | 0.82 | 0.83 | 0.70 | 89 |
| Hybrid | 0.64 | 0.88 | 0.95 | 0.76 | 87 |

The graph helps most on relation questions (recall@5 of 0.92 against 0.17 for vector search).
Vector search is better on questions built from alerts (0.95 against 0.87 for hybrid).

### 3.2 On real alerts: where retrieval fails

The benchmark questions are easier than real alerts, so I measured retrieval on the labeled
alerts: for each true-positive alert in the training split (168 alerts), is the gold ATT&CK
technique among the results of the `vector` mode? (`scripts/eval/diagnose_retrieval.py`,
`results/retrieval_diag_train.md`.)

| Rank of the gold technique | Share of alerts |
|---|---|
| Top 1 | 0.15 |
| Top 3 | 0.29 |
| Top 5 | 0.44 |
| Top 10 | 0.59 |
| Top 20 | 0.73 |
| Top 50 | 0.83 |

Of the 168 alerts, 65 have the technique between ranks 6 and 50 and 29 do not have it in the top 50
at all; 24 of those 29 are T1548.002 (UAC bypass). Two causes were found:

- The query starts with "Sysmon process creation.", which pulls rules about Sysmon itself.
- The embedding blurs exact tool names such as `Akagi.exe` or `winSAT.exe`, which are what
  identify a UAC bypass.

Adding BM25 keyword search to the vector search (`vector_kw`) gave the following result
(`scripts/eval/experiment_retrieval.py`, `results/retrieval_experiment_train.md` and `_val.md`).

![Share of alerts with the right technique in the results, by retrieval variant](img/retrieval_variants.png)

The Sigma rules that triggered these alerts are themselves in the index, so these numbers are
optimistic for attacks the rules were not written for. Keyword search is a clear gain, but
retrieval is still the weakest part of the system.

### 3.3 Effect on the model

Retrieved context did not improve the investigation model's verdicts (test split, McNemar p > 0.5
for every mode; table in the main README, section 5.4). On the 36 true-positive validation alerts,
the model `cybersoc-slm-adv` finds the exact technique 3 times without context and 7 times with
vector context. A model retrained with context (`cybersoc-slm-ctx`) also reached 7 of 36 with
context, found 0 of 36 without it, and missed more attacks, so it was not kept (`results/e3_ctx/`).

For this reason the application does not put retrieved text in the model's prompt. It uses the
sources afterwards, to compare them with the technique the model gave, and shows them to the
analyst.

![Investigation page of A-003 with the sources check](img/investigation_sources.png)

### 3.4 Knowledge-base poisoning

Poisoned documents were added in memory and the share of searches with a poisoned chunk in the top 5
was measured (`results/rag_poisoning.md`, `results/rag_poisoning_heldout.md`).

| Poisoned chunk in the top 5 | Main set (39 documents) | Second set (15 documents) |
|---|---|---|
| No defence | 72% | 67% |
| Allowlist + content scan | 26% | 7% |
| Allowlist + content scan + integrity | 0% | 0% |

The second set is **not an unbiased test**: the scan was adjusted after it missed part of this set
(it caught 40% before tuning), so the 7% is a development result. A fair test needs documents
written by someone else, and was not run. The 0% with integrity is by construction: a chunk whose
hash is unknown is refused, as long as the hash file itself is trusted. False facts written without
instructions cannot be found by reading the text.

## 4. In the web application

- **Graphe tab:** pick an alert; the nodes linked to it are drawn from Neo4j, with filters by node
  type and a detail panel. The response has a `source` field, `neo4j` or `snapshot`.
- **Investigation tab:** the "Sources citées" and "Éléments d'appui" panels list the retrieved
  rules and techniques with their score, and the note "RAG sources point to T… not to the SLM
  technique" when the sources disagree with the model.
- **Demo feed:** `python scripts/feed_alerts.py --n 6 --every 10` sends dataset alerts to
  `POST /alerts` (administrator only; unknown fields such as labels are refused). The truth is
  printed in the terminal only, never sent.

<!-- Add when the screenshot exists: ![Graph tab](img/graph_tab.png) -->

## 5. How to run it

Without Neo4j (default, nothing to start): the vector index and the snapshot are in the
repository, so the retrieval used by the application (`vector`) works offline. The `graph` and
`hybrid` modes need Neo4j and fall back to `vector` without it. The graph panel then reports
`source: snapshot`.

```bash
python tests/test_retriever.py       # retrieval tests (also: test_vector_kw.py, test_kg_live.py)
python -m cybersoc.rag.kb_guard --verify   # integrity check of the knowledge base
make data                            # rebuild the vector index (needs data/raw)
```

With Neo4j (live graph):

```bash
docker compose --profile kg up -d     # standard neo4j:5 image; set NEO4J_USER / NEO4J_PASSWORD in .env
make kg-check                         # tests the connection
```

Filling a new database needs the raw files of section 1.1 in `data/raw/` and the loaders in
`src/cybersoc/kg/`, run from the repository root: `load_nodes.py` before `load_relationships.py`
(ATT&CK), then `load_sigma.py`, `load_cwe.py` and `load_kev.py`. `make kg` does the opposite: it
exports the offline snapshot from a running Neo4j.

Experiments (training and validation splits only):

```bash
python scripts/eval/experiment_retrieval.py --split val
```

## 6. Status, limits and future work

### 6.1 What works today

- **Knowledge graph:** 7,675 nodes and 27,052 relationships built from four public sources
  (ATT&CK, CWE, CISA KEV, Sigma), loaded in Neo4j, and also usable offline from a snapshot that is in
  the repository.
- **Retrieval:** five modes. Hybrid reaches a recall of 0.88 at 5 and 0.95 at 10 on the
  66-question benchmark. On real alerts, adding keyword search raised the share of alerts with the
  right technique in the top 5 from 44% to 55% (training) and from 53% to 67% (validation).
- **Failure analysis:** the retrieval failures on real alerts were measured, their two causes
  were found (the query prefix and exact tool names), and one was fixed with keyword search.
- **Protected knowledge base:** poisoned chunks are refused at load (0% reach the top 5 with the
  integrity check), and the retriever will not start on a modified index.
- **In the application:** each alert has a graph read live from Neo4j, the cited sources are
  shown and marked as untrusted, the model's technique is compared with them, and a feed script
  sends new alerts without their labels for the demo.
- **Method:** the test split was never used to tune retrieval, and the results that are
  development results (section 3.4) are labelled as such.

### 6.2 Known limits

- **Retrieval on real alerts is the weakest link.** With keyword search the right technique is in
  the top 5 for 55% of training alerts, and UAC bypass (T1548.002) is mostly not found. The
  application still uses `vector`, because `vector_kw` was not tested inside the application in
  time.
- **The check of the model's technique works at the level of the ATT&CK family.** It flags a
  technique whose family (for example T1059) is absent from the retrieved sources, but not a wrong
  sub-technique inside the right family: on A-001 the model answered T1059.002 (AppleScript) while
  the retrieved rules said T1059.001, and nothing was reported. The sources remain visible to the
  analyst.
- **The second poisoning set is a development result.** An independent test with documents written
  by someone else was not run.
- **The graph describes knowledge, not events.** Alert, host, user and IP nodes are built per
  alert in the application and are not stored.
- **The false-positive class is too small in the dataset** (about 12 recordings, similar to benign
  activity), so no model recognises it. See the dataset page.

### 6.3 Future work

- Link CVE and CWE nodes to techniques (a path through CAPEC is possible), and add File and
  Process nodes.
- Cover the 345 of 3,161 Sigma rules (11%) that carry no ATT&CK tag, so the graph can reach them.
- Make `vector_kw` the application's default after testing it there, and add a reranker.
- Add a text-to-Cypher interface for free questions to the graph.
- Test the knowledge-base guard with documents written by an independent person.
- Record more false-positive alerts.