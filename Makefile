.RECIPEPREFIX := >
PYTHON ?= python

.PHONY: setup demo lint lint-all test data kg kg-check eval figures

## Install the project + dev tools (pytest, ruff)
setup:
>$(PYTHON) -m pip install -e ".[dev]"

## Run Asmaa's traced agent demo (triage -> investigate)
demo:
>$(PYTHON) agent_demo.py

## Lint: real errors only (same as CI)
lint:
>$(PYTHON) -m ruff check . --select E9,F63,F7,F82

## Lint: full style report (not blocking)
lint-all:
>$(PYTHON) -m ruff check .

## Run the test scripts one by one (same as CI)
test:
>for f in tests/test_*.py; do echo "=== $$f"; $(PYTHON) "$$f" || exit 1; done

## Data: build the vector index (ATT&CK, CWE, Sigma chunks) + self-test
data:
>$(PYTHON) src/cybersoc/rag/build_vector_index.py

## KG: export the offline graph snapshot from Neo4j (Neo4j must be running)
kg:
>$(PYTHON) scripts/rag/export_graph_snapshot.py

## KG: check the live graph connection
kg-check:
>$(PYTHON) src/cybersoc/rag/retriever.py --check

## Eval: precompute contexts for the 400 alerts x 4 modes (E3), score retrieval, then build the figures
eval:
>$(PYTHON) scripts/eval/precompute_contexts.py
>$(PYTHON) scripts/eval/eval_retrieval.py
>$(PYTHON) scripts/eval/report_figures.py

## Figures: bootstrap CIs, determinism check and figures from the committed agent results
figures:
>$(PYTHON) scripts/eval/report_figures.py