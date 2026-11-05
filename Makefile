.RECIPEPREFIX := >
PYTHON ?= python

.PHONY: setup demo lint test

setup:
>$(PYTHON) -m pip install -e ".[dev]"

demo:
>$(PYTHON) agent_demo.py

lint:
>$(PYTHON) -m ruff check .

test:
>$(PYTHON) -m pytest