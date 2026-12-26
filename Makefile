# make scan   run every scanner and the gate with Docker (current branch)
# make test   unit tests for the gate
# make lint   ruff and mypy
# No "make" on Windows? Run scripts/scan-local.sh from Git Bash instead.

PYTHON ?= python3
VENV := .venv
BIN := $(VENV)/$(if $(filter Windows_NT,$(OS)),Scripts,bin)

.PHONY: scan test lint clean

scan:
	bash scripts/scan-local.sh

$(VENV)/.installed: requirements-dev.txt
	$(PYTHON) -m venv $(VENV)
	$(BIN)/python -m pip install --quiet --require-hashes -r requirements-dev.txt
	touch $@

test: $(VENV)/.installed
	$(BIN)/python -m pytest -q $(PYTEST_ARGS)

lint: $(VENV)/.installed
	$(BIN)/python -m ruff check .
	$(BIN)/python -m mypy

clean:
	rm -rf reports $(VENV) .pytest_cache .mypy_cache .ruff_cache
