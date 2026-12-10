#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
  PYTHON_BIN="$(command -v python3 || command -v python || true)"
  export PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}"
fi
if [[ -z "${PYTHON_BIN}" ]]; then
  echo "error: python3 not found; create ${REPO_ROOT}/.venv or install Python >= 3.12" >&2
  exit 1
fi

exec "${PYTHON_BIN}" "${SCRIPT_DIR}/verify_example.py"
