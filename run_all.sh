#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
rm -rf out
python3 -m pytest -q
python3 src/pki.py
python3 scripts/run_traps.py
python3 scripts/run_attack.py
python3 scripts/https_demo.py
python3 scripts/measure.py
