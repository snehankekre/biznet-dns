#!/bin/sh
# Rebuild every CSV from the cached raw JSON. No network.
set -e
cd "$(dirname "$0")/.."
PY="./venv/bin/python -I"
{ $PY scripts/classify.py 10301 10001 10101 10201
  SUFFIXES=_extra,_bznd $PY scripts/classify.py 10301 | tail -n +2
  SUFFIXES=_bzn $PY scripts/classify.py 10309 10312 | tail -n +2; } > classifications.csv
$PY scripts/flip.py > flip_2025-01-21.csv
for m in 10301 10001; do $PY scripts/summarize.py classifications.csv $m > summary_$m.txt; done
wc -l classifications.csv flip_2025-01-21.csv
