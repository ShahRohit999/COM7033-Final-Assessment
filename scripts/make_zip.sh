#!/usr/bin/env bash
# Builds the Moodle submission zip (Deliverable 2): complete artefact, no secrets/caches/databases.
# Run from the project root:  bash scripts/make_zip.sh [output-name.zip]
set -euo pipefail
OUT="${1:-COM7033_Assessment1_Artefact.zip}"
rm -f "$OUT"
zip -r -q "$OUT" . \
  -x "instance/*" ".env" "*.env" "*.db" "*.pyc" "*/__pycache__/*" "__pycache__/*" ".pytest_cache/*" \
     ".venv/*" "venv/*" "*.zip" ".DS_Store"
echo "Created $OUT ($(du -h "$OUT" | cut -f1)) (includes .git history if the folder is a repository)."
