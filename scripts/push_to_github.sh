#!/usr/bin/env bash
# Pushes the finished history to GitHub.
#   1. Create an EMPTY repository on github.com (no README/licence), copy its URL.
#   2. bash scripts/push_to_github.sh https://github.com/<you>/<repo>.git
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <github-repo-url>"; exit 1; }
git remote add origin "$1" 2>/dev/null || git remote set-url origin "$1"
git push -u origin --all
git push origin --tags
echo "Pushed. Submit this URL on Moodle: ${1%.git}"
