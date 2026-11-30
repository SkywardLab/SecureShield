#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

find secureshield_py tests -type d -name '__pycache__' -prune -exec rm -rf {} +
find . -maxdepth 3 -type f -name '.DS_Store' -delete
rm -rf build dist

echo "Cleanup complete. Current git status:"
git status --short --ignored
