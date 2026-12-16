#!/usr/bin/env bash
# Copies the shared server code into the Android project. Run before building.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="$ROOT/android/app/src/main/python"
WEB="$ROOT/android/app/src/main/assets/web"
mkdir -p "$PY" "$WEB"
cp "$ROOT/server/app.py" "$PY/app.py"
rm -rf "$PY/fnceitaa"
cp -r "$ROOT/vendor/fnceitaa" "$PY/fnceitaa"
cp "$ROOT/server/static/index.html" "$WEB/index.html"
echo "assembled"
