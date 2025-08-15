#!/usr/bin/env bash
set -euo pipefail

# Usage: ./build_protected.sh input.html [output.html]

if [[ ${1-} == "" ]]; then
  echo "Usage: $0 input.html [output.html]" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IN_HTML="$1"
OUT_HTML="${2-}"

if [[ -z "${OUT_HTML}" ]]; then
  base="${IN_HTML%.*}"
  OUT_HTML="${base}_protected.html"
fi

node "$SCRIPT_DIR/build_protected_html.mjs" "$IN_HTML" "$OUT_HTML"

# Daniel Ostrow 2025 <dostrowh@gmail.com>
