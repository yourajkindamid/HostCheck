#!/bin/sh
# Layer 2 helper. Run on the TRUSTED OUTSIDE machine against a PRISTINE copy of the artifacts.
#   baseline.sh create <dir> <manifest.json> [exclude-glob ...]
#   baseline.sh verify <manifest.json> <dir>
# Set SIGN_KEY / PUBKEY to sign / verify with `hostcheck keygen` keys.
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3}"
cd "$HERE"
case "${1:-}" in
  create)
    dir="${2:?dir}"; out="${3:?manifest}"; shift 3
    ex=""; for g in "$@"; do ex="$ex --exclude $g"; done
    # shellcheck disable=SC2086
    $PY -m hostcheck manifest-create --root "$dir" --out "$out" ${SIGN_KEY:+--sign-key "$SIGN_KEY"} $ex ;;
  verify)
    m="${2:?manifest}"; dir="${3:?dir}"
    $PY -m hostcheck manifest-verify "$m" --root "$dir" ${PUBKEY:+--pubkey "$PUBKEY"} ;;
  *) echo "usage: $0 create <dir> <manifest> [exclude-glob...] | verify <manifest> <dir>" >&2; exit 2 ;;
esac
