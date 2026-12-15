#!/bin/sh
# get_token.sh - run INSIDE the Realm. Prints a CCA token as base64 between markers so that
# `hostcheck extract-token <console-log>` can pull it out of a captured console.
#
#   usage: sh get_token.sh <128-hex-char nonce from `hostcheck nonce`>
#
# Method 1 (default): Linux configfs-tsm report interface (needs the CCA guest driver).
# Method 2: set TOKEN_CMD to a command that reads $HC_NONCE_HEX and prints the token
#           (raw CBOR or base64) on stdout, e.g. the tool from Arm's learning path.
set -eu
NONCE_HEX="${1:?usage: get_token.sh <nonce-hex>}"
[ "${#NONCE_HEX}" -eq 128 ] || { echo "nonce must be 128 hex chars (64 bytes)" >&2; exit 2; }

emit() { echo "-----BEGIN HC TOKEN-----"; base64 | tr -d '\n' | fold -w 76; echo; echo "-----END HC TOKEN-----"; }

if [ -n "${TOKEN_CMD:-}" ]; then
    HC_NONCE_HEX="$NONCE_HEX" sh -c "$TOKEN_CMD" | emit
    exit 0
fi

TSM=/sys/kernel/config/tsm/report
mountpoint -q /sys/kernel/config 2>/dev/null || mount -t configfs none /sys/kernel/config 2>/dev/null || true
[ -d "$TSM" ] || { echo "no $TSM: kernel lacks configfs-tsm or the CCA guest driver. Use TOKEN_CMD." >&2; exit 1; }

hex2bin() {
    if command -v xxd >/dev/null 2>&1; then echo "$1" | xxd -r -p
    elif command -v python3 >/dev/null 2>&1; then python3 -c "import sys,binascii;sys.stdout.buffer.write(binascii.unhexlify(sys.argv[1]))" "$1"
    else echo "need xxd or python3 to convert the nonce" >&2; return 1; fi
}

R="$TSM/hc$$"
mkdir "$R"
trap 'rmdir "$R" 2>/dev/null || true' EXIT
echo "provider: $(cat "$R/provider" 2>/dev/null || echo unknown)" >&2
hex2bin "$NONCE_HEX" > "$R/inblob"
cat "$R/outblob" | emit
