#!/usr/bin/env bash
# Verify that every signed release file matches its committed signature, using only the public key.
# Run in CI and before a release; the private key is never needed here.
#   scripts/verify-release.sh [repo-root]
set -euo pipefail
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
key="$root/client/signing-public-key.json"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT

python3 - "$key" "$tmp/pub.der" <<'PY'
import base64, json, sys

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def tlv(tag, body):
    return bytes([tag]) + der_len(len(body)) + body

def integer(b):
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(0x02, b)

k = json.load(open(sys.argv[1]))
rsa = tlv(0x30, integer(base64.b64decode(k["n"])) + integer(base64.b64decode(k["e"])))
alg = tlv(0x30, tlv(0x06, bytes.fromhex("2a864886f70d010101")) + tlv(0x05, b""))
spki = tlv(0x30, alg + tlv(0x03, b"\x00" + rsa))
open(sys.argv[2], "wb").write(spki)
PY
openssl rsa -pubin -inform DER -in "$tmp/pub.der" -out "$tmp/pub.pem" 2>/dev/null

status=0
for pair in "client/config.json:client/config.sig" "client/agent.ps1:client/agent.sig"; do
    f="${pair%%:*}"; sig="$root/${pair##*:}"
    if [ ! -f "$root/$f" ] || [ ! -f "$sig" ]; then
        echo "MISSING  $f or ${pair##*:}"
        status=1
        continue
    fi
    base64 -d <"$sig" >"$tmp/sig.bin"
    if openssl dgst -sha256 -verify "$tmp/pub.pem" -signature "$tmp/sig.bin" "$root/$f" >/dev/null 2>&1; then
        echo "OK       $f"
    else
        echo "MISMATCH $f (edited without running hub/cf-sign)"
        status=1
    fi
done
exit $status
