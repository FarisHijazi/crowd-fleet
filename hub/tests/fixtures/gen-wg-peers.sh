#!/usr/bin/env bash
# Trimmed support-peers generator fixture: preserve the real wg_peers/list shape.
set -euo pipefail
: "${WG_PREFIX:?}" "${LAB_PUBKEY:?}" "${LAB_ALLOWED:?}"
[[ "${FAIL_GENERATOR:-false}" != true ]] || exit 7
printf 'generator:%s:%s\n' "$PWD" "$SUPPORT_WG_PEERS" >>"$DEPLOY_LOG"
printf 'wg_peers:\n  - name: lab\n    public_key: "%s"\n    allowed_ips: "%s"\n' "$LAB_PUBKEY" "$LAB_ALLOWED"
IFS=';' read -r -a peers <<<"$SUPPORT_WG_PEERS"
for entry in "${peers[@]}"; do
    [[ -n "$entry" ]] || continue
    IFS=: read -r name key octet <<<"$entry"
    printf '  - name: %s\n    public_key: "%s"\n    allowed_ips: "%s.%s/32"\n    support_hub: "arm-1"\n' "$name" "$key" "$WG_PREFIX" "$octet"
done
