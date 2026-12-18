#!/usr/bin/env bash
# Khras one-command setup.
#
# Creates a Cloudflare Realtime SFU app + TURN key, deploys the Worker,
# sets the secrets, and prints your call-room URL. Nothing is stored on
# disk and no secret is ever printed.
#
# You need a Cloudflare API token with only these account permissions
# (least privilege — create it at https://dash.cloudflare.com/profile/api-tokens):
#   - Workers Scripts: Edit
#   - Cloudflare Realtime: Edit   (shown as "Calls Write" in some UIs)
#   - Account Settings: Read
# Then run:  CF_API_TOKEN=<your-token> ./setup.sh
# (or just ./setup.sh and paste the token when asked — input is hidden)
#
# Flags: --dry-run (print the steps, call nothing) · --self-test (offline tests)
set -euo pipefail
cd "$(dirname "$0")"

API="https://api.cloudflare.com/client/v4"
WORKER_NAME="${KHRAS_WORKER_NAME:-khras}"

# Extract id/secret fields from a Cloudflare API JSON response on stdin.
# Prints "<id> <secret>" or nothing. Field names vary by endpoint version.
parse_id_secret() {
  python3 -c '
import json, sys
try:
    r = json.load(sys.stdin).get("result") or {}
except Exception:
    sys.exit(0)
def pick(*keys):
    for k in keys:
        if isinstance(r, dict) and r.get(k):
            return str(r[k])
    return ""
i = pick("uid", "id", "appId", "keyId")
s = pick("secret", "appSecret", "token", "key")
if i and s:
    print(i, s)
'
}

if [ "${1:-}" = "--self-test" ]; then
  out=$(echo '{"result":{"uid":"app123","secret":"s3cr3t"}}' | parse_id_secret)
  [ "$out" = "app123 s3cr3t" ] || { echo "FAIL sfu parse: $out"; exit 1; }
  out=$(echo '{"result":{"keyId":"k9","token":"t9"}}' | parse_id_secret)
  [ "$out" = "k9 t9" ] || { echo "FAIL turn parse: $out"; exit 1; }
  out=$(echo '{"success":false,"errors":[{"message":"nope"}]}' | parse_id_secret)
  [ -z "$out" ] || { echo "FAIL error parse: $out"; exit 1; }
  echo "SELF-TEST OK"
  exit 0
fi

if [ "${1:-}" = "--dry-run" ]; then
  cat <<EOF
[dry-run] Would do, in order:
  1. GET  $API/accounts                       (find your account)
  2. POST $API/accounts/<id>/calls/apps       {name: $WORKER_NAME}   -> SFU_APP_ID/SECRET
  3. POST $API/accounts/<id>/calls/turn_keys  {name: $WORKER_NAME}   -> TURN_KEY_ID/SECRET
  4. npx wrangler deploy --secrets-file <tmp> (Worker + DO + secrets, temp file deleted)
  5. (secrets ride along with the deploy; required-secret Workers need this)
  6. Print https://$WORKER_NAME.<your-subdomain>.workers.dev
No calls made, no secrets touched.
EOF
  exit 0
fi

command -v python3 >/dev/null || { echo "python3 is required"; exit 1; }
command -v curl >/dev/null || { echo "curl is required"; exit 1; }

TOKEN="${CF_API_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  printf "Paste your Cloudflare API token (hidden): "
  read -rs TOKEN; echo
fi
[ -n "$TOKEN" ] || { echo "No token given."; exit 1; }

api() { # method path [json-body]
  local method="$1" path="$2" body="${3:-}"
  if [ -n "$body" ]; then
    curl -fsS -X "$method" "$API$path" \
      -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
      --data "$body"
  else
    curl -fsS -X "$method" "$API$path" -H "Authorization: Bearer $TOKEN"
  fi
}

echo "1/5 Finding your Cloudflare account…"
ACCOUNT_ID=$(api GET /accounts | python3 -c '
import json, sys
r = json.load(sys.stdin).get("result") or []
print(r[0]["id"] if r else "")')
[ -n "$ACCOUNT_ID" ] || { echo "Could not read account. Check the token permissions (see header)."; exit 1; }

echo "2/5 Creating Realtime SFU app…"
read -r SFU_APP_ID SFU_APP_SECRET <<<"$(api POST "/accounts/$ACCOUNT_ID/calls/apps" "{\"name\":\"$WORKER_NAME\"}" | parse_id_secret)"
[ -n "${SFU_APP_ID:-}" ] || { echo "SFU app creation failed. Token needs Cloudflare Realtime: Edit."; exit 1; }

echo "3/5 Creating TURN key (optional fallback)…"
read -r TURN_KEY_ID TURN_KEY_SECRET <<<"$(api POST "/accounts/$ACCOUNT_ID/calls/turn_keys" "{\"name\":\"$WORKER_NAME\"}" | parse_id_secret || true)"
if [ -z "${TURN_KEY_ID:-}" ]; then
  echo "   TURN key failed — continuing STUN-only (calls still work on most networks)."
  TURN_KEY_ID=""; TURN_KEY_SECRET=""
fi

echo "4/5 Deploying the Worker with its secrets…"
# wrangler.toml declares required secrets, so a first deploy must carry
# them in a secrets file (secret put only works on an existing Worker).
# The file lives in a private temp dir and is deleted on exit.
SECRETS_DIR=$(mktemp -d)
trap 'rm -rf "$SECRETS_DIR"' EXIT
{
  printf 'SFU_APP_ID=%s\n' "$SFU_APP_ID"
  printf 'SFU_APP_SECRET=%s\n' "$SFU_APP_SECRET"
  [ -n "$TURN_KEY_ID" ] && printf 'TURN_KEY_ID=%s\n' "$TURN_KEY_ID"
  [ -n "$TURN_KEY_SECRET" ] && printf 'TURN_KEY_SECRET=%s\n' "$TURN_KEY_SECRET"
} > "$SECRETS_DIR/secrets.env"
chmod 600 "$SECRETS_DIR/secrets.env"
CLOUDFLARE_API_TOKEN="$TOKEN" CLOUDFLARE_ACCOUNT_ID="$ACCOUNT_ID" \
  npx --yes wrangler deploy --name "$WORKER_NAME" --secrets-file "$SECRETS_DIR/secrets.env"
echo "5/5 Secrets set with the deploy."

# Make sure the workers.dev route is on (first deploy can otherwise 404
# with error 1042 until the route propagates).
api POST "/accounts/$ACCOUNT_ID/workers/scripts/$WORKER_NAME/subdomain" '{"enabled":true}' >/dev/null || true

SUBDOMAIN=$(api GET "/accounts/$ACCOUNT_ID/workers/subdomain" | python3 -c '
import json, sys
print((json.load(sys.stdin).get("result") or {}).get("subdomain", ""))' || true)

echo
echo "Done! Your Khras is live:"
if [ -n "$SUBDOMAIN" ]; then
  echo "  https://$WORKER_NAME.$SUBDOMAIN.workers.dev"
else
  echo "  https://$WORKER_NAME.<your-subdomain>.workers.dev  (see Cloudflare dashboard)"
fi
echo "Open it, create a room, send the link to your friends."
