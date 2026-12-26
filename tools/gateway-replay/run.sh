#!/usr/bin/env bash
# Sends the real messages of the outcome worker to the gateway's own route, on PostgreSQL.
#
#   CERTEN_GATEWAY_DIR=<checkout of the gateway> GATEWAY_DATABASE_URL=postgres://... tools/gateway-replay/run.sh [messages.json]
#
# The checkout is only read: the test runs in a copy, with packages of its own. In the database a throwaway one is made and dropped again. Without a file with messages
# they are made here with go. Needs node and npm of the gateway's version.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

if [ -z "${CERTEN_GATEWAY_DIR:-}" ]; then
  echo "NOT RUN: CERTEN_GATEWAY_DIR does not name a checkout of the gateway, so nobody has asked it whether it takes the messages of the outcome worker" >&2
  exit 2
fi
if [ ! -f "$CERTEN_GATEWAY_DIR/src/routes/internal-kernel.routes.ts" ]; then
  echo "NOT RUN: $CERTEN_GATEWAY_DIR (CERTEN_GATEWAY_DIR) is no checkout of the gateway with src/routes/internal-kernel.routes.ts" >&2
  exit 2
fi
if [ -z "${GATEWAY_DATABASE_URL:-}" ]; then
  echo "NOT RUN: GATEWAY_DATABASE_URL does not name a PostgreSQL on which a throwaway database can be made" >&2
  exit 2
fi

copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }

messages=${1:-$copy/messages.json}
if [ $# -eq 0 ]; then
  (cd "$here/../.." && OUTCOME_MESSAGES=$(native "$messages") go test ./pkg/outcome/accwrite -run '^TestMessagesForTheGateway$' -count=1)
fi
messages=$(native "$(cd "$(dirname "$messages")" && pwd)/$(basename "$messages")")

mkdir "$copy/gateway"
(cd "$CERTEN_GATEWAY_DIR" && tar cf - src test/helpers package.json package-lock.json tsconfig.json vitest.config.ts) | tar xf - -C "$copy/gateway"
mkdir "$copy/gateway/test/replay"
cp "$here/replay.test.ts" "$copy/gateway/test/replay/"
cd "$copy/gateway"
npm ci --ignore-scripts --no-audit --no-fund --loglevel=error

# The settings are those of the gateway's own tests, and none is a secret.
OUTCOME_MESSAGES=$messages NODE_ENV=test API_KEY_HASH_SALT=ci-fixed-salt-value-do-not-use-in-prod WEBHOOK_SIGNING_SECRET=ci-webhook-x \
  MNEMONIC_SIGNING_SECRET=ci-mnemonic-secret-do-not-use-in-prod VALIDATOR_DISCOVERY_OVERDUE_MIN=30 ALLOW_LOOPBACK_OUTBOUND=true \
  npx vitest run --pool=forks test/replay/replay.test.ts
echo "The gateway in $CERTEN_GATEWAY_DIR takes every message, but for those that it has to refuse."
