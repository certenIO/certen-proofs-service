#!/usr/bin/env bash
# Runs lift/pr/rb12-capture-gaps.sh, a copy of the validators' repository that nothing here may change, against a throwaway database with the shared schema.
# PSQL_LOCAL_URL names it. The script must say a whole capture store, one with a hole, one whose hole is on record and open, and a database that is away, each
# by its own exit status; and it must write nothing.
set -euo pipefail
: "${PSQL_LOCAL_URL:?the throwaway database}"
export PSQL_LOCAL_URL
do_sql() { psql -X -q -v ON_ERROR_STOP=1 -At "$PSQL_LOCAL_URL" -c "$1"; }
row() { echo "INSERT INTO proof_finality_capture (chain, l1_block, l1_hash, item, bytes) VALUES (84532, $1, sha256('$1'), '$2', 'x');"; }
want() { # want <exit status> <text in the answer> <name>
  local out code=0
  out=$(bash lift/pr/rb12-capture-gaps.sh) || code=$?
  if [ "$code" != "$1" ] || ! grep -qF -- "$2" <<<"$out" || { [ "$1" != 2 ] && grep -q 'ERROR:' <<<"$out"; }; then
    printf '::error::%s: exit status %s, wanted %s with "%s"\n%s\n' "$3" "$code" "$1" "$2" "$out"
    exit 1
  fi
  echo "ok: $3"
}

[ "$(do_sql 'SELECT count(*) FROM proof_finality_capture')" = 0 ] || { echo "::error::this database cannot be read, or it is in use"; exit 1; }
do_sql "$(row 100 inbox)$(row 130 inbox)"
want 0 'open gap blocks=0 ended (proven unavailable or past retention)=0 unaudited runs=0' 'a store without a hole'
do_sql "$(row 200 inbox)"
want 1 'unaudited runs=1' 'a hole that nobody has recorded'
do_sql "$(row 131 gap/199/outage)"
want 1 'open gap blocks=69 ended (proven unavailable or past retention)=0 unaudited runs=0' 'a hole that is on record and open'
[ "$(do_sql 'SELECT count(*) FROM proof_finality_capture')" = 4 ] || { echo "::error::the report has written"; exit 1; }
PSQL_LOCAL_URL='postgres://nobody:x@127.0.0.1:1/none' want 2 'cannot query' 'a database that is away'
