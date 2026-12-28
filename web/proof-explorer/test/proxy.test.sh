#!/usr/bin/env bash
# Builds the image of the explorer and asks it in Docker, with a stand-in for the proofs service on a network of its own. It takes away all that it made.
#   bash web/proof-explorer/test/proxy.test.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
name=explorer-proxy-test-$$ net=explorer-proxy-test-$$
done_() { docker rm -f "$name-other" "$name-web" "$name-api" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; docker rmi -f "$name" >/dev/null 2>&1 || true; }
trap done_ EXIT
docker build -q -t "$name" . >/dev/null
docker network create --subnet "${SUBNET:-10.213.78.0/24}" "$net" >/dev/null
# The page comes up without the service, and finds it when it is there.
docker run -d --name "$name-web" --network "$net" "$name" >/dev/null
ask() { docker exec "$name-web" curl -s -m 20 "$@"; }
code() { ask -o /dev/null -w '%{http_code}' "$@"; }
bad=0
is() { if [ "$2" = "$3" ]; then echo "ok: $1"; else printf '::error::%s: %s, wanted %s\n' "$1" "$2" "$3"; bad=1; fi; }
for _ in $(seq 30); do [ "$(code http://localhost/ || true)" = 200 ] && break; sleep 1; done
h=$(printf 'ab%.0s' {1..32})
at=http://localhost/api/v1
is 'the page without the service' "$(code http://localhost/kernel/$h)" 200
is "the image's own health check" "$(docker exec "$name-web" sh -c "$(docker inspect -f '{{index .Config.Healthcheck.Test 1}}' "$name-web")" >/dev/null 2>&1 && echo healthy)" healthy
is 'a question without the service' "$(code $at/intent/kernel:$h/lifecycle)" 502

# It answers with what it was asked, so that every word that comes through is seen.
docker run -d --name "$name-api" --network "$net" --network-alias proof-service node:18-alpine node -e '
  require("http").createServer((q, a) => {
    let body = ""; q.on("data", (d) => { body += d }); q.on("end", () => {
      if (!q.headers.authorization) { a.writeHead(401, { "Content-Type": "application/json" }); return a.end("{\"error\":\"who\"}") }
      if (q.url.endsWith("/newest")) { a.writeHead(200, { "Content-Type": "application/octet-stream" }); return a.end(Buffer.alloc(5e6, 7)) }
      a.setHeader("Content-Type", "application/json"); a.end(JSON.stringify([q.method, q.url, Object.keys(q.headers).filter((x) => x !== "connection").sort().join(), q.headers.authorization, body])) }) }).listen(8080)' >/dev/null
sleep 11 # the address that was not there is remembered for ten seconds
secret="Bearer t0ken-of-$$"
login=(-H "Authorization: $secret")
for path in "intent/kernel:$h/lifecycle" "kernel/evidence/$h/0/level"; do
  is "$path" "$(ask "${login[@]}" "$at/$path")" "[\"GET\",\"/api/v1/$path\",\"authorization,host\",\"$secret\",\"\"]"
done
is 'neither a query, nor a cookie, nor another header' "$(ask "${login[@]}" -H 'Cookie: a=b' -H 'X-Certen-Service-Token: x' -H 'X-Forwarded-For: 1.2.3.4' "$at/kernel/evidence/$h/0/level?admin=1")" \
  "[\"GET\",\"/api/v1/kernel/evidence/$h/0/level\",\"authorization,host\",\"$secret\",\"\"]"
is 'the evidence file' "$(ask "${login[@]}" -o /dev/null -w '%{http_code} %{size_download} %{content_type}' "$at/kernel/evidence/$h/12/newest")" '200 5000000 application/octet-stream'
is 'a refusal of the service' "$(code "$at/kernel/evidence/$h/0/level")" 401
for path in proofs/stats "kernel/evidence/$h/0" "kernel/evidence/$h/0/slots" "kernel/evidence/$h/x/level" "kernel/evidence/$h/0/level/x" "intent/kernel:$h" "intent/recent" "intent/$h/lifecycle" identities ''; do
  is "not passed on: $path" "$(ask "${login[@]}" "$at/$path" | grep -c NOT_SERVED_HERE)" 1
done
for path in /metrics /health /v1/evidence/x "/api/v1/kernel/evidence/$h/0/level%2f..%2f..%2f..%2f..%2fidentities" "/api/v1/kernel/evidence/$h/0/../../../identities"; do
  is "not passed on: $path" "$(ask --path-as-is "${login[@]}" "http://localhost$path" | grep -c '"GET"\|"POST"' || true)" 0
done
for method in POST PUT DELETE; do is "$method" "$(code "${login[@]}" -X "$method" "$at/kernel/evidence/$h/0/level")" 403; done
# One client that asks without end is held back, whatever address it names. Another one is not, and the service has not heard the rest.
docker exec "$name-web" sh -c "for i in \$(seq 150); do curl -s -o /dev/null -w '%{http_code}\n' -H 'X-Forwarded-For: 10.9.8.'\$i -H 'X-Real-IP: 10.9.8.'\$i $at/kernel/evidence/$h/0/level; done; curl -s -D - $at/kernel/evidence/$h/0/level" >"${TMPDIR:-/tmp}/$name" # 401: it reached the service
passed=$(grep -c '^401' "${TMPDIR:-/tmp}/$name" || true) held=$(grep -c '^429' "${TMPDIR:-/tmp}/$name" || true)
told=$(grep -ciE '^HTTP/1.1 429|^Retry-After: 30|"code":"RATE_LIMITED"' "${TMPDIR:-/tmp}/$name" || true)
rm -f "${TMPDIR:-/tmp}/$name"
is "of 150 questions at once $passed pass, $held are held back" "$([ $((passed + held)) = 150 ] && [ "$passed" -ge 20 ] && [ "$held" -ge 50 ] && echo right)" right
is 'what it is told' "$told" 3
is 'the pages, for the same client' "$(code http://localhost/kernel/$h)" 200
docker exec -d "$name-web" sh -c "while :; do curl -s -o /dev/null $at/kernel/evidence/$h/0/level; done" # the first one goes on
other=$(docker run --rm --name "$name-other" --network "$net" node:18-alpine sh -c "for i in 1 2 3 4 5; do wget -S -O /dev/null --header 'Authorization: $secret' http://$name-web/api/v1/kernel/evidence/$h/0/level; done" 2>&1 || true)
is 'another client meanwhile' "$(grep -c 'HTTP/1.1 200' <<<"$other")" 5
is 'the token in the log' "$(docker logs "$name-web" 2>&1 | grep -c 't0ken' || true)" 0
is 'the questions in the log' "$(docker logs "$name-web" 2>&1 | grep -c "\"GET /api/v1/intent/kernel:$h/lifecycle HTTP/1.1\" 200" || true)" 1
exit "$bad"
