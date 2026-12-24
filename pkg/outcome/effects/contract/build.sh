#!/bin/sh
# Makes ../contracts.json from the two sources here. Needs Foundry with solc 0.8.28; nothing is sent anywhere.
# usage: build.sh <empty work directory>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1/src"
for f in EffectAsserter Things; do tr -d '\r' < "$here/$f.sol" > "$1/src/$f.sol"; done
cat > "$1/foundry.toml" <<'T'
[profile.default]
libs = []
solc = "0.8.28"
evm_version = "shanghai"
bytecode_hash = "none"
cbor_metadata = false
optimizer = true
optimizer_runs = 200
T
cd "$1"
forge build --offline >&2
code() { forge inspect "$1" deployedBytecode; }
printf '{\n  "sources": {"EffectAsserter.sol": "%s", "Things.sol": "%s"},\n  "EffectAsserter": "%s",\n  "Things": "%s",\n  "Wrapper": "%s"\n}\n' \
  "$(sha256sum src/EffectAsserter.sol | cut -d' ' -f1)" "$(sha256sum src/Things.sol | cut -d' ' -f1)" \
  "$(code src/EffectAsserter.sol:EffectAsserter)" "$(code src/Things.sol:Things)" "$(code src/Things.sol:Wrapper)" | tr -d '\r' > "$here/../contracts.json"
