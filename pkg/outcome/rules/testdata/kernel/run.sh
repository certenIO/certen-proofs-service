#!/bin/sh
# Makes ../kernel_slots.json: what the real CertenKernel logs and stores. Needs Foundry with solc 0.8.28; nothing is sent anywhere.
# usage: run.sh <certen-contracts/kernel-spec> <empty work directory>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$2/src" "$2/test" "$2/out"
cp "$1/src/CertenKernel.sol" "$2/src/"
cp "$here/KernelRun.t.sol" "$2/test/"
cat > "$2/foundry.toml" <<'T'
[profile.default]
libs = []
solc = "0.8.28"
evm_version = "shanghai"
optimizer = true
optimizer_runs = 200
via_ir = true
fs_permissions = [{ access = "read-write", path = "./out" }]
T
cd "$2"
KERNEL_SHA256=$(sha256sum src/CertenKernel.sol | cut -d' ' -f1) forge test --offline
tr -d '\r' < out/kernel_slots.json > "$here/../kernel_slots.json"
