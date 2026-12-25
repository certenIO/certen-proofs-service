#!/bin/sh
# same-pins.sh DIR: is finality-pins.json here the one of DIR (evm/deployments of certen-contracts), and is that one whole by its own sum?
here=$(dirname "$0")/finality-pins.json there=$1/finality-pins.json
[ -s "$here" ] && [ -s "$there" ] && [ -s "$1/finality-pins.sha256" ] || { echo "a file is missing: nothing was compared"; exit 1; }
sum=$(sha256sum < "$there" | cut -d' ' -f1)
grep -q "$sum" "$1/finality-pins.sha256" || { echo "the published file does not have its published sum"; exit 1; }
cmp "$here" "$there" || { echo "the outcome worker's pins are not the published ones ($sum)"; exit 1; }
echo "the outcome worker's pins are the published ones: $sum"
