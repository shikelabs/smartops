#!/bin/sh
# Keep this trusted verifier and issuer key separate from the untrusted download.
set -eu
if [ "$#" -ne 4 ]; then
  echo "Usage: sh verify_release.sh <package.run> <trusted-public-key> <signature.sigstore.json> <trusted-root.json>" >&2
  exit 2
fi
for input in "$@"; do
  case "$input" in -*|*://*) exit 2 ;; esac
  [ -f "$input" ] && [ -s "$input" ] && [ ! -L "$input" ] || exit 1
done
cosign verify-blob --trusted-root "$4" --key "$2" --bundle "$3" "$1"
sh "$1" verify --require-release
