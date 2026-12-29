#!/bin/sh
# Maintainer-only refresh. Both production images target Linux x86_64 and Python 3.11.
set -eu
cd "$(dirname "$0")/../.."
for app in center cloud; do
  uv pip compile --python-version 3.11 --python-platform x86_64-manylinux_2_28 \
    --no-strip-extras --no-header --no-annotate --generate-hashes --only-binary :all: \
    --upgrade --output-file "$app/backend/requirements.lock" "$app/backend/requirements.in" >/dev/null
done
