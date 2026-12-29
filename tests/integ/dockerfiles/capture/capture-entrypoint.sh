#!/bin/sh
# Capture entrypoint wrapper that appends a uniquely-named -w output file.
set -eu

name="${1-unknown}"
shift || true

output="/captures/puresasl-client-${name}-$(date +%s%N).pcapng"
echo "capture: writing to ${output}" >&2

exec tshark "$@" -w "${output}"
