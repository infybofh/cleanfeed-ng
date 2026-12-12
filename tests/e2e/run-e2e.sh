#!/bin/sh
# Run the cleanfeed-ng real-innd Go e2e suite on a test host.
# Run it on a disposable INN test host: the suite starts its own innd.
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd -- "$SCRIPT_DIR"

exec go test -count=1 -timeout 10m "$@" ./...
