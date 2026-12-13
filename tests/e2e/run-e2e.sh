#!/bin/sh
# Run the cleanfeed-ng real-innd e2e suite on a test host.
# Run it on a disposable INN test host: the suite starts its own innd.
# cleanfeed_e2e.t stops itself and its innd processes after 10 minutes.
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd -- "$SCRIPT_DIR"

exec prove "$@" cleanfeed_e2e.t
