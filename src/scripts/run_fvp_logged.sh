#!/bin/sh
# Run inside the Arm CCA container: start the FVP and keep a copy of the console.
# The log is what `hostcheck extract-token` and `hostcheck gaps-*` read.
#   ./run_fvp_logged.sh [logfile]
LOG="${1:-fvp-console.log}"
if command -v script >/dev/null 2>&1; then
    exec script -q -f -c ./run-cca-fvp.sh "$LOG"
else
    ./run-cca-fvp.sh 2>&1 | tee "$LOG"
fi
