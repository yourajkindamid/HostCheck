#!/bin/bash
# starve_realm.sh - run on the (test) HOST. Plays an adversarial hypervisor that periodically
# freezes the Realm's VMM process, and writes a ground-truth log of every injection.
#
#   PROC=lkvm STALL=2 RUN=5 CYCLES=3 ./starve_realm.sh
#   PID=1234 ... to target a specific pid instead of `pidof $PROC`
#   WAIT=300   poll up to 300 s for the process to appear (start this script BEFORE launching lkvm)
#   DELAY=120  after the process appears, wait this long before the first freeze
#
# On the FVP host the Realm console and the host shell are the same terminal while lkvm runs, so
# the usual pattern is:  WAIT=600 DELAY=150 sh starve_realm.sh &   then launch lkvm.
# Works with bash or busybox sh (integer STALL/RUN if your sleep has no fractions).
set -u
PROC="${PROC:-lkvm}"; STALL="${STALL:-2}"; RUN="${RUN:-5}"; CYCLES="${CYCLES:-3}"
WAIT="${WAIT:-0}"; DELAY="${DELAY:-0}"
LOG="${LOG:-starve-groundtruth.log}"
now() { date +%s.%N 2>/dev/null || date +%s; }

PID="${PID:-}"
waited=0
while [ -z "$PID" ]; do
    PID="$(pidof "$PROC" 2>/dev/null | awk '{print $1}')"
    [ -n "$PID" ] && break
    [ "$waited" -ge "$WAIT" ] && { echo "no process named $PROC (set PID=... or WAIT=seconds)" >&2; exit 1; }
    sleep 1; waited=$((waited + 1))
done

echo "# pid=$PID stall=${STALL}s run=${RUN}s cycles=$CYCLES delay=${DELAY}s" > "$LOG"
[ "$DELAY" -gt 0 ] && sleep "$DELAY"
for i in $(seq 1 "$CYCLES"); do
    sleep "$RUN"
    t0=$(now); kill -STOP "$PID" || exit 1
    sleep "$STALL"
    kill -CONT "$PID"; t1=$(now)
    echo "inject=SIGSTOP cycle=$i start=$t0 end=$t1 requested_stall_s=$STALL" | tee -a "$LOG"
done
echo "done; ground truth in $LOG"
