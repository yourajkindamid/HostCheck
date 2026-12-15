#!/usr/bin/env python3
"""Python twin of gap_sampler.c (stdlib only). Same options, same `HCJ {json}` output.

Use it where a C binary is awkward: inside a Realm image that has python3, or on a laptop for demos.
  python3 gap_sampler.py -n 200 -s 5 -p 100      # -n windows (0=forever)  -s spin ms  -p period ms  -C cpu
All values are nanosecond ticks of the monotonic clock (freq = 1e9).
"""
import argparse
import json
import os
import sys
import time

ap = argparse.ArgumentParser()
ap.add_argument("-n", type=int, default=200)
ap.add_argument("-s", type=int, default=5)
ap.add_argument("-p", type=int, default=100)
ap.add_argument("-C", type=int, default=-1)
a = ap.parse_args()
if a.p <= a.s:
    sys.exit(2)
if a.C >= 0 and hasattr(os, "sched_setaffinity"):
    os.sched_setaffinity(0, {a.C})

now = time.perf_counter_ns
spin, sleep_ns = a.s * 1000000, (a.p - a.s) * 1000000
print("HCJ " + json.dumps({"type": "hdr", "freq": 10**9, "period_ns": a.p * 1000000, "cpu": a.C}), flush=True)
late, seq = 0, 0
try:
    while a.n == 0 or seq < a.n:
        prev = t = now()
        end, worst, k = prev + spin, 0, 0
        while t < end:
            t = now()
            worst = max(worst, t - prev)
            prev, k = t, k + 1
        print("HCJ " + json.dumps({"type": "win", "seq": seq, "tick": t, "samples": k,
                                   "max_gap": worst, "wake_late": late}), flush=True)
        b = now()
        time.sleep(sleep_ns / 1e9)
        late = max(0, now() - b - sleep_ns)
        seq += 1
except KeyboardInterrupt:
    pass
