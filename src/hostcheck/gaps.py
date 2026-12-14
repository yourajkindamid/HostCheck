"""Layer 3a: analyse output of the in-Realm gap sampler (realm/gap_sampler.c).

The sampler prints lines of the form `HCJ {json}` on the Realm console. Everything is in
counter ticks, never wall-clock time, because the FVP is not cycle accurate.
"""
import json
import math
import re

from .common import FAIL, PASS, WARN, LayerResult

LINE = re.compile(r"HCJ (\{.*\})")
BASELINE_FORMAT = "hostcheck-gap-baseline/1"
METRICS = ("max_gap", "wake_late")


def parse(lines):
    events = []
    for line in lines:
        m = LINE.search(line.replace("\r", ""))
        if not m:
            continue
        try:
            events.append(json.loads(m.group(1)))
        except json.JSONDecodeError:
            continue
    return events


def _windows(events):
    return [e for e in events if e.get("type") == "win"]


def _pct(values, q):
    s = sorted(values)
    return s[min(len(s) - 1, max(0, math.ceil(q * len(s)) - 1))]


def make_baseline(events):
    wins = _windows(events)
    if not wins:
        raise ValueError("no sampler windows found in log")
    hdr = next((e for e in events if e.get("type") == "hdr"), {})
    base = {"format": BASELINE_FORMAT, "freq": hdr.get("freq"), "n_windows": len(wins)}
    for m in METRICS:
        vals = [w.get(m, 0) for w in wins]
        base[m] = {"p50": _pct(vals, 0.5), "p99": _pct(vals, 0.99), "max": max(vals)}
    return base


def check(events, baseline, *, factor=5.0, floor=0, min_flagged=1) -> LayerResult:
    res = LayerResult("Layer 3: realm-side gap sampler")
    wins = _windows(events)
    if not wins:
        res.add("sampler output", FAIL, "no sampler windows in log (Realm not running, or output lost)")
        return res
    res.add("sampler output", PASS, f"{len(wins)} windows")

    if baseline["n_windows"] < 20:
        res.add("baseline size", WARN, f"baseline has only {baseline['n_windows']} windows; thresholds will be noisy")
    hdr = next((e for e in events if e.get("type") == "hdr"), {})
    if baseline.get("freq") and hdr.get("freq") and hdr["freq"] != baseline["freq"]:
        res.add("counter frequency", WARN, f"baseline {baseline['freq']} Hz vs now {hdr['freq']} Hz")

    ticks = [w.get("tick", 0) for w in wins]
    if any(b < a for a, b in zip(ticks, ticks[1:])):
        res.add("counter monotonic", FAIL, "counter went backwards between windows")
    else:
        res.add("counter monotonic", PASS)

    seqs = [w.get("seq") for w in wins if "seq" in w]
    missing = sum(max(0, b - a - 1) for a, b in zip(seqs, seqs[1:]))
    res.add("sequence continuity", WARN if missing else PASS, f"{missing} window(s) missing" if missing else "")

    for m in METRICS:
        thr = max(factor * baseline[m]["p99"], floor)
        bad = [w for w in wins if w.get(m, 0) > thr]
        detail = (f"{len(bad)} of {len(wins)} windows above {thr:.0f} ticks "
                  f"(baseline p99 {baseline[m]['p99']} x {factor}); worst {max(w.get(m, 0) for w in wins)}")
        res.add(f"{m} spikes", FAIL if len(bad) >= min_flagged else PASS, detail if bad else "")
    return res
