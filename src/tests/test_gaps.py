import json

from hostcheck import gaps
from hostcheck.common import FAIL, PASS, WARN


def log(n=60, spike_at=(), wake_at=(), freq=1000, start=0, skip=()):
    lines = ['HCJ {"type":"hdr","freq":%d,"period_ticks":100,"spin_ticks":5,"cpu":0}' % freq]
    t = start
    for i in range(n):
        t += 100
        if i in skip:
            continue
        g = 5000 if i in spike_at else 10 + (i % 7)
        w = 9000 if i in wake_at else 20 + (i % 5)
        lines.append("[  12.3] noise\r")
        lines.append("HCJ " + json.dumps({"type": "win", "seq": i, "tick": t, "samples": 1000, "max_gap": g, "wake_late": w}) + "\r")
    return lines


def baseline():
    return gaps.make_baseline(gaps.parse(log(100)))


def test_parse_ignores_noise_and_bad_json():
    ev = gaps.parse(["boot...", "HCJ {broken", 'HCJ {"type":"win","seq":1}', "\x1b[0m"])
    assert len(ev) == 1


def test_baseline_stats():
    b = baseline()
    assert b["n_windows"] == 100 and b["max_gap"]["p99"] <= b["max_gap"]["max"]


def test_clean_run_passes():
    assert gaps.check(gaps.parse(log(80)), baseline()).status == PASS


def test_vcpu_starvation_spike_detected():
    res = gaps.check(gaps.parse(log(80, spike_at={40})), baseline())
    assert res.status == FAIL
    assert [c for c in res.checks if c.name == "max_gap spikes"][0].status == FAIL


def test_late_wakeup_detected_separately():
    res = gaps.check(gaps.parse(log(80, wake_at={10, 11})), baseline())
    names = {c.name: c.status for c in res.checks}
    assert names["wake_late spikes"] == FAIL and names["max_gap spikes"] == PASS


def test_min_flagged_suppresses_single_blip():
    res = gaps.check(gaps.parse(log(80, spike_at={40})), baseline(), min_flagged=2)
    assert res.status == PASS


def test_missing_windows_warn_not_fail():
    res = gaps.check(gaps.parse(log(80, skip={20, 21, 22})), baseline())
    seq = [c for c in res.checks if c.name == "sequence continuity"][0]
    assert seq.status == WARN and "3" in seq.detail and res.status == PASS


def test_counter_going_backwards_fails():
    ev = gaps.parse(log(30))
    ev[10]["tick"] = 1
    assert gaps.check(ev, baseline()).status == FAIL


def test_empty_log_is_a_failure_not_a_pass():
    assert gaps.check([], baseline()).status == FAIL


def test_small_baseline_warns_and_freq_mismatch_warns():
    small = gaps.make_baseline(gaps.parse(log(5)))
    res = gaps.check(gaps.parse(log(30, freq=2000)), small)
    assert {c.name for c in res.warnings} >= {"baseline size", "counter frequency"}
