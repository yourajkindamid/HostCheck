import socket
import threading
import time

from hostcheck import heartbeat
from hostcheck.common import FAIL, PASS, WARN
from heartbeat_agent import send

KEY = b"k" * 32


class Clock:
    def __init__(self): self.t = 0.0
    def __call__(self): return self.t


def pkt(seq, tick=None, key=KEY, agent="a"):
    return heartbeat.make_packet(key, agent, seq, seq * 1_000_000_000 if tick is None else tick)


def feed(tr, clk, seqs, step=1.0):
    for s in seqs:
        clk.t += step
        tr.feed(pkt(s))


def tracker(**kw):
    clk = Clock()
    return heartbeat.Tracker(KEY, clock=clk, **kw), clk


def test_healthy_stream_passes():
    tr, clk = tracker(deadline_s=3)
    feed(tr, clk, range(10))
    assert tr.result().status == PASS


def test_overdue_after_deadline_uses_verifier_clock():
    tr, clk = tracker(deadline_s=3)
    feed(tr, clk, range(5))
    clk.t += 10                                   # host starves the Realm; nothing arrives
    assert tr.result().status == FAIL


def test_never_received_is_fail_only_after_deadline():
    tr, clk = tracker(deadline_s=3)
    assert tr.result().status == PASS or tr.result().warnings   # too early to judge
    clk.t += 10
    assert tr.result().status == FAIL


def test_bad_mac_replay_and_malformed():
    tr, clk = tracker()
    feed(tr, clk, [0, 1, 2])
    assert tr.feed(pkt(3, key=b"x" * 32)) == "bad_mac"
    assert tr.feed(pkt(2)) == "replay"
    assert tr.feed(b"garbage") == "malformed"
    res = tr.result()
    assert res.status == FAIL
    assert {c.name for c in res.checks if c.status == FAIL} >= {"authentication", "replay/reorder"}


def test_dropped_heartbeats_detected_as_sequence_gap():
    tr, clk = tracker()
    feed(tr, clk, [0, 1, 5])
    res = tr.result()
    assert tr.missed == 3 and res.status == FAIL


def test_delay_is_warning_not_failure():
    tr, clk = tracker(delay_tol_s=0.5)
    clk.t = 1; tr.feed(pkt(0, tick=0))
    clk.t = 9; tr.feed(pkt(1, tick=1_000_000_000))     # agent says 1s passed, verifier saw 8s
    res = tr.result()
    assert tr.delayed == 1 and res.status == PASS and res.warnings


def test_udp_end_to_end_with_realm_agent():
    port = _free_port()
    out = {}
    t = threading.Thread(target=lambda: out.update(tr=heartbeat.listen(port, KEY, 2.0, 1.5, bind="127.0.0.1")))
    t.start()
    time.sleep(0.2)
    send("127.0.0.1", port, KEY, count=5, interval=0.1)
    t.join()
    assert out["tr"].ok == 5 and out["tr"].result().status in (PASS, FAIL)
    assert out["tr"].bad_mac == 0 and out["tr"].missed == 0


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p
