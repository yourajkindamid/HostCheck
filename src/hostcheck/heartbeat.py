"""Layer 3b: heartbeat tracking on the trusted outside machine.

The verifier's own clock decides whether a heartbeat is overdue, so a Realm that is
starved, killed or cut off is noticed even though it cannot report anything.
Prototype authentication is an HMAC with a pre-shared key (see README, Limitations).
"""
import hashlib
import hmac
import json
import socket
import time

from .common import FAIL, PASS, WARN, LayerResult


def mac(key, agent_id, seq, tick):
    return hmac.new(key, f"{agent_id}|{seq}|{tick}".encode(), hashlib.sha256).hexdigest()


def make_packet(key, agent_id, seq, tick):
    return json.dumps({"id": agent_id, "seq": seq, "tick": tick,
                       "mac": mac(key, agent_id, seq, tick)}).encode()


class Tracker:
    def __init__(self, key, deadline_s=5.0, clock=time.monotonic, delay_tol_s=0.5):
        self.key, self.deadline_s, self.clock, self.delay_tol_s = key, deadline_s, clock, delay_tol_s
        self.started = clock()
        self.last_rx = self.last_seq = self.last_tick = None
        self.ok = self.bad_mac = self.malformed = self.replays = self.missed = self.delayed = 0

    def feed(self, raw):
        now = self.clock()
        try:
            p = json.loads(raw)
            seq, tick, agent_id, got = int(p["seq"]), int(p["tick"]), str(p["id"]), str(p["mac"])
        except Exception:
            self.malformed += 1
            return "malformed"
        if not hmac.compare_digest(got, mac(self.key, agent_id, seq, tick)):
            self.bad_mac += 1
            return "bad_mac"
        event = "ok"
        if self.last_seq is not None:
            if seq <= self.last_seq:
                self.replays += 1
                return "replay"
            if seq > self.last_seq + 1:
                self.missed += seq - self.last_seq - 1
                event = f"missed {seq - self.last_seq - 1}"
            if (now - self.last_rx) - (tick - self.last_tick) / 1e9 > self.delay_tol_s:
                self.delayed += 1
                event = "delayed"
        self.last_seq, self.last_tick, self.last_rx = seq, tick, now
        self.ok += 1
        return event

    def overdue(self):
        return self.clock() - (self.last_rx if self.last_rx is not None else self.started) > self.deadline_s

    def result(self) -> LayerResult:
        res = LayerResult("Layer 3: heartbeat")
        if self.ok == 0:
            res.add("heartbeats received", FAIL if self.overdue() else WARN,
                    "none received" + (f" within {self.deadline_s}s" if self.overdue() else " yet"))
        else:
            res.add("heartbeats received", PASS, f"{self.ok} valid")
            res.add("deadline", FAIL if self.overdue() else PASS,
                    f"last heartbeat older than {self.deadline_s}s" if self.overdue() else "")
        res.add("authentication", FAIL if self.bad_mac or self.malformed else PASS,
                f"{self.bad_mac} bad MAC, {self.malformed} malformed" if self.bad_mac or self.malformed else "")
        res.add("replay/reorder", FAIL if self.replays else PASS, f"{self.replays} replayed or reordered" if self.replays else "")
        res.add("sequence continuity", FAIL if self.missed else PASS, f"{self.missed} heartbeat(s) lost" if self.missed else "")
        res.add("timing", WARN if self.delayed else PASS,
                f"{self.delayed} heartbeat(s) arrived later than the agent's own clock allows" if self.delayed else "")
        return res


def listen(port, key, deadline_s, duration_s, bind="0.0.0.0", on_event=None):
    tracker = Tracker(key, deadline_s)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((bind, port))
    sock.settimeout(0.2)
    end = time.monotonic() + duration_s
    try:
        while time.monotonic() < end:
            try:
                raw, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            ev = tracker.feed(raw)
            if on_event:
                on_event(ev, addr)
    finally:
        sock.close()
    return tracker
