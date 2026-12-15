#!/usr/bin/env python3
"""Realm-side heartbeat sender (stdlib only). Needs Python 3 inside the Realm image.

    python3 heartbeat_agent.py --host 10.0.2.2 --port 9999 --key-hex <hex> --interval 1 --count 60

`tick` is time.monotonic_ns(); on an arm64 Linux guest this is derived from the generic
timer. The verifier does not trust it for deadlines, only for a delay-consistency check.
"""
import argparse
import hashlib
import hmac
import json
import socket
import time


def send(host, port, key, agent_id="realm0", count=60, interval=1.0, start_seq=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for seq in range(start_seq, start_seq + count):
        tick = time.monotonic_ns()
        mac = hmac.new(key, f"{agent_id}|{seq}|{tick}".encode(), hashlib.sha256).hexdigest()
        sock.sendto(json.dumps({"id": agent_id, "seq": seq, "tick": tick, "mac": mac}).encode(), (host, port))
        time.sleep(interval)
    sock.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=9999)
    ap.add_argument("--key-hex", required=True)
    ap.add_argument("--id", default="realm0")
    ap.add_argument("--count", type=int, default=60)
    ap.add_argument("--interval", type=float, default=1.0)
    a = ap.parse_args()
    send(a.host, a.port, bytes.fromhex(a.key_hex), a.id, a.count, a.interval)
