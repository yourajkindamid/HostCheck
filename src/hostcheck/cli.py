"""Command line interface:  python -m hostcheck <command> --help"""
import argparse
import json
import os
import re
import sys

from . import cca_token, gaps, golden, heartbeat, manifest
from .common import FAIL, SKIP, skipped


def _read(path, mode="rb"):
    with open(path, mode) as f:
        return f.read()


def _nonce(arg):
    if not arg:
        return None
    n = bytes.fromhex(arg.strip())
    if len(n) != 64:
        raise SystemExit(f"nonce must be 64 bytes (128 hex chars), got {len(n)}")
    return n


def _emit(results, as_json):
    results = results if isinstance(results, list) else [results]
    if as_json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        print("\n".join(r.render() for r in results))
    return 1 if any(r.status == FAIL for r in results) else 0


# ---- Layer 1 -------------------------------------------------------------
def cmd_nonce(a):
    n = os.urandom(64).hex()
    if a.out:
        with open(a.out, "w") as f:
            f.write(n + "\n")
    print(n)


def cmd_extract(a):
    text = _read(a.log, "r").replace("\r", "")
    blocks = re.findall(r"-----BEGIN HC TOKEN-----(.*?)-----END HC TOKEN-----", text, re.S)
    if not blocks:
        raise SystemExit("no HC TOKEN block found in log")
    b64 = re.sub(r"[^A-Za-z0-9+/=]", "", blocks[-1])
    with open(a.out, "w") as f:
        f.write(b64 + "\n")
    print(f"wrote {a.out} ({len(b64)} base64 chars; {len(blocks)} block(s) in log, used the last)")


def cmd_dump(a):
    print(cca_token.describe(cca_token.parse(_read(a.token))))


def cmd_token_save(a):
    tok = cca_token.parse(_read(a.token))
    golden.save(cca_token.stable_claims(tok), a.golden, a.note or "")
    print(f"saved golden values to {a.golden}")


def _l1(a):
    return cca_token.check_token(
        _read(a.token), golden=golden.load(a.golden) if a.golden else None,
        nonce=_nonce(a.nonce), cpak_pem=_read(a.cpak) if a.cpak else None,
        allow_insecure_lifecycle=a.allow_insecure_lifecycle, pin_instance=a.pin_instance)


def cmd_token_check(a):
    return _emit(_l1(a), a.json)


# ---- Layer 2 -------------------------------------------------------------
def cmd_keygen(a):
    print("wrote %s (KEEP OFF THE HOST) and %s" % manifest.keygen(a.prefix))


def cmd_manifest_create(a):
    m = manifest.create(a.root, a.paths or None, a.exclude)
    if a.sign_key:
        manifest.sign(m, _read(a.sign_key))
    manifest.save(m, a.out)
    print(f"{len(m['files'])} files hashed -> {a.out}" + (" (signed)" if a.sign_key else ""))


def _l2(a):
    return manifest.verify(manifest.load(a.manifest), a.root, pubkey_pem=_read(a.pubkey) if a.pubkey else None,
                           strict_new=a.strict_new, extra_excludes=a.exclude)


def cmd_manifest_verify(a):
    return _emit(_l2(a), a.json)


# ---- Layer 3 -------------------------------------------------------------
def cmd_gaps_baseline(a):
    base = gaps.make_baseline(gaps.parse(_read(a.log, "r").splitlines()))
    with open(a.out, "w") as f:
        json.dump(base, f, indent=2)
    print(f"baseline from {base['n_windows']} windows -> {a.out}\n{json.dumps(base)}")


def _l3(a):
    base = json.loads(_read(a.baseline, "r"))
    return gaps.check(gaps.parse(_read(a.log, "r").splitlines()), base,
                      factor=a.factor, floor=a.floor, min_flagged=a.min_flagged)


def cmd_gaps_check(a):
    return _emit(_l3(a), a.json)


def cmd_heartbeat(a):
    key = bytes.fromhex(_read(a.key, "r").strip())
    print(f"listening on udp/{a.port} for {a.duration}s (deadline {a.deadline}s)...", file=sys.stderr)
    t = heartbeat.listen(a.port, key, a.deadline, a.duration, on_event=lambda ev, addr: print(f"{addr[0]}: {ev}"))
    return _emit(t.result(), a.json)


# ---- combined report -----------------------------------------------------
def _interpret(l1, l2, l3):
    s = (l1.status, l2.status, l3.status)
    notes = []
    if s[0] == FAIL:
        notes.append("Layer 1 FAIL: firmware/Realm measurements, signatures or freshness do not match. Treat the platform as untrusted.")
    if s[1] == FAIL:
        notes.append("Layer 2 FAIL: host artifacts on disk differ from the manifest. CCA attestation alone would NOT have caught this.")
    if s[2] == FAIL:
        notes.append("Layer 3 FAIL: the host is starving, delaying or cutting off the Realm (or is heavily overloaded). Evidence of misbehaviour, not proof of what changed.")
    if not notes:
        notes.append("No evidence of tampering found by the layers that ran. This is NOT proof that the host is clean "
                     "(runtime-only compromise that behaves normally toward the Realm is invisible to all three layers).")
    ran = [n for n, st in zip(("L1", "L2", "L3"), s) if st != SKIP]
    notes.append("Layers run: " + (", ".join(ran) or "none"))
    return notes


def cmd_report(a):
    l1 = _l1(a) if a.token else skipped("Layer 1: firmware + realm attestation", "no --token")
    l2 = _l2(a) if a.manifest else skipped("Layer 2: host image integrity", "no --manifest")
    l3 = _l3(a) if a.log and a.baseline else skipped("Layer 3: realm-side gap sampler", "no --log/--baseline")
    rc = _emit([l1, l2, l3], a.json)
    if not a.json:
        print("\nVERDICT: " + ("FAIL" if rc else "NO EVIDENCE OF TAMPERING"))
        print("\n".join("  " + n for n in _interpret(l1, l2, l3)))
    return rc


# ---- argument parsing ----------------------------------------------------
def _l1_args(p, opt):
    if opt:
        p.add_argument("--token")
    else:
        p.add_argument("token")
    p.add_argument("--golden")
    p.add_argument("--nonce", help="128 hex chars issued by `hostcheck nonce`")
    p.add_argument("--cpak", help="PEM public key of the platform attestation key")
    p.add_argument("--allow-insecure-lifecycle", action="store_true")
    p.add_argument("--pin-instance", action="store_true", help="fail if platform instance id differs from golden")


def _l2_args(p, opt):
    if opt:
        p.add_argument("--manifest")
    else:
        p.add_argument("manifest")
    p.add_argument("--root", default=".")
    p.add_argument("--pubkey")
    p.add_argument("--strict-new", action="store_true")
    p.add_argument("--exclude", action="append", default=[])


def _l3_args(p):
    p.add_argument("--log")
    p.add_argument("--baseline")
    p.add_argument("--factor", type=float, default=5.0)
    p.add_argument("--floor", type=float, default=0)
    p.add_argument("--min-flagged", type=int, default=1)


def build_parser():
    ap = argparse.ArgumentParser(prog="hostcheck", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_, json_flag=False):
        p = sub.add_parser(name, help=help_)
        p.set_defaults(fn=fn)
        if json_flag:
            p.add_argument("--json", action="store_true")
        return p

    p = add("nonce", cmd_nonce, "make a fresh 64-byte challenge"); p.add_argument("--out")
    p = add("extract-token", cmd_extract, "pull the token out of a captured console log")
    p.add_argument("log"); p.add_argument("--out", required=True)
    p = add("dump", cmd_dump, "print every claim in a token"); p.add_argument("token")
    p = add("token-save", cmd_token_save, "save golden values from a known-clean token")
    p.add_argument("token"); p.add_argument("golden"); p.add_argument("--note", help="record the Realm launch command here")
    p = add("token-check", cmd_token_check, "Layer 1 check", True)
    _l1_args(p, False)
    p = add("keygen", cmd_keygen, "make an Ed25519 key pair for signing manifests"); p.add_argument("prefix")
    p = add("manifest-create", cmd_manifest_create, "hash host artifacts into a manifest")
    p.add_argument("--root", required=True); p.add_argument("--out", required=True)
    p.add_argument("--exclude", action="append", default=[]); p.add_argument("--sign-key")
    p.add_argument("paths", nargs="*")
    p = add("manifest-verify", cmd_manifest_verify, "Layer 2 check", True)
    _l2_args(p, False)
    p = add("gaps-baseline", cmd_gaps_baseline, "build a gap baseline from a clean console log")
    p.add_argument("log"); p.add_argument("--out", required=True)
    p = add("gaps-check", cmd_gaps_check, "Layer 3 check of a console log", True)
    p.add_argument("log"); p.add_argument("--baseline", required=True)
    p.add_argument("--factor", type=float, default=5.0); p.add_argument("--floor", type=float, default=0)
    p.add_argument("--min-flagged", type=int, default=1)
    p = add("heartbeat", cmd_heartbeat, "listen for Realm heartbeats", True)
    p.add_argument("--port", type=int, default=9999); p.add_argument("--key", required=True, help="file with hex key")
    p.add_argument("--deadline", type=float, default=5.0); p.add_argument("--duration", type=float, default=30.0)
    p = add("report", cmd_report, "run every layer you give inputs for and interpret the combination", True)
    _l1_args(p, True); _l2_args(p, True); _l3_args(p)
    return ap


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a) or 0
    except (OSError, ValueError, cca_token.TokenError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
