#!/usr/bin/env python3
"""HostCheck quick demo: every layer in about a minute each, no FVP boot needed.

    python demo/quick_demo.py l1            Layer 1: attestation tokens
    python demo/quick_demo.py l2            Layer 2: host file integrity
    python demo/quick_demo.py l3            Layer 3: starvation detection
    python demo/quick_demo.py all           all three, then a summary

Options:  --pause           wait for Enter between steps (so you can talk)
          --verbose         list every check, not only failures, warnings and the key passes
          --tokens DIR      folder with your real FVP files for Layer 1 (default demo/lab)
          --artifacts DIR   your real cca-3world folder for Layer 2 (default: stand-in files)
          --synthetic       Layer 1: force generated tokens
          --recorded        Layer 3: use the recorded logs instead of running live
          --no-color

Every step states what it expects; a step that does not behave as expected is marked UNEXPECTED
and the exit code is 1, so you can rehearse and be sure before the real session.
"""
import argparse
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for sub in ("", "tests", "realm", "demo"):
    sys.path.insert(0, os.path.join(ROOT, sub))

from hostcheck import cca_token, gaps, golden, heartbeat, manifest  # noqa: E402
from hostcheck.common import FAIL, PASS  # noqa: E402
import freeze  # noqa: E402

COLORS = {"PASS": "32", "FAIL": "31", "WARN": "33", "SKIP": "90"}
REAL_LAB = ["token.txt", "token2.txt", "token_m500.txt", "token3.txt", "nonce.hex", "golden.json"]
BOOT_FILES = ["Image", "bl1.bin", "bl2.bin", "bl31.bin", "rmm.img", "fip.bin", "dt_bootargs.dtb",
              "FVP_AARCH64_EFI.fd", "kselftests.tgz", "modules.tgz"]


class Demo:
    def __init__(self, args):
        self.a = args
        self.unexpected = 0
        self.summary = []
        self.explained = set()  # warnings already shown once; later steps only count them
        self.color = not args.no_color and sys.stdout.isatty()
        if os.name == "nt":
            os.system("")  # enables ANSI colours in recent Windows terminals

    # ---- printing ----------------------------------------------------------
    def paint(self, text):
        if not self.color:
            return text
        for k, c in COLORS.items():
            text = text.replace(f"[{k}]", f"\033[{c}m[{k}]\033[0m").replace(f": {k}", f": \033[{c}m{k}\033[0m")
        return text

    def banner(self, title):
        print("\n" + "=" * 72 + f"\n{title}\n" + "=" * 72)

    def step(self, n, title, what, why):
        if self.a.pause:
            input("\n[Enter for the next step] ")
        print(f"\n--- Step {n}: {title}")
        print(f"  What we do : {what}")
        print(f"  Why        : {why}")

    def show(self, res, expect, only=None, meaning="", keep=()):
        """Print a result. Passing checks are collapsed to a count unless named in `keep` or --verbose."""
        lines, hidden, repeats = ["  " + res.render().splitlines()[0]], 0, 0
        for c in res.checks:
            if c.status == PASS and not self.a.verbose and not any(k in c.name for k in keep):
                hidden += 1
                continue
            if c.status == "WARN" and not self.a.verbose:
                if c.name in self.explained:
                    repeats += 1
                    continue
                self.explained.add(c.name)
            lines.append(f"    [{c.status}] {c.name}" + (f": {c.detail}" if c.detail else ""))
        if repeats:
            lines.append(f"    [WARN] {repeats} warning(s) already explained in an earlier step")
        if hidden:
            lines.append(f"    [PASS] {hidden} other check(s) passed")
        print(self.paint("\n".join(lines)))
        failed = {c.name for c in res.checks if c.status == FAIL}
        ok = res.status == expect and (only is None or failed == set(only))
        if not ok:
            self.unexpected += 1
        print("  Result     : " + ("as expected" if ok else f"UNEXPECTED (wanted {expect}"
                                    + (f", failing only {sorted(only)}" if only else "") + ")"))
        if meaning:
            print("  Meaning    : " + meaning)
        return ok

    def done(self, layer, caught, started):
        self.summary.append((layer, caught, time.time() - started))


# ---- Layer 1 ------------------------------------------------------------------
def load_real(d):
    rd = lambda n: open(os.path.join(d, n), "rb").read()  # noqa: E731
    return dict(label="REAL tokens captured from the Arm CCA FVP", base=rd("token.txt"), same=rd("token2.txt"),
                changed=rd("token_m500.txt"), fresh=rd("token3.txt"), old=rd("token2.txt"),
                nonce=bytes.fromhex(rd("nonce.hex").decode().strip()),
                golden=golden.load(os.path.join(d, "golden.json")))


def make_synthetic():
    from synth import make_token, new_key
    cpak, nonce = new_key(), os.urandom(64)
    base = make_token(cpak=cpak, nonce=b"\x07" * 64)
    return dict(label="GENERATED tokens (same structure and signatures as real ones)", base=base.raw,
                same=make_token(cpak=cpak, nonce=b"\x08" * 64).raw, changed=make_token(cpak=cpak, rim=b"\xab" * 32).raw,
                fresh=make_token(cpak=cpak, nonce=nonce).raw, old=make_token(cpak=cpak, nonce=b"\x09" * 64).raw,
                nonce=nonce, golden=cca_token.stable_claims(cca_token.parse(base.raw)))


def raw_cbor(data):
    stripped = re.sub(rb"\s+", b"", data)
    try:
        return base64.b64decode(stripped, validate=True)
    except Exception:
        return data


def demo_l1(d):
    t0 = time.time()
    lab_dir = d.a.tokens
    use_real = not d.a.synthetic and all(os.path.isfile(os.path.join(lab_dir, n)) for n in REAL_LAB)
    lab = load_real(lab_dir) if use_real else make_synthetic()
    d.banner("LAYER 1: Is the firmware + Realm what we expect, and is this evidence genuine and fresh?")
    print(f"Using: {lab['label']}")
    if not use_real:
        print(f"(To use your real files, put {', '.join(REAL_LAB)} in {lab_dir})")

    d.step(1, "Look inside a token", "decode a CCA attestation token",
           "a token is the Realm's signed 'ID card': it lists the firmware measured and the Realm's own hash (RIM)")
    s = cca_token.stable_claims(cca_token.parse(lab["base"]))
    comps = [c.get("type", "?") for c in s["platform"]["sw_components"]]
    print(f"  Platform profile : {s['platform']['profile']}")
    print(f"  Lifecycle        : {s['platform']['lifecycle']:#06x} (0x30xx = secured)")
    print(f"  Firmware measured: {len(comps)} components: {', '.join(comps)}")
    print(f"  Realm RIM        : {s['realm']['rim'][:32]}...  (hash of what the Realm started with)")

    d.step(2, "Is the token genuine?", "verify the signature and the link between the two tokens",
           "proves the token was produced by the key it carries and that platform and realm tokens belong together")
    d.show(cca_token.check_token(lab["base"]), PASS, keep=("signature", "binding"),
           meaning="PASS with warnings: the warnings list what we have NOT been given yet (a trusted platform key, a nonce)")

    d.step(3, "Same Realm, second token: does it match our golden values?", "compare a new token to the saved known-good values",
           "proves the golden values are stable: a clean Realm keeps producing the same measurements")
    d.show(cca_token.check_token(lab["same"], golden=lab["golden"]), PASS,
           keep=("golden platform.sw_components", "golden realm.rim"),
           meaning="every measurement matches even though the signature and challenge are different each time")

    d.step(4, "Realm started with different settings", "check a token from a Realm launched with a different memory size",
           "the host chooses how a Realm is launched; the RIM exposes any deviation")
    d.show(cca_token.check_token(lab["changed"], golden=lab["golden"]), FAIL, only={"golden realm.rim"},
           meaning="exactly one line fails: the Realm's own hash. The firmware lines still pass")

    d.step(5, "Replay: an old token presented as new", "give the verifier a fresh random challenge and check two tokens",
           "without a fresh challenge a host could replay an old good token forever")
    print("  Token made for THIS challenge:")
    d.show(cca_token.check_token(lab["fresh"], nonce=lab["nonce"]), PASS, keep=("freshness",))
    print("  Old token shown against the same challenge:")
    d.show(cca_token.check_token(lab["old"], nonce=lab["nonce"]), FAIL, only={"freshness (realm challenge == nonce)"},
           keep=("freshness",),
           meaning="the old token is rejected because it does not contain our new challenge")

    d.step(6, "Tampering with a token", "flip one bit inside the Realm's hash and re-check",
           "shows the signature protects the token's contents")
    raw = raw_cbor(lab["base"])
    rim = cca_token.parse(raw).realm.claims[cca_token.REALM["rim"]]
    forged = raw.replace(rim, rim[:-1] + bytes([rim[-1] ^ 1]), 1)
    d.show(cca_token.check_token(forged), FAIL, only={"realm signature (RAK)"}, keep=("signature",),
           meaning="one flipped bit breaks the signature")
    print("\n  Honest note: on the FVP the signing keys are public test keys, so this layer proves the")
    print("  verification LOGIC works. On real hardware the keys are protected by the platform.")
    d.done("Layer 1", "changed Realm launch (RIM), replayed token, edited token", t0)


# ---- Layer 2 ------------------------------------------------------------------
def build_boot_dir(d, tmp):
    boot = os.path.join(tmp, "cca-3world")
    os.makedirs(boot)
    real = d.a.artifacts
    if real:
        names = list(BOOT_FILES) + (["host-rootfs.ext2"] if d.a.include_rootfs else [])
        for n in names:
            src = os.path.join(real, n)
            if os.path.isfile(src):
                shutil.copy2(src, boot)
        print(f"Using REAL files from {real}: {', '.join(sorted(os.listdir(boot)))}")
    else:
        for n in BOOT_FILES:
            with open(os.path.join(boot, n), "wb") as f:
                f.write(b"" if n.endswith(".tgz") else os.urandom(65536 if n == "Image" else 4096))
        print("Using STAND-IN files with the same names as the real cca-3world folder")
        print("(use --artifacts <your cca-3world folder> to run on the real files)")
    return boot


def demo_l2(d):
    t0 = time.time()
    tmp = tempfile.mkdtemp(prefix="hostcheck_demo_l2_")
    try:
        d.banner("LAYER 2: Are the files the host boots from unchanged?")
        boot = build_boot_dir(d, tmp)
        priv, pub = manifest.keygen(os.path.join(tmp, "keys", "manifest"))
        pubpem = open(pub, "rb").read()

        d.step(1, "Take a signed fingerprint of every host file", "hash each file (SHA-256) and sign the list",
               "the list is the 'known-good' record; the signature stops anyone editing the list itself")
        m = manifest.sign(manifest.create(boot), open(priv, "rb").read())
        for name, info in list(m["files"].items())[:3]:
            print(f"  {name:24s} {info['sha256'][:24]}...  ({info['size']} bytes)")
        print(f"  ... {len(m['files'])} files in total")

        d.step(2, "Check the untouched files", "verify the folder against the signed list", "a clean folder must pass")
        d.show(manifest.verify(m, boot, pubkey_pem=pubpem), PASS)

        victim = "Image" if "Image" in m["files"] else sorted(m["files"])[0]
        gone = "bl31.bin" if "bl31.bin" in m["files"] else sorted(m["files"])[-1]

        def scenario(edit):
            copy = os.path.join(tmp, "copy")
            shutil.copytree(boot, copy)
            try:
                edit(copy)
                return copy
            except Exception:
                shutil.rmtree(copy)
                raise

        d.step(3, "Append ONE byte to the host kernel", f"add a single zero byte to {victim} in a copy",
               "a backdoored kernel would be far more than one byte; this is the smallest possible change")
        copy = scenario(lambda c: open(os.path.join(c, victim), "ab").write(b"\x00"))
        d.show(manifest.verify(m, copy, pubkey_pem=pubpem), FAIL, only={f"file {victim}"},
               meaning="the changed file is named. This is the host kernel attestation (Layer 1) cannot see")
        shutil.rmtree(copy)

        d.step(4, "Drop a new file into the folder", "add backdoor.sh", "attackers add files as well as edit them")
        copy = scenario(lambda c: open(os.path.join(c, "backdoor.sh"), "w").write("x"))
        print("  Default (warning):")
        d.show(manifest.verify(m, copy, pubkey_pem=pubpem), PASS)
        print("  With --strict-new (failure):")
        d.show(manifest.verify(m, copy, pubkey_pem=pubpem, strict_new=True), FAIL, only={"file backdoor.sh"})
        shutil.rmtree(copy)

        d.step(5, "Delete a file", f"remove {gone}", "removing a firmware stage is also tampering")
        copy = scenario(lambda c: os.remove(os.path.join(c, gone)))
        d.show(manifest.verify(m, copy, pubkey_pem=pubpem), FAIL, only={f"file {gone}"})
        shutil.rmtree(copy)

        d.step(6, "Edit the record itself", "change one character of a stored hash", "an attacker could 'approve' a modified file")
        forged = dict(m, files={**m["files"], victim: {**m["files"][victim], "sha256": "0" * 64}})
        d.show(manifest.verify(forged, boot, pubkey_pem=pubpem), FAIL, only={"manifest signature", f"file {victim}"},
               meaning="the signature no longer matches, so the edited record is rejected")
        d.done("Layer 2", "modified kernel, added/deleted files, edited manifest", t0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---- Layer 3 ------------------------------------------------------------------
FLOOR = 20_000_000  # 20 ms in ns ticks: ignores ordinary scheduler jitter


def worst_ms(path):
    ev = gaps.parse(open(path, errors="replace").read().splitlines())
    w = [max(e.get("max_gap", 0), e.get("wake_late", 0)) for e in ev if e.get("type") == "win"]
    return max(w) / 1e6 if w else 0.0


def live_runs(d, tmp):
    sampler = os.path.join(ROOT, "realm", "gap_sampler.py")

    def run(name, stall=None):
        path = os.path.join(tmp, name)
        with open(path, "w") as f:
            p = subprocess.Popen([sys.executable, sampler, "-n", "60", "-s", "5", "-p", "50"], stdout=f)
            if stall:
                time.sleep(1.0)
                freeze.freeze_for(p.pid, stall)
            p.wait()
        return path
    print("Running the sampler live (3 runs of about 3 s)...")
    return run("baseline.log"), run("clean.log"), run("attack.log", stall=1.5)


def demo_l3(d):
    t0 = time.time()
    tmp = tempfile.mkdtemp(prefix="hostcheck_demo_l3_")
    try:
        d.banner("LAYER 3: Is the host starving the Realm?")
        rec = os.path.join(HERE, "recorded")
        live = not d.a.recorded
        if live:
            try:
                base_log, clean_log, attack_log = live_runs(d, tmp)
                print("(live: the sampler is a normal process on this machine and we freeze it, which is what a")
                print(" hypervisor that stops scheduling a VM looks like from the inside)")
            except OSError as e:
                print(f"Live freeze failed ({e}); falling back to the recorded logs.")
                live = False
        if not live:
            base_log, clean_log, attack_log = (os.path.join(rec, n) for n in ("baseline.log", "clean.log", "attack.log"))
            print("Using RECORDED logs: made earlier with the real sampler (gap_sampler.c) and the real freeze script.")

        d.step(1, "Learn what 'normal' looks like", "read a clean run and record how big the gaps normally are",
               "the sampler spins reading a clock; a big jump means it was not running. Normal jitter sets the baseline")
        base = gaps.make_baseline(gaps.parse(open(base_log, errors="replace").read().splitlines()))
        print(f"  {base['n_windows']} windows. Typical biggest gap: {base['max_gap']['p99'] / 1e6:.2f} ms, "
              f"typical late wake-up: {base['wake_late']['p99'] / 1e6:.2f} ms")

        def check(path):
            return gaps.check(gaps.parse(open(path, errors="replace").read().splitlines()), base, floor=FLOOR)

        d.step(2, "Check another normal run", "compare a second clean run to the baseline", "no false alarm when nothing is wrong")
        d.show(check(clean_log), PASS)

        d.step(3, "Freeze the 'VM' for 1.5 seconds", "pause the sampler, then let it continue",
               "this is what a hostile host can do to a Realm: stop scheduling it, with no hardware fault")
        res = check(attack_log)
        d.show(res, FAIL, meaning=f"the sampler noticed the stall afterwards: worst gap {worst_ms(attack_log):.0f} ms "
                                  "(the freeze lasted 1500 ms)")

        d.step(4, "A Realm that goes silent", "a Realm sends heartbeats, then stops; the verifier watches its own clock",
               "a frozen or killed Realm cannot report anything, so only a deadline on the OUTSIDE clock can notice")
        s = socket_port()
        key, out = b"demo-key" * 4, {}
        th = threading.Thread(target=lambda: out.update(t=heartbeat.listen(s, key, 1.5, 4.5, bind="127.0.0.1")))
        th.start()
        time.sleep(0.3)
        from heartbeat_agent import send
        send("127.0.0.1", s, key, count=4, interval=0.4)
        th.join()
        d.show(out["t"].result(), FAIL, only={"deadline"},
               meaning="four heartbeats arrived, then silence past the 1.5 s deadline: alarm raised by the verifier")
        d.done("Layer 3", "frozen/starved Realm, silent Realm", t0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def socket_port():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---- entry ----------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("layer", choices=["l1", "l2", "l3", "all"])
    ap.add_argument("--pause", action="store_true")
    ap.add_argument("--tokens", default=os.path.join(HERE, "lab"))
    ap.add_argument("--artifacts")
    ap.add_argument("--include-rootfs", action="store_true")
    ap.add_argument("--synthetic", action="store_true")
    ap.add_argument("--recorded", action="store_true")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--verbose", action="store_true", help="show every check, not just failures and warnings")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    d = Demo(a)
    for name, fn in (("l1", demo_l1), ("l2", demo_l2), ("l3", demo_l3)):
        if a.layer in (name, "all"):
            fn(d)
    if a.layer == "all":
        d.banner("SUMMARY")
        for layer, caught, secs in d.summary:
            print(f"  {layer}: caught {caught}  ({secs:.0f} s)")
        print("\n  Layer 1 sees firmware + Realm changes. Layer 2 sees host file changes that Layer 1 cannot.")
        print("  Layer 3 sees a host that starves the Realm. None of them proves a host is clean.")
    print("\nAll steps behaved as expected." if not d.unexpected else f"\n{d.unexpected} step(s) UNEXPECTED.")
    return 1 if d.unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
