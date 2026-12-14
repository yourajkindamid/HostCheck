"""End-to-end tests that drive the real CLI, the real C sampler and the real shell scripts."""
import json
import os
import shutil
import signal
import subprocess
import sys
import time

import pytest

from synth import make_token, new_key

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def hc(*args, **kw):
    return subprocess.run([sys.executable, "-m", "hostcheck", *map(str, args)], cwd=ROOT,
                          capture_output=True, text=True, **kw)


def fake_gap_log(path, n=80, spike=False):
    lines = ['HCJ {"type":"hdr","freq":1000,"period_ticks":100,"spin_ticks":5,"cpu":0}']
    for i in range(n):
        g = 4000 if (spike and i == 40) else 10 + i % 7
        lines.append('HCJ {"type":"win","seq":%d,"tick":%d,"samples":9,"max_gap":%d,"wake_late":%d}' % (i, i * 100, g, 20 + i % 5))
    path.write_text("\n".join(lines) + "\n")


@pytest.fixture()
def lab(tmp_path):
    """A 'known-clean' setup: golden values, host artifact manifest, gap baseline."""
    cpak = new_key()
    nonce = bytes(range(64))
    clean = make_token(cpak=cpak, nonce=nonce)
    (tmp_path / "clean.cbor").write_bytes(clean.raw)
    (tmp_path / "cpak.pem").write_bytes(clean.cpak_pem)
    (tmp_path / "nonce.hex").write_text(nonce.hex())
    assert hc("token-save", tmp_path / "clean.cbor", tmp_path / "golden.json", "--note", "test").returncode == 0

    art = tmp_path / "art"
    art.mkdir()
    (art / "Image").write_bytes(b"host-kernel" * 100)
    (art / "lkvm").write_bytes(b"vmm")
    assert hc("manifest-create", "--root", art, "--out", tmp_path / "m.json").returncode == 0

    fake_gap_log(tmp_path / "base.log")
    assert hc("gaps-baseline", tmp_path / "base.log", "--out", tmp_path / "base.json").returncode == 0
    return dict(t=tmp_path, art=art, cpak=cpak, nonce=nonce)


def report(lab, token="clean.cbor", log="base.log"):
    t = lab["t"]
    return hc("report", "--token", t / token, "--golden", t / "golden.json", "--nonce", (t / "nonce.hex").read_text(),
              "--cpak", t / "cpak.pem", "--manifest", t / "m.json", "--root", lab["art"],
              "--log", t / log, "--baseline", t / "base.json")


def test_clean_everything_passes(lab):
    r = report(lab)
    assert r.returncode == 0, r.stdout
    assert "NO EVIDENCE OF TAMPERING" in r.stdout and "NOT proof" in r.stdout


def test_tampered_firmware_caught_by_layer1_only(lab):
    t = lab["t"]
    (t / "bad.cbor").write_bytes(make_token(cpak=lab["cpak"], nonce=lab["nonce"], sw_measure=b"\x99" * 32).raw)
    r = report(lab, token="bad.cbor")
    assert r.returncode == 1
    assert "Layer 1: firmware + realm attestation: FAIL" in r.stdout
    assert "Layer 2: host image integrity: PASS" in r.stdout
    assert "Layer 3: realm-side gap sampler: PASS" in r.stdout


def test_modified_host_kernel_passes_layer1_but_fails_layer2(lab):
    """The CCA gap: attestation cannot see the host kernel, the manifest can."""
    (lab["art"] / "Image").write_bytes(b"backdoored-kernel" * 100)
    r = report(lab)
    assert r.returncode == 1
    assert "Layer 1: firmware + realm attestation: PASS" in r.stdout
    assert "Layer 2: host image integrity: FAIL" in r.stdout
    assert "MODIFIED" in r.stdout


def test_stalled_realm_caught_by_layer3_only(lab):
    fake_gap_log(lab["t"] / "stalled.log", spike=True)
    r = report(lab, log="stalled.log")
    assert r.returncode == 1
    assert "Layer 1: firmware + realm attestation: PASS" in r.stdout
    assert "Layer 2: host image integrity: PASS" in r.stdout
    assert "Layer 3: realm-side gap sampler: FAIL" in r.stdout


def test_replayed_token_caught_by_freshness(lab):
    r = hc("token-check", lab["t"] / "clean.cbor", "--nonce", bytes([1] * 64).hex(), "--cpak", lab["t"] / "cpak.pem")
    assert r.returncode == 1 and "freshness" in r.stdout


def test_skipped_layers_are_reported_not_passed(lab):
    r = hc("report", "--manifest", lab["t"] / "m.json", "--root", lab["art"])
    assert r.returncode == 0 and "Layers run: L2" in r.stdout and "Layer 1: firmware + realm attestation: SKIP" in r.stdout


def test_json_output_is_valid(lab):
    r = hc("manifest-verify", lab["t"] / "m.json", "--root", lab["art"], "--json")
    assert json.loads(r.stdout)[0]["status"] == "PASS"


def test_usage_error_exit_code_2(lab):
    assert hc("token-check", lab["t"] / "does-not-exist").returncode == 2


# ---- shell scripts ---------------------------------------------------------
def test_get_token_roundtrip_through_console_log(lab, tmp_path):
    t = lab["t"]
    env = dict(os.environ, TOKEN_CMD=f"cat {t / 'clean.cbor'}")
    out = subprocess.run(["sh", os.path.join(ROOT, "realm/get_token.sh"), lab["nonce"].hex()], env=env,
                         capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    noisy = "boot noise\r\n" + out.stdout.replace("\n", "\r\n") + "# prompt\r\n"   # serial consoles add CRs
    (tmp_path / "console.log").write_text(noisy)
    assert hc("extract-token", tmp_path / "console.log", "--out", tmp_path / "tok.b64").returncode == 0
    r = hc("token-check", tmp_path / "tok.b64", "--golden", t / "golden.json", "--nonce", lab["nonce"].hex(),
           "--cpak", t / "cpak.pem")
    assert r.returncode == 0, r.stdout


def test_get_token_rejects_bad_nonce():
    r = subprocess.run(["sh", os.path.join(ROOT, "realm/get_token.sh"), "abcd"], capture_output=True, text=True)
    assert r.returncode == 2


def test_baseline_sh_wrapper(lab):
    sh = os.path.join(ROOT, "scripts/baseline.sh")
    m = lab["t"] / "wrapped.json"
    assert subprocess.run([sh, "create", lab["art"], m], capture_output=True).returncode == 0
    assert subprocess.run([sh, "verify", m, lab["art"]], capture_output=True).returncode == 0
    (lab["art"] / "lkvm").write_bytes(b"trojan")
    assert subprocess.run([sh, "verify", m, lab["art"]], capture_output=True).returncode == 1


# ---- the real C sampler, frozen by the real injector script ------------------
@pytest.fixture(scope="module")
def sampler(tmp_path_factory):
    if not shutil.which("cc"):
        pytest.skip("no C compiler")
    exe = tmp_path_factory.mktemp("bin") / "gap_sampler"
    subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", exe, os.path.join(ROOT, "realm/gap_sampler.c")], check=True)
    return str(exe)


def run_sampler(exe, out, args=("-n", "60", "-s", "2", "-p", "20")):
    return subprocess.Popen([exe, *args], stdout=open(out, "w"))


def test_sampler_emits_parseable_output(sampler, tmp_path):
    p = run_sampler(sampler, tmp_path / "s.log", ("-n", "10", "-s", "2", "-p", "20"))
    assert p.wait(10) == 0
    assert hc("gaps-baseline", tmp_path / "s.log", "--out", tmp_path / "b.json").returncode == 0


def test_sampler_rejects_bad_args(sampler):
    assert subprocess.run([sampler, "-s", "50", "-p", "10"], capture_output=True).returncode == 2


def test_real_sampler_detects_real_freeze(sampler, tmp_path):
    p = run_sampler(sampler, tmp_path / "clean.log")
    assert p.wait(15) == 0
    assert hc("gaps-baseline", tmp_path / "clean.log", "--out", tmp_path / "base.json").returncode == 0
    # fresh clean run must pass (generous floor: 20 ms in ns ticks, so CI scheduler noise cannot flake this)
    p = run_sampler(sampler, tmp_path / "again.log")
    assert p.wait(15) == 0
    r = hc("gaps-check", tmp_path / "again.log", "--baseline", tmp_path / "base.json", "--floor", 20_000_000)
    assert r.returncode == 0, r.stdout

    # now play the adversarial host: freeze the process for 0.6 s using the injector script
    p = run_sampler(sampler, tmp_path / "attack.log")
    time.sleep(0.2)
    env = dict(os.environ, PID=str(p.pid), STALL="0.6", RUN="0.1", CYCLES="1", LOG=str(tmp_path / "truth.log"))
    inj = subprocess.run(["bash", os.path.join(ROOT, "host/starve_realm.sh")], env=env, capture_output=True, text=True)
    assert inj.returncode == 0, inj.stderr
    assert p.wait(15) == 0
    assert "inject=SIGSTOP" in (tmp_path / "truth.log").read_text()          # ground truth recorded
    r = hc("gaps-check", tmp_path / "attack.log", "--baseline", tmp_path / "base.json", "--floor", 20_000_000)
    assert r.returncode == 1, r.stdout
    assert "spikes" in r.stdout


def test_injector_without_target_fails_cleanly():
    env = dict(os.environ, PROC="definitely-not-running-xyz")
    env.pop("PID", None)
    r = subprocess.run(["bash", os.path.join(ROOT, "host/starve_realm.sh")], env=env, capture_output=True, text=True)
    assert r.returncode == 1
