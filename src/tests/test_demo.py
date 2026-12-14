"""The quick demo is part of the product: it must behave as it describes, on every layer."""
import base64
import os
import subprocess
import sys

import pytest

from hostcheck import cca_token, golden
from synth import make_token, new_key

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo", "quick_demo.py")


def demo(*args):
    r = subprocess.run([sys.executable, DEMO, *args, "--no-color"], capture_output=True, text=True, cwd=ROOT, timeout=120)
    return r.returncode, r.stdout


def test_layer1_with_generated_tokens():
    rc, out = demo("l1", "--synthetic")
    assert rc == 0 and "UNEXPECTED" not in out and "GENERATED" in out
    assert "golden realm.rim" in out and "realm signature (RAK): signature does not verify" in out


def test_layer1_with_real_style_files(tmp_path):
    """Files shaped exactly like the ones captured from the FVP: base64 text tokens, hex nonce, golden.json."""
    cpak, nonce = new_key(), os.urandom(64)
    base = make_token(cpak=cpak, nonce=b"\x07" * 64)
    b64 = lambda t: base64.encodebytes(t.raw)  # noqa: E731
    (tmp_path / "token.txt").write_bytes(b64(base))
    (tmp_path / "token2.txt").write_bytes(b64(make_token(cpak=cpak, nonce=b"\x08" * 64)))
    (tmp_path / "token_m500.txt").write_bytes(b64(make_token(cpak=cpak, rim=b"\xab" * 32)))
    (tmp_path / "token3.txt").write_bytes(b64(make_token(cpak=cpak, nonce=nonce)))
    (tmp_path / "nonce.hex").write_text(nonce.hex() + "\n")
    golden.save(cca_token.stable_claims(cca_token.parse(base.raw)), tmp_path / "golden.json")
    rc, out = demo("l1", "--tokens", str(tmp_path))
    assert rc == 0 and "REAL tokens" in out and "UNEXPECTED" not in out


def test_layer1_flags_a_lab_that_does_not_behave(tmp_path):
    """If the saved files do not tell the expected story the demo must say so, not pretend."""
    cpak = new_key()
    t = make_token(cpak=cpak, nonce=b"\x07" * 64)
    for n in ("token.txt", "token2.txt", "token_m500.txt", "token3.txt"):   # m500 token identical to the base: no RIM change
        (tmp_path / n).write_bytes(base64.encodebytes(t.raw))
    (tmp_path / "nonce.hex").write_text((b"\x07" * 64).hex())
    golden.save(cca_token.stable_claims(cca_token.parse(t.raw)), tmp_path / "golden.json")
    rc, out = demo("l1", "--tokens", str(tmp_path))
    assert rc == 1 and "UNEXPECTED" in out


def test_layer2_with_stand_in_files():
    rc, out = demo("l2")
    assert rc == 0 and "UNEXPECTED" not in out and "STAND-IN" in out
    assert "file Image: MODIFIED" in out and "file bl31.bin: MISSING" in out and "manifest signature" in out


def test_layer2_with_a_real_style_folder(tmp_path):
    art = tmp_path / "cca-3world"
    art.mkdir()
    for n in ("Image", "bl31.bin", "rmm.img", "fip.bin"):
        (art / n).write_bytes(os.urandom(2048))
    (art / "host-rootfs.ext2").write_bytes(os.urandom(100_000))
    rc, out = demo("l2", "--artifacts", str(art))
    assert rc == 0 and "REAL files" in out and "host-rootfs.ext2" not in out    # big rootfs skipped by default


def test_layer3_with_recorded_logs():
    rc, out = demo("l3", "--recorded")
    assert rc == 0 and "RECORDED" in out and "UNEXPECTED" not in out
    assert "deadline" in out and "worst gap" in out


@pytest.mark.skipif(os.name == "nt", reason="live freeze is exercised on Windows by hand (NtSuspendProcess)")
def test_layer3_live_freeze_is_detected():
    rc, out = demo("l3")
    assert rc == 0 and "RECORDED" not in out and "UNEXPECTED" not in out
    assert "worst gap" in out
