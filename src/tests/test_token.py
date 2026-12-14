import base64

import pytest

from hostcheck import cca_token, golden
from hostcheck.common import FAIL, PASS, WARN
from synth import make_token, new_key


def status(res, name_part):
    return [c.status for c in res.checks if name_part in c.name]


def run(tok, **kw):
    return cca_token.check_token(tok.raw, **kw)


def test_clean_token_all_pass_with_cpak_and_nonce():
    t = make_token()
    res = run(t, cpak_pem=t.cpak_pem, nonce=t.nonce)
    assert res.status == PASS and not res.warnings[:1] or all(c.status != FAIL for c in res.checks)
    assert status(res, "realm signature") == [PASS]
    assert status(res, "binding") == [PASS]
    assert status(res, "platform signature") == [PASS]
    assert status(res, "freshness") == [PASS]


def test_missing_cpak_and_nonce_are_warnings_not_silent_pass():
    res = run(make_token())
    assert status(res, "platform signature") == [WARN]
    assert status(res, "freshness") == [WARN]
    assert "UNVERIFIED" in [c for c in res.checks if "platform signature" in c.name][0].detail


def test_wrong_cpak_fails():
    t = make_token()
    other = make_token()  # different CPAK
    assert status(run(t, cpak_pem=other.cpak_pem), "platform signature") == [FAIL]


def test_realm_payload_tampered_after_signing_fails_signature():
    t = make_token(forge_rim=b"\xbb" * 32)
    res = run(t)
    assert status(res, "realm signature") == [FAIL]
    assert res.status == FAIL


def test_broken_binding_fails():
    assert status(run(make_token(break_binding=True)), "binding") == [FAIL]


def test_stale_nonce_fails():
    t = make_token(nonce=b"\x01" * 64)
    assert status(run(t, nonce=b"\x02" * 64), "freshness") == [FAIL]


def test_debug_lifecycle_fails_unless_allowed():
    t = make_token(lifecycle=0x4000)
    assert status(run(t), "lifecycle") == [FAIL]
    assert status(run(t, allow_insecure_lifecycle=True), "lifecycle") == [WARN]


def test_workload_binding_variant_and_list_wrapped_cmw():
    t = make_token(workload_binding=True, list_wrapped=True)
    res = run(t, cpak_pem=t.cpak_pem)
    assert status(res, "binding") == [PASS] and status(res, "realm signature") == [PASS]


def test_input_encodings_base64_hex_and_whitespace():
    t = make_token()
    b64 = base64.encodebytes(t.raw)  # contains newlines
    for data in (t.raw, b64, t.raw.hex().encode()):
        assert cca_token.parse(data).realm.alg == -35


@pytest.mark.parametrize("junk", [b"", b"not a token", b"\xa0", b"\xd9\x03\x8b\xa0"])
def test_garbage_input_fails_cleanly_without_exception(junk):
    res = cca_token.check_token(junk)
    assert res.status == FAIL


def test_golden_roundtrip_and_detection(tmp_path):
    cpak = new_key()
    clean = make_token(cpak=cpak)
    gpath = tmp_path / "golden.json"
    golden.save(cca_token.stable_claims(cca_token.parse(clean.raw)), gpath, note="test")
    g = golden.load(gpath)

    # a second clean token (new nonce, new RAK) still matches
    again = make_token(cpak=cpak, nonce=b"\x09" * 64)
    assert run(again, golden=g).status == PASS

    # firmware changed -> platform sw_components FAIL
    fw = run(make_token(cpak=cpak, sw_measure=b"\x12" * 32), golden=g)
    assert fw.status == FAIL
    assert status(fw, "golden platform.sw_components") == [FAIL]

    # realm image changed -> RIM FAIL
    rim = run(make_token(cpak=cpak, rim=b"\xab" * 32), golden=g)
    assert status(rim, "golden realm.rim") == [FAIL]


def test_instance_pinning(tmp_path):
    cpak = new_key()
    g = cca_token.stable_claims(cca_token.parse(make_token(cpak=cpak).raw))
    gp = tmp_path / "g.json"
    golden.save(g, gp)
    other = make_token(cpak=cpak, instance_id=b"\x01" + b"\x43" * 32)
    assert run(other, golden=golden.load(gp)).status == PASS            # warning only
    assert run(other, golden=golden.load(gp), pin_instance=True).status == FAIL


def test_describe_uses_verified_labels():
    out = cca_token.describe(cca_token.parse(make_token().raw))
    for name in ("lifecycle (2395)", "implementation_id (2396)", "sw_components (2399)", "rim (44238)", "rem (44239)"):
        assert name in out
