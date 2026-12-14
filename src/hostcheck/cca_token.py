"""Layer 1: parse and verify an Arm CCA attestation token.

Claim labels were checked against draft-ffm-rats-cca-token-04 (IETF, Sept 2026).
Delegated model only: platform token (CPAK-signed) + realm token (RAK-signed).
"""
import base64
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from .common import FAIL, PASS, WARN, LayerResult

CMW_TAG = 907
PLATFORM_TOKEN = 44234
REALM_TOKEN = 44241  # delegated model

PLATFORM = {
    "profile": 265, "nonce": 10, "instance_id": 256,
    "client_id": 2394, "lifecycle": 2395, "implementation_id": 2396,
    "sw_components": 2399, "verification_service": 2400, "config": 2401,
    "hash_algo": 2402, "workload_binding": 2408,
}
REALM = {
    "profile": 265, "nonce": 10, "instance_id": 256,
    "personalization": 44235, "hash_algo": 44236, "public_key": 44237,
    "rim": 44238, "rem": 44239, "pk_hash_algo": 44240,
    "mec_policy": 44243, "lfa_policy": 44244,
}
SW_KEYS = {1: "type", 2: "measurement", 4: "version", 5: "signer_id",
           6: "hash_algo", 7: "lfa_supported", 8: "countersigners"}

COSE_ALGS = {-7: (hashes.SHA256, 32), -35: (hashes.SHA384, 48), -36: (hashes.SHA512, 66)}
CURVES = {1: ec.SECP256R1, 2: ec.SECP384R1, 3: ec.SECP521R1}
HASHLIB = {"sha-256": hashlib.sha256, "sha-384": hashlib.sha384, "sha-512": hashlib.sha512}


class TokenError(Exception):
    pass


@dataclass
class Cose:
    protected: bytes
    payload: bytes
    signature: bytes
    claims: dict
    alg: object


@dataclass
class CcaToken:
    platform: Cose
    realm: Cose


def untag(x):
    while isinstance(x, cbor2.CBORTag):
        x = x.value
    return x


def _outer_candidates(data):
    yield data
    stripped = re.sub(rb"\s+", b"", data.lstrip(b"\xef\xbb\xbf"))
    if stripped:
        try:
            yield base64.b64decode(stripped + b"=" * (-len(stripped) % 4), validate=True)
        except Exception:
            pass
        try:
            yield bytes.fromhex(stripped.decode("ascii"))
        except Exception:
            pass


def _parse_cose(raw, what):
    try:
        obj = untag(cbor2.loads(raw))
        protected, _unprot, payload, sig = obj
        prot_map = cbor2.loads(protected) if protected else {}
        claims = untag(cbor2.loads(payload))
        if not isinstance(claims, Mapping):
            raise ValueError("claims are not a map")
        return Cose(protected, payload, sig, claims, prot_map.get(1))
    except Exception as e:
        raise TokenError(f"{what} token is not a valid COSE_Sign1 ({e})") from e


def _entry(outer, label, what):
    if label not in outer:
        raise TokenError(f"{what} token (label {label}) missing; keys present: {sorted(k for k in outer if isinstance(k, int))}")
    v = untag(outer[label])
    if isinstance(v, (list, tuple)):  # newer CMW form: [content-format, bstr]
        v = v[-1]
    if not isinstance(v, bytes):
        raise TokenError(f"{what} token entry is not a byte string")
    return v


def parse(data: bytes) -> CcaToken:
    outer = None
    for cand in _outer_candidates(data):
        try:
            o = untag(cbor2.loads(cand))
        except Exception:
            continue
        if isinstance(o, Mapping):
            outer = o
            break
    if outer is None:
        raise TokenError("input is not a CBOR map (tried raw, base64 and hex)")
    return CcaToken(_parse_cose(_entry(outer, PLATFORM_TOKEN, "platform"), "platform"),
                    _parse_cose(_entry(outer, REALM_TOKEN, "realm"), "realm"))


def public_key_from_cose_key(key):
    """COSE_Key (bytes or map) -> EC public key."""
    if isinstance(key, bytes):
        key = cbor2.loads(key)
    key = untag(key)
    if key.get(1) != 2:
        raise TokenError("only EC2 COSE keys are supported")
    curve = CURVES.get(key.get(-1))
    if curve is None:
        raise TokenError(f"unsupported curve {key.get(-1)}")
    x, y = int.from_bytes(key[-2], "big"), int.from_bytes(key[-3], "big")
    return ec.EllipticCurvePublicNumbers(x, y, curve()).public_key()


def verify_cose(c: Cose, pub):
    if c.alg not in COSE_ALGS:
        return False, f"unsupported COSE alg {c.alg}"
    hash_cls, size = COSE_ALGS[c.alg]
    if len(c.signature) != 2 * size:
        return False, f"signature length {len(c.signature)} != {2 * size}"
    to_sign = cbor2.dumps(["Signature1", c.protected, b"", c.payload])
    r = int.from_bytes(c.signature[:size], "big")
    s = int.from_bytes(c.signature[size:], "big")
    try:
        pub.verify(utils.encode_dss_signature(r, s), to_sign, ec.ECDSA(hash_cls()))
        return True, ""
    except InvalidSignature:
        return False, "signature does not verify"


def hexify(o):
    o = untag(o)
    if isinstance(o, bytes):
        return o.hex()
    if isinstance(o, (list, tuple)):
        return [hexify(i) for i in o]
    if isinstance(o, Mapping):
        return {str(k): hexify(v) for k, v in o.items()}
    return o


def _sw_components(raw):
    out = []
    for comp in raw or []:
        out.append({SW_KEYS.get(k, str(k)): hexify(v) for k, v in sorted(comp.items())})
    return out


def stable_claims(tok: CcaToken):
    """Claims expected to be identical across runs of the same stack+Realm config."""
    p, r = tok.platform.claims, tok.realm.claims
    return {
        "platform": {
            "profile": p.get(PLATFORM["profile"]),
            "implementation_id": hexify(p.get(PLATFORM["implementation_id"])),
            "lifecycle": p.get(PLATFORM["lifecycle"]),
            "sw_components": _sw_components(p.get(PLATFORM["sw_components"])),
            "config": hexify(p.get(PLATFORM["config"])),
            "hash_algo": p.get(PLATFORM["hash_algo"]),
            "client_id": p.get(PLATFORM["client_id"]),
        },
        "realm": {
            "rim": hexify(r.get(REALM["rim"])),
            "rem": hexify(r.get(REALM["rem"])),
            "hash_algo": r.get(REALM["hash_algo"]),
            "personalization": hexify(r.get(REALM["personalization"])),
            "pk_hash_algo": r.get(REALM["pk_hash_algo"]),
            "mec_policy": r.get(REALM["mec_policy"]),
        },
        "identity": {"platform_instance_id": hexify(p.get(PLATFORM["instance_id"]))},
    }


def describe(tok: CcaToken) -> str:
    def label(names, claims):
        inv = {v: k for k, v in names.items()}
        out = {}
        for k, v in claims.items():
            name = f"{inv.get(k, 'unknown')} ({k})"
            out[name] = _sw_components(v) if k == PLATFORM["sw_components"] else hexify(v)
        return out
    return json.dumps({
        "platform": {"alg": tok.platform.alg, "claims": label(PLATFORM, tok.platform.claims)},
        "realm": {"alg": tok.realm.alg, "claims": label(REALM, tok.realm.claims)},
    }, indent=2)


def check_binding(tok: CcaToken):
    rak = tok.realm.claims.get(REALM["public_key"])
    if rak is None:
        return WARN, "no realm public key claim (direct model?); binding not checked"
    algo = str(tok.realm.claims.get(REALM["pk_hash_algo"], "sha-256")).lower()
    if algo not in HASHLIB:
        return FAIL, f"unknown realm public key hash algorithm {algo!r}"
    bound = tok.platform.claims.get(PLATFORM["workload_binding"], tok.platform.claims.get(PLATFORM["nonce"]))
    if bound is None:
        return FAIL, "platform token has neither workload binding (2408) nor nonce (10)"
    if HASHLIB[algo](rak).digest() == bound:
        return PASS, f"platform token is bound to the realm key ({algo})"
    return FAIL, ("platform binding != hash of realm public key. If this fails on a known-clean FVP token, "
                  "the hash-input convention differs from what this tool assumes (see README, 'Assumptions')")


def check_token(data, *, golden=None, nonce=None, cpak_pem=None,
                allow_insecure_lifecycle=False, pin_instance=False) -> LayerResult:
    from .golden import compare  # local import avoids a cycle
    res = LayerResult("Layer 1: firmware + realm attestation")
    try:
        tok = parse(data)
    except TokenError as e:
        res.add("parse", FAIL, str(e))
        return res
    res.add("parse", PASS, f"platform alg={tok.platform.alg}, realm alg={tok.realm.alg}")

    rak = tok.realm.claims.get(REALM["public_key"])
    if rak is None:
        res.add("realm signature", WARN, "no realm public key in token; cannot verify")
    else:
        try:
            ok, why = verify_cose(tok.realm, public_key_from_cose_key(rak))
        except Exception as e:
            ok, why = False, f"bad realm key: {e}"
        res.add("realm signature (RAK)", PASS if ok else FAIL, why)

    res.add("platform<->realm binding", *check_binding(tok))

    if cpak_pem is None:
        res.add("platform signature (CPAK)", WARN,
                "UNVERIFIED: no --cpak supplied, so nothing anchors this token to a trusted platform key")
    else:
        try:
            ok, why = verify_cose(tok.platform, serialization.load_pem_public_key(cpak_pem))
        except Exception as e:
            ok, why = False, f"cannot use --cpak: {e}"
        res.add("platform signature (CPAK)", PASS if ok else FAIL, why)

    if nonce is None:
        res.add("freshness", WARN, "no --nonce supplied; replay of an old token would not be noticed")
    else:
        got = tok.realm.claims.get(REALM["nonce"])
        res.add("freshness (realm challenge == nonce)", PASS if got == nonce else FAIL,
                "" if got == nonce else f"expected {nonce.hex()[:16]}..., got {hexify(got)[:16] if got else None}...")

    life = tok.platform.claims.get(PLATFORM["lifecycle"])
    if isinstance(life, int) and 0x3000 <= life <= 0x30FF:
        res.add("platform lifecycle", PASS, f"secured (0x{life:04x})")
    elif allow_insecure_lifecycle:
        res.add("platform lifecycle", WARN, f"not secured (0x{life:04x}) but allowed by flag" if isinstance(life, int) else "missing")
    else:
        res.add("platform lifecycle", FAIL, f"not in secured state: {life!r} (use --allow-insecure-lifecycle on FVP if expected)")

    if golden is None:
        res.add("golden measurements", WARN, "no golden file supplied; measurements not compared")
    else:
        for name, status, detail in compare(stable_claims(tok), golden, pin_instance):
            res.add(name, status, detail)
    return res
