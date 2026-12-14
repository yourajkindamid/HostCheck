"""Build synthetic but structurally faithful CCA tokens (real ECDSA P-384 signatures).

This lets every Layer 1 code path be tested without an FVP. It is NOT a substitute for
testing against a real token from the FVP (see README, test group F).
"""
import hashlib
from dataclasses import dataclass

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

P, R = 48, None


def new_key():
    return ec.generate_private_key(ec.SECP384R1())


def pub_pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def cose_key(key):
    n = key.public_key().public_numbers()
    return {1: 2, -1: 2, -2: n.x.to_bytes(48, "big"), -3: n.y.to_bytes(48, "big")}


def sign1(claims_signed, key, claims_sent=None):
    protected = cbor2.dumps({1: -35})
    sig_struct = cbor2.dumps(["Signature1", protected, b"", cbor2.dumps(claims_signed)])
    r, s = utils.decode_dss_signature(key.sign(sig_struct, ec.ECDSA(hashes.SHA384())))
    payload = cbor2.dumps(claims_sent if claims_sent is not None else claims_signed)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, r.to_bytes(48, "big") + s.to_bytes(48, "big")]))


@dataclass
class Synth:
    raw: bytes
    cpak_pem: bytes
    nonce: bytes


def make_token(*, cpak=None, rak=None, nonce=b"\x07" * 64, sw_measure=b"\x11" * 32, rim=b"\xaa" * 32,
               lifecycle=0x3000, workload_binding=False, list_wrapped=False, break_binding=False,
               forge_rim=None, instance_id=b"\x01" + b"\x42" * 32) -> Synth:
    cpak, rak = cpak or new_key(), rak or new_key()
    rak_pub = cbor2.dumps(cose_key(rak))
    bind = hashlib.sha256(rak_pub).digest()
    if break_binding:
        bind = hashlib.sha256(b"someone else").digest()

    platform = {
        265: "tag:arm.com,2026:cca_platform#2.0.0",
        256: instance_id,
        2394: 1, 2395: lifecycle, 2396: b"\x7f" * 32, 2401: b"\x00\x01", 2402: "sha-256",
        2399: [{1: "BL", 2: sw_measure, 4: "1.0", 5: b"\x55" * 32, 6: "sha-256"},
               {1: "M", 2: b"\x22" * 32, 4: "2.0", 5: b"\x56" * 32, 6: "sha-256"}],
    }
    platform[2408 if workload_binding else 10] = bind

    realm = {10: nonce, 256: b"\x01" + b"\x99" * 32, 44235: b"\x00" * 64, 44236: "sha-256",
             44237: rak_pub, 44238: rim, 44239: [b"\x00" * 32] * 4, 44240: "sha-256", 44243: 0}
    realm_sent = {**realm, 44238: forge_rim} if forge_rim else None

    p, r = sign1(platform, cpak), sign1(realm, rak, realm_sent)
    if list_wrapped:
        outer = {44234: [263, p], 44241: [263, r]}
    else:
        outer = {44234: p, 44241: r}
    return Synth(cbor2.dumps(cbor2.CBORTag(907, outer)), pub_pem(cpak), nonce)
