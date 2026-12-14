"""Layer 2: hash manifest of host artifacts (kernel, firmware, VMM, ...), checked from outside the host."""
import datetime
import fnmatch
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from .common import FAIL, PASS, WARN, LayerResult

FORMAT = "hostcheck-manifest/1"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _excluded(rel, excludes):
    return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(os.path.basename(rel), g) for g in excludes)


def _scan(root, paths, excludes):
    found = set()
    for p in paths or ["."]:
        full = os.path.join(root, p)
        if os.path.isfile(full):
            candidates = [os.path.relpath(full, root)]
        elif os.path.isdir(full):
            candidates = [os.path.relpath(os.path.join(d, f), root)
                          for d, _, files in os.walk(full) for f in files]
        else:
            raise FileNotFoundError(full)
        for rel in candidates:
            rel = rel.replace(os.sep, "/")
            if os.path.isfile(os.path.join(root, rel)) and not _excluded(rel, excludes):
                found.add(rel)
    return sorted(found)


def create(root, paths=None, excludes=()):
    files = {rel: {"sha256": sha256_file(os.path.join(root, rel)),
                   "size": os.path.getsize(os.path.join(root, rel))}
             for rel in _scan(root, paths, excludes)}
    return {"format": FORMAT,
            "created": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "paths": list(paths or ["."]), "excludes": list(excludes), "files": files}


def _canonical(manifest):
    body = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def keygen(prefix):
    os.makedirs(os.path.dirname(os.path.abspath(prefix)), exist_ok=True)
    key = ed25519.Ed25519PrivateKey.generate()
    with open(prefix + ".key", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(prefix + ".pub", "wb") as f:
        f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                              serialization.PublicFormat.SubjectPublicKeyInfo))
    return prefix + ".key", prefix + ".pub"


def sign(manifest, private_pem):
    key = serialization.load_pem_private_key(private_pem, password=None)
    manifest["signature"] = key.sign(_canonical(manifest)).hex()
    return manifest


def save(manifest, path):
    with open(path, "w") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)


def load(path):
    with open(path) as f:
        m = json.load(f)
    if m.get("format") != FORMAT:
        raise ValueError(f"{path}: not a {FORMAT} file")
    return m


def verify(manifest, root, *, pubkey_pem=None, strict_new=False, extra_excludes=()) -> LayerResult:
    res = LayerResult("Layer 2: host image integrity")
    sig = manifest.get("signature")
    if pubkey_pem is None:
        res.add("manifest signature", WARN, "UNVERIFIED: no --pubkey; the manifest itself could have been edited"
                if sig else "manifest is unsigned and no --pubkey given")
    elif not sig:
        res.add("manifest signature", FAIL, "--pubkey given but manifest has no signature")
    else:
        try:
            serialization.load_pem_public_key(pubkey_pem).verify(bytes.fromhex(sig), _canonical(manifest))
            res.add("manifest signature", PASS)
        except (InvalidSignature, ValueError) as e:
            res.add("manifest signature", FAIL, f"does not verify ({type(e).__name__})")

    for rel, want in manifest["files"].items():
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            res.add(f"file {rel}", FAIL, "MISSING")
            continue
        got = sha256_file(full)
        if got == want["sha256"]:
            res.add(f"file {rel}", PASS)
        else:
            res.add(f"file {rel}", FAIL, f"MODIFIED (expected {want['sha256'][:16]}..., got {got[:16]}...)")

    excludes = list(manifest.get("excludes", [])) + list(extra_excludes)
    new = [r for r in _scan(root, manifest.get("paths"), excludes) if r not in manifest["files"]]
    for rel in new:
        res.add(f"file {rel}", FAIL if strict_new else WARN, "NEW (not in manifest)")
    return res
