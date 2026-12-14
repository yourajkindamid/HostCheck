import os

from hostcheck import manifest
from hostcheck.common import FAIL, PASS, WARN


def tree(tmp_path):
    root = tmp_path / "artifacts"
    (root / "sub").mkdir(parents=True)
    (root / "Image").write_bytes(b"kernel" * 1000)
    (root / "lkvm").write_bytes(b"vmm")
    (root / "sub" / "fip.bin").write_bytes(b"fw")
    (root / "rootfs.ext2").write_bytes(b"mutable")
    return str(root)


def test_clean_verifies(tmp_path):
    root = tree(tmp_path)
    assert manifest.verify(manifest.create(root), root).status == PASS


def test_modified_missing_and_new(tmp_path):
    root = tree(tmp_path)
    m = manifest.create(root)
    with open(os.path.join(root, "Image"), "ab") as f:
        f.write(b"\x00")                                  # one byte appended
    os.remove(os.path.join(root, "lkvm"))
    open(os.path.join(root, "backdoor.sh"), "w").write("x")
    res = manifest.verify(m, root)
    details = {c.name: (c.status, c.detail) for c in res.checks}
    assert res.status == FAIL
    assert "MODIFIED" in details["file Image"][1]
    assert "MISSING" in details["file lkvm"][1]
    assert details["file backdoor.sh"][0] == WARN         # new file: warning by default
    assert manifest.verify(m, root, strict_new=True).status == FAIL


def test_exclude_and_scope(tmp_path):
    root = tree(tmp_path)
    m = manifest.create(root, excludes=["rootfs.ext2"])
    assert "rootfs.ext2" not in m["files"]
    open(os.path.join(root, "rootfs.ext2"), "w").write("changed after boot")
    assert manifest.verify(m, root, strict_new=True).status == PASS
    scoped = manifest.create(root, paths=["sub"])
    assert list(scoped["files"]) == ["sub/fip.bin"]


def test_signature_ok_tampered_wrong_key_and_missing(tmp_path):
    root = tree(tmp_path)
    priv, pub = manifest.keygen(str(tmp_path / "k"))
    other_priv, other_pub = manifest.keygen(str(tmp_path / "o"))
    m = manifest.sign(manifest.create(root), open(priv, "rb").read())
    pubpem = open(pub, "rb").read()

    assert manifest.verify(m, root, pubkey_pem=pubpem).status == PASS
    assert manifest.verify(m, root, pubkey_pem=open(other_pub, "rb").read()).status == FAIL

    # attacker edits the manifest to bless a modified file
    forged = dict(m, files=dict(m["files"], Image={"sha256": "0" * 64, "size": 1}))
    assert manifest.verify(forged, root, pubkey_pem=pubpem).status == FAIL

    unsigned = manifest.create(root)
    assert manifest.verify(unsigned, root, pubkey_pem=pubpem).status == FAIL     # pubkey given, no signature
    assert manifest.verify(m, root).warnings                                      # signed but unchecked -> warning


def test_save_load_roundtrip(tmp_path):
    root = tree(tmp_path)
    m = manifest.create(root)
    manifest.save(m, tmp_path / "m.json")
    assert manifest.load(tmp_path / "m.json") == m


def test_keygen_creates_missing_directory(tmp_path):
    priv, pub = manifest.keygen(str(tmp_path / "does" / "not" / "exist" / "k"))
    assert os.path.isfile(priv) and os.path.isfile(pub)
