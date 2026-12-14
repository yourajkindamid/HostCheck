"""Golden-value file: save stable claims from a known-clean token, compare later tokens to it."""
import datetime
import json

from .common import FAIL, PASS, WARN

FORMAT = "hostcheck-golden/1"


def save(stable, path, note=""):
    doc = {"format": FORMAT, "note": note,
           "created": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           **stable}
    with open(path, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
    return doc


def load(path):
    with open(path) as f:
        doc = json.load(f)
    if doc.get("format") != FORMAT:
        raise ValueError(f"{path}: not a {FORMAT} file")
    return doc


def _short(v):
    s = json.dumps(v, sort_keys=True)
    return s if len(s) <= 120 else s[:117] + "..."


def compare(current, golden, pin_instance=False):
    """Yield (check name, status, detail) for every golden claim."""
    for part in ("platform", "realm"):
        for key, want in golden.get(part, {}).items():
            got = current[part].get(key)
            if got == want:
                yield f"golden {part}.{key}", PASS, ""
            else:
                yield f"golden {part}.{key}", FAIL, f"expected {_short(want)}; got {_short(got)}"
    want = golden.get("identity", {}).get("platform_instance_id")
    got = current["identity"]["platform_instance_id"]
    if pin_instance:
        yield ("golden identity.platform_instance_id", PASS if got == want else FAIL,
               "" if got == want else f"expected {_short(want)}; got {_short(got)}")
    elif got != want:
        yield "golden identity.platform_instance_id", WARN, "differs from golden (not enforced; use --pin-instance)"
