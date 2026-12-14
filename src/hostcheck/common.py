"""Result types shared by all three layers."""
from dataclasses import dataclass, field

PASS, FAIL, WARN, SKIP = "PASS", "FAIL", "WARN", "SKIP"


@dataclass
class Check:
    name: str
    status: str
    detail: str = ""


@dataclass
class LayerResult:
    layer: str
    checks: list = field(default_factory=list)

    def add(self, name, status, detail=""):
        self.checks.append(Check(name, status, detail))
        return status

    @property
    def status(self):
        if not self.checks or all(c.status == SKIP for c in self.checks):
            return SKIP
        return FAIL if any(c.status == FAIL for c in self.checks) else PASS

    @property
    def warnings(self):
        return [c for c in self.checks if c.status == WARN]

    def render(self):
        out = [f"== {self.layer}: {self.status}" + (f" ({len(self.warnings)} warning(s))" if self.warnings else "")]
        for c in self.checks:
            line = f"  [{c.status}] {c.name}"
            if c.detail:
                line += f": {c.detail}"
            out.append(line)
        return "\n".join(out)

    def to_dict(self):
        return {"layer": self.layer, "status": self.status,
                "checks": [c.__dict__ for c in self.checks]}


def skipped(layer, why):
    r = LayerResult(layer)
    r.add("layer", SKIP, why)
    return r
