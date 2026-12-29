"""Scoring rules. Each finding deducts points from a starting score of 100."""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from .parser import parse_dockerfile, parse_image_ref
from .manifest import load_manifest

SECRET_KEY = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)", re.I)
PLACEHOLDER = re.compile(r"^(\$\{.*\}|\$[A-Z_]+|<.*>|changeme|example|xxx+|)$", re.I)
DEDUCTIONS = {"critical": 25, "high": 15, "medium": 8, "low": 3}

@dataclass
class Finding:
    code: str
    severity: str
    message: str
    line: int | None = None

@dataclass
class ScanReport:
    findings: list = field(default_factory=list)
    layer_count: int = 0
    total_bytes: int = 0

    @property
    def score(self):
        return max(0, 100 - sum(DEDUCTIONS[f.severity] for f in self.findings))

    @property
    def grade(self):
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 50 else "D" if s >= 25 else "F"

    def by_severity(self, severity):
        return [f for f in self.findings if f.severity == severity]

def scan(dockerfile_text, manifest=None, large_layer_bytes=100 * 1024 * 1024,
         max_layers=25):
    """Scan Dockerfile text and, optionally, a layer manifest dict/JSON."""
    report = ScanReport()
    add = lambda *a, **k: report.findings.append(Finding(*a, **k))
    instructions = parse_dockerfile(dockerfile_text)
    # Only the final stage ships, so USER / HEALTHCHECK are judged there.
    stage_start = max((i for i, x in enumerate(instructions) if x.name == "FROM"),
                      default=0)
    final_stage = instructions[stage_start:]

    for ins in instructions:
        if ins.name == "FROM":
            ref = ins.args.split()[0] if ins.args.split() else ""
            if ref.lower() == "scratch":
                continue
            image, tag, digest = parse_image_ref(ref)
            if digest is None and (tag is None or tag == "latest"):
                add("unpinned-base-image", "high",
                    f"Base image '{ref}' uses no tag or 'latest'; builds are not reproducible.",
                    ins.line)
        elif ins.name == "ENV":
            for key, value in ins.env.items():
                if SECRET_KEY.search(key) and not PLACEHOLDER.match(value.strip()):
                    add("secret-in-env", "critical",
                        f"ENV {key} looks like a hardcoded secret baked into the image.",
                        ins.line)
        elif ins.name == "RUN" and re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)", ins.args):
            add("pipe-to-shell", "high",
                "RUN pipes a remote download straight into a shell.", ins.line)
        elif ins.name == "ADD" and re.match(r"https?://", ins.args):
            add("remote-add", "medium",
                "ADD fetches a remote URL with no checksum verification.", ins.line)

    users = [i for i in final_stage if i.name == "USER"]
    if not users:
        add("runs-as-root", "high",
            "No USER instruction in the final stage; the container runs as root.")
    elif users[-1].args.split(":")[0].strip() in ("root", "0", ""):
        add("runs-as-root", "high",
            f"Final USER is '{users[-1].args}', which is root.", users[-1].line)

    if not any(i.name == "HEALTHCHECK" for i in final_stage):
        add("missing-healthcheck", "medium",
            "No HEALTHCHECK in the final stage; orchestrators cannot tell a hung process from a healthy one.")
    if not any(i.name == "EXPOSE" for i in final_stage):
        add("no-expose", "low", "No EXPOSE instruction documents the listening port.")

    if manifest is not None:
        m = load_manifest(manifest)
        report.layer_count = len(m.layers)
        report.total_bytes = m.total_bytes
        for idx, layer in enumerate(m.layers):
            if layer.size_bytes > large_layer_bytes:
                add("large-layer", "medium",
                    f"Layer {idx} ({layer.digest[:19]}...) is "
                    f"{layer.size_bytes / 1024 / 1024:.1f} MiB, over the "
                    f"{large_layer_bytes / 1024 / 1024:.0f} MiB threshold.")
        if len(m.layers) > max_layers:
            add("too-many-layers", "low",
                f"Image has {len(m.layers)} layers (over {max_layers}); consider squashing build steps.")
    return report
