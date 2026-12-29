"""Scoring rules. Each finding deducts points from a starting score of 100.

Rules are catalogued in ``RULES`` with a default severity and remediation
text, so the CLI can list them, a policy file can disable them by code,
and reports can tell the reader how to fix what was found instead of only
naming the problem.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .manifest import load_manifest
from .parser import parse_dockerfile, parse_image_ref

SECRET_KEY = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)", re.I)
PLACEHOLDER = re.compile(
    r"^(\$\{.*\}|\$[A-Z_]+|<.*>|changeme|example|xxx+|)$", re.I)
DEDUCTIONS = {"critical": 25, "high": 15, "medium": 8, "low": 3}

# code -> (severity, summary, remediation)
RULES: dict[str, tuple[str, str, str]] = {
    "unpinned-base-image": ("high", "Base image has no tag or uses 'latest'",
                            "Pin a specific tag, ideally with a digest."),
    "secret-in-env": ("critical", "Secret-like ENV key with a literal value",
                      "Pass secrets at runtime or via build secret mounts."),
    "secret-in-arg": ("critical", "Secret-like ARG with a literal default",
                      "Build args are visible in image history; use secret mounts."),
    "pipe-to-shell": ("high", "Remote download piped straight into a shell",
                      "Download, verify a checksum, then execute."),
    "download-without-checksum": ("medium", "RUN downloads a file with no checksum verification",
                                  "Verify with sha256sum -c after downloading."),
    "remote-add": ("medium", "ADD fetches a remote URL with no checksum",
                   "Use COPY of a vendored file, or download + verify in RUN."),
    "add-instead-of-copy": ("low", "ADD used for a local file",
                            "COPY is explicit; reserve ADD for tarballs/URLs."),
    "runs-as-root": ("high", "Final stage has no non-root USER",
                     "Create an unprivileged user and USER it in the final stage."),
    "missing-healthcheck": ("medium", "No HEALTHCHECK in the final stage",
                            "Add a HEALTHCHECK so orchestrators can detect hangs."),
    "healthcheck-disabled": ("medium", "HEALTHCHECK NONE disables health checking",
                             "Replace NONE with a real check command."),
    "no-expose": ("low", "No EXPOSE documents the listening port",
                  "EXPOSE the port the process listens on."),
    "invalid-expose-port": ("medium", "EXPOSE port outside 1-65535",
                            "Fix the port number."),
    "privileged-port-nonroot": ("low", "Non-root user but EXPOSE below 1024",
                                "Bind an unprivileged port (>=1024) as non-root."),
    "shell-form-command": ("medium", "CMD/ENTRYPOINT in shell form",
                           "Use exec (JSON array) form so signals reach the process."),
    "no-command": ("low", "Final stage defines neither CMD nor ENTRYPOINT",
                   "Define how the container starts."),
    "chmod-777": ("high", "chmod 777 makes files world-writable",
                  "Grant the narrowest permissions the process needs."),
    "sudo-in-image": ("medium", "sudo installed or used in the image",
                      "Run as the right user instead of escalating inside."),
    "apt-cache-not-cleaned": ("low", "apt-get install without cleaning package lists",
                              "Append rm -rf /var/lib/apt/lists/* in the same layer."),
    "pip-cache-not-disabled": ("low", "pip install without --no-cache-dir",
                               "Add --no-cache-dir to keep the layer small."),
    "build-tools-in-final-stage": ("low", "Compiler toolchain in the final stage",
                                   "Build in a builder stage; copy artifacts only."),
    "large-layer": ("medium", "Layer over the size threshold",
                    "Split installs or clean caches in the same layer."),
    "too-many-layers": ("low", "Layer count over the threshold",
                        "Combine related RUN steps."),
    "image-too-large": ("medium", "Total image size over the threshold",
                        "Use a slim/distroless base or multi-stage build."),
    "duplicate-layer": ("low", "Same layer digest appears more than once",
                        "Deduplicate build steps producing identical layers."),
    "manifest-latest-tag": ("medium", "Manifest image uses 'latest' or no tag",
                            "Tag releases immutably."),
}


@dataclass
class Finding:
    code: str
    severity: str
    message: str
    line: int | None = None
    remediation: str = ""


@dataclass
class ScanReport:
    findings: list = field(default_factory=list)
    layer_count: int = 0
    total_bytes: int = 0
    image: str = ""

    @property
    def score(self):
        return max(0, 100 - sum(DEDUCTIONS[f.severity] for f in self.findings))

    @property
    def grade(self):
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 50 else "D" if s >= 25 else "F"

    def by_severity(self, severity):
        return [f for f in self.findings if f.severity == severity]

    def codes(self) -> set[str]:
        return {f.code for f in self.findings}

    def worst_severity(self) -> str | None:
        for severity in ("critical", "high", "medium", "low"):
            if self.by_severity(severity):
                return severity
        return None


@dataclass(frozen=True)
class ScanConfig:
    large_layer_bytes: int = 100 * 1024 * 1024
    max_layers: int = 25
    max_total_bytes: int = 1024 * 1024 * 1024
    disabled_rules: frozenset = frozenset()

    def validate(self) -> "ScanConfig":
        from .errors import ConfigError
        unknown = set(self.disabled_rules) - set(RULES)
        if unknown:
            raise ConfigError(f"unknown rule codes: {sorted(unknown)}")
        if self.large_layer_bytes <= 0 or self.max_layers < 1 or self.max_total_bytes <= 0:
            raise ConfigError("scan thresholds must be positive")
        return self


_BUILD_TOOLS = re.compile(r"\b(gcc|g\+\+|build-essential|make|cmake)\b")
_DOWNLOAD = re.compile(r"\b(curl|wget)\b[^|]*\s(-o|--output|-O)\s")
_CHECKSUM = re.compile(r"(sha256sum|shasum|gpg\s+--verify|cosign\s+verify)")


def scan(dockerfile_text, manifest=None, large_layer_bytes=100 * 1024 * 1024,
         max_layers=25, config: ScanConfig | None = None):
    """Scan Dockerfile text and, optionally, a layer manifest dict/JSON."""
    if config is None:
        config = ScanConfig(large_layer_bytes=large_layer_bytes,
                            max_layers=max_layers)
    config.validate()
    report = ScanReport()

    def add(code, message, line=None):
        if code in config.disabled_rules:
            return
        severity, _summary, remediation = RULES[code]
        report.findings.append(Finding(code, severity, message, line, remediation))

    instructions = parse_dockerfile(dockerfile_text)
    stage_start = max((i for i, x in enumerate(instructions) if x.name == "FROM"),
                      default=0)
    final_stage = instructions[stage_start:]

    for ins in instructions:
        if ins.name == "FROM":
            ref = ins.args.split()[0] if ins.args.split() else ""
            if ref.lower() == "scratch":
                continue
            _image, tag, digest = parse_image_ref(ref)
            if digest is None and (tag is None or tag == "latest"):
                add("unpinned-base-image",
                    f"Base image '{ref}' uses no tag or 'latest'; builds are not reproducible.",
                    ins.line)
        elif ins.name == "ENV":
            for key, value in ins.env.items():
                if SECRET_KEY.search(key) and not PLACEHOLDER.match(value.strip()):
                    add("secret-in-env",
                        f"ENV {key} looks like a hardcoded secret baked into the image.",
                        ins.line)
        elif ins.name == "ARG":
            name, _, default = ins.args.partition("=")
            if (SECRET_KEY.search(name.strip()) and default
                    and not PLACEHOLDER.match(default.strip())):
                add("secret-in-arg",
                    f"ARG {name.strip()} has a literal secret default; build args "
                    "are visible in image history.", ins.line)
        elif ins.name == "RUN":
            args = ins.args
            if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)", args):
                add("pipe-to-shell",
                    "RUN pipes a remote download straight into a shell.", ins.line)
            elif _DOWNLOAD.search(args) and not _CHECKSUM.search(args):
                add("download-without-checksum",
                    "RUN downloads a file with no checksum verification.", ins.line)
            if re.search(r"chmod\s+(-R\s+)?0?777\b", args):
                add("chmod-777", "RUN chmod 777 makes files world-writable.",
                    ins.line)
            if re.search(r"(^|\s|&&\s*)sudo\s", args) or re.search(
                    r"(apt-get|apt|apk|yum|dnf)\s+(install|add)[^&;]*\bsudo\b", args):
                add("sudo-in-image", "sudo is installed or used in the image.",
                    ins.line)
            if re.search(r"apt(-get)?\s+install", args) and \
                    "/var/lib/apt/lists" not in args:
                add("apt-cache-not-cleaned",
                    "apt-get install without removing /var/lib/apt/lists bloats the layer.",
                    ins.line)
            if re.search(r"\bpip3?\s+install\b", args) and "--no-cache-dir" not in args:
                add("pip-cache-not-disabled",
                    "pip install without --no-cache-dir caches wheels in the layer.",
                    ins.line)
        elif ins.name == "ADD":
            if re.match(r"https?://", ins.args):
                add("remote-add",
                    "ADD fetches a remote URL with no checksum verification.", ins.line)
            elif not re.search(r"\.(tar|tar\.gz|tgz|tar\.bz2|tar\.xz)\b", ins.args):
                add("add-instead-of-copy",
                    "ADD used for a local file; COPY says what it does.", ins.line)

    # Final-stage-only judgements: only this stage ships.
    users = [i for i in final_stage if i.name == "USER"]
    non_root = bool(users) and users[-1].args.split(":")[0].strip() not in ("root", "0", "")
    if not users:
        add("runs-as-root",
            "No USER instruction in the final stage; the container runs as root.")
    elif not non_root:
        add("runs-as-root",
            f"Final USER is '{users[-1].args}', which is root.", users[-1].line)

    healthchecks = [i for i in final_stage if i.name == "HEALTHCHECK"]
    if not healthchecks:
        add("missing-healthcheck",
            "No HEALTHCHECK in the final stage; orchestrators cannot tell a hung process from a healthy one.")
    elif healthchecks[-1].args.strip().upper().startswith("NONE"):
        add("healthcheck-disabled",
            "HEALTHCHECK NONE explicitly disables health checking.",
            healthchecks[-1].line)

    exposes = [i for i in final_stage if i.name == "EXPOSE"]
    if not exposes:
        add("no-expose", "No EXPOSE instruction documents the listening port.")
    for ins in exposes:
        for token in ins.args.split():
            port_text = token.split("/")[0]
            if not port_text.isdigit():
                continue
            port = int(port_text)
            if not 1 <= port <= 65535:
                add("invalid-expose-port", f"EXPOSE {token} is not a valid port.",
                    ins.line)
            elif port < 1024 and non_root:
                add("privileged-port-nonroot",
                    f"EXPOSE {port} is privileged but the final USER is non-root.",
                    ins.line)

    commands = [i for i in final_stage if i.name in ("CMD", "ENTRYPOINT")]
    if not commands:
        add("no-command", "Final stage defines neither CMD nor ENTRYPOINT.")
    for ins in commands:
        if not ins.args.lstrip().startswith("["):
            add("shell-form-command",
                f"{ins.name} is in shell form; the shell becomes PID 1 and "
                "swallows signals.", ins.line)

    for ins in final_stage:
        if ins.name == "RUN" and re.search(
                r"(apt(-get)?\s+install|apk\s+add|yum\s+install|dnf\s+install)",
                ins.args) and _BUILD_TOOLS.search(ins.args):
            add("build-tools-in-final-stage",
                "Compiler toolchain installed in the final stage; build in a "
                "builder stage instead.", ins.line)

    if manifest is not None:
        m = load_manifest(manifest)
        report.layer_count = len(m.layers)
        report.total_bytes = m.total_bytes
        report.image = m.image
        if m.image:
            _image, tag, digest = parse_image_ref(m.image)
            if digest is None and (tag is None or tag == "latest"):
                add("manifest-latest-tag",
                    f"Manifest image '{m.image}' uses no tag or 'latest'.")
        seen_digests: set[str] = set()
        for idx, layer in enumerate(m.layers):
            if layer.size_bytes > config.large_layer_bytes:
                add("large-layer",
                    f"Layer {idx} ({layer.digest[:19]}...) is "
                    f"{layer.size_bytes / 1024 / 1024:.1f} MiB, over the "
                    f"{config.large_layer_bytes / 1024 / 1024:.0f} MiB threshold.")
            if layer.digest and layer.digest in seen_digests:
                add("duplicate-layer",
                    f"Layer {idx} repeats digest {layer.digest[:19]}...")
            seen_digests.add(layer.digest)
        if len(m.layers) > config.max_layers:
            add("too-many-layers",
                f"Image has {len(m.layers)} layers (over {config.max_layers}); consider squashing build steps.")
        if m.total_bytes > config.max_total_bytes:
            add("image-too-large",
                f"Image totals {m.total_bytes / 1024 / 1024:.0f} MiB, over the "
                f"{config.max_total_bytes / 1024 / 1024:.0f} MiB threshold.")
    return report
