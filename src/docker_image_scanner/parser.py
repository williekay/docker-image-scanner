"""A small, honest Dockerfile parser.

Handles line continuations, comments, and the instruction forms the scanner
needs. It is not a full BuildKit parser: heredocs and parser directives
beyond ``# syntax=`` are treated as plain text.
"""
from __future__ import annotations
import re
import shlex
from dataclasses import dataclass, field

@dataclass
class Instruction:
    name: str          # upper-case, e.g. FROM
    args: str
    line: int          # 1-based line where the instruction starts
    env: dict = field(default_factory=dict)  # populated for ENV

def _logical_lines(text):
    buf, start = "", None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if start is None:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            start = i
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        yield start, buf.strip()
        buf, start = "", None
    if buf.strip():
        yield start or 1, buf.strip()

def _parse_env(args):
    env = {}
    try:
        tokens = shlex.split(args)
    except ValueError:
        tokens = args.split()
    if tokens and "=" not in tokens[0]:
        # legacy form: ENV KEY value with spaces
        if len(tokens) >= 2:
            env[tokens[0]] = " ".join(tokens[1:])
        return env
    for tok in tokens:
        if "=" in tok:
            k, v = tok.split("=", 1)
            env[k] = v
    return env

def parse_dockerfile(text):
    instructions = []
    for line_no, logical in _logical_lines(text):
        m = re.match(r"([A-Za-z]+)\s+(.*)", logical, re.S)
        if not m:
            continue
        name, args = m.group(1).upper(), m.group(2).strip()
        ins = Instruction(name=name, args=args, line=line_no)
        if name == "ENV":
            ins.env = _parse_env(args)
        instructions.append(ins)
    return instructions

def parse_image_ref(ref):
    """Return (image, tag, digest). Tag is None when unpinned."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    # a colon after the last slash is a tag; before it, a registry port
    slash, colon = ref.rfind("/"), ref.rfind(":")
    if colon > slash:
        return ref[:colon], ref[colon + 1:], digest
    return ref, None, digest
