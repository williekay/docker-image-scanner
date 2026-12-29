"""Image layer manifest loading and statistics.

Manifest shape (the fixture format this tool reads, modelled on the layer
list you get from registry / ``docker manifest inspect`` style output):

    {"image": "app:1.2.3",
     "layers": [{"digest": "sha256:...", "size_bytes": 12345,
                 "created_by": "RUN ..."}, ...]}
"""
from __future__ import annotations
import json
from dataclasses import dataclass

@dataclass
class Layer:
    digest: str
    size_bytes: int
    created_by: str = ""

@dataclass
class Manifest:
    image: str
    layers: list

    @property
    def total_bytes(self):
        return sum(l.size_bytes for l in self.layers)

    @property
    def largest_layer(self):
        return max(self.layers, key=lambda l: l.size_bytes, default=None)

def load_manifest(data):
    """Accept a dict or a JSON string and return a Manifest."""
    if isinstance(data, (str, bytes)):
        data = json.loads(data)
    layers = [Layer(digest=str(l.get("digest", "")),
                    size_bytes=int(l.get("size_bytes", 0)),
                    created_by=str(l.get("created_by", "")))
              for l in data.get("layers", [])]
    return Manifest(image=str(data.get("image", "")), layers=layers)
