"""Record every call to chepy's decoding operations while chepy's own tests run (reference vectors)."""

import base64
import functools
import json
import os

import chepy

OPS = os.environ["REC_OPS"].split(",")
OUT = os.environ["REC_OUT"]


def enc(v):
    if isinstance(v, bytearray):
        return {"ba": base64.b64encode(bytes(v)).decode()}
    if isinstance(v, bytes):
        return {"b": base64.b64encode(v).decode()}
    if isinstance(v, str):
        return {"s": v}
    if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
        return {"v": v}
    if isinstance(v, (list, tuple)):
        return {"l": [enc(x) for x in v]}
    if isinstance(v, dict):
        return {"d": [[enc(k), enc(x)] for k, x in v.items()]}
    return {"r": repr(v)[:200]}


def wrap(name, fn):
    @functools.wraps(fn)
    def rec(self, *a, **k):
        before = self.state
        try:
            res = fn(self, *a, **k)
            row = {"op": name, "args": enc(list(a)), "kwargs": enc(k), "in": enc(before), "out": enc(self.state)}
        except Exception as e:
            row = {"op": name, "args": enc(list(a)), "kwargs": enc(k), "in": enc(before), "error": type(e).__name__}
            with open(OUT, "a") as f:
                f.write(json.dumps(row) + "\n")
            raise
        with open(OUT, "a") as f:
            f.write(json.dumps(row) + "\n")
        return res

    return rec


for op in OPS:
    setattr(chepy.Chepy, op, wrap(op, getattr(chepy.Chepy, op)))
