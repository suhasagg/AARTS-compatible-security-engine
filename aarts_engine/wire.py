"""Strict JSON framing shared by in-process, stdio and HTTPS transports."""

import hashlib
import json
import math
from typing import Any

MAX_BYTES = 1_048_576
MAX_DEPTH = 48
MAX_NODES = 50_000
ENGINE_ID = "aarts-compatible-security-engine"
ENGINE_VERSION = "0.1.0"
VERSIONS = ("0", "0.1")


class ProtocolError(ValueError):
    """Only stable, payload-free error codes cross the transport boundary."""


def _unique(pairs: list) -> dict:
    out = {}
    for key, value in pairs:
        if key in out:
            raise ProtocolError("duplicate_field")
        out[key] = value
    return out


def _check(data: Any) -> None:
    stack = [(data, 0)]
    remaining = MAX_NODES
    while stack:
        obj, depth = stack.pop()
        remaining -= 1
        if depth > MAX_DEPTH or remaining < 0:
            raise ProtocolError("complexity_limit")
        if isinstance(obj, dict):
            stack.extend((v, depth + 1) for v in obj.values())
        elif isinstance(obj, list):
            stack.extend((v, depth + 1) for v in obj)
        elif isinstance(obj, float) and not math.isfinite(obj):
            raise ProtocolError("invalid_number")
        elif isinstance(obj, str):
            obj.encode("utf-8")


def encode(value: Any) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"),
                          sort_keys=True, allow_nan=False).encode("utf-8")
    except (ValueError, RecursionError, TypeError, UnicodeError) as exc:
        raise ProtocolError("invalid_json") from exc


def decode(raw: bytes) -> dict:
    if len(raw) > MAX_BYTES:
        raise ProtocolError("frame_too_large")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(data, dict):
            raise ProtocolError("object_required")
        _check(data)
        # Validate escaped surrogate code points in keys as well as values.
        if len(encode(data)) > MAX_BYTES:
            raise ProtocolError("frame_too_large")
        return data
    except ProtocolError:
        raise
    except (ValueError, RecursionError, UnicodeError) as exc:
        raise ProtocolError("invalid_json") from exc


def digest(value: Any) -> str:
    return hashlib.sha256(encode(value)).hexdigest()


def negotiate(request: dict) -> dict:
    if set(request) != {"aarts_version"} or type(request["aarts_version"]) is not str:
        raise ProtocolError("invalid_version_request")
    return {"compatible": request["aarts_version"] in VERSIONS,
            "engine_id": ENGINE_ID, "engine_version": ENGINE_VERSION}
