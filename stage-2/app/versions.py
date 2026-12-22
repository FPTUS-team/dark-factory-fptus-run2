"""Versions and ranges (spec section 3)."""
from __future__ import annotations

import re
from functools import lru_cache

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")


@lru_cache(maxsize=1 << 16)
def _parse(text: str):
    found = _VERSION.fullmatch(text)
    if found is None:
        return None
    return int(found.group(1)), int(found.group(2)), int(found.group(3))


def parse(text) -> tuple[int, int, int] | None:
    """The three components of a valid version, or None for any other value."""
    if type(text) is not str:
        return None
    return _parse(text)


def key(text: str) -> tuple[int, int, int]:
    """Sort key of a valid version: components compare as numbers."""
    parsed = parse(text)
    if parsed is None:
        raise ValueError(f"not a version: {text!r}")
    return parsed


def in_range(version: str, rng: dict) -> bool:
    """True when the version is inside one range {"introduced", "fixed"}."""
    v = key(version)
    introduced, fixed = rng.get("introduced"), rng.get("fixed")
    if introduced is not None and v < key(introduced):
        return False
    if fixed is not None and v >= key(fixed):
        return False
    return True


def inside(version: str, ranges: list[dict]) -> bool:
    """True when the version is inside at least one of the ranges."""
    return any(in_range(version, rng) for rng in ranges)
