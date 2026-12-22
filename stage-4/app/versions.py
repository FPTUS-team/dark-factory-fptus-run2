"""Versions and ranges of the four ecosystems (stage-2 spec, "Versions").

`parse(ecosystem, text)` returns a key or None.  Keys of one ecosystem compare with `<` and
`==`, and equal keys mean the same version, however the versions are written.  Keys are
hashable, so a mapping from key to the text as released finds "the same version".
"""
from __future__ import annotations

import re
from functools import lru_cache, total_ordering

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_LENGTH = 64

_N = r"(?:0|[1-9][0-9]{0,8})"                    # a number: at most 9 digits, no leading zero
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   rf"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
_NUMBER = re.compile(_N)
_DIGITS = re.compile(r"[0-9]+")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
                    rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(r"(?:(" + _N + r"):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_RUNS = re.compile(r"([^0-9]*)([0-9]*)")

_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def _plain(text: str):
    found = _PLAIN.fullmatch(text)
    if found is None:
        return None
    return int(found.group(1)), int(found.group(2)), int(found.group(3))


def _wren(text: str):
    found = _WREN.fullmatch(text)
    if found is None:
        return None
    core = (int(found.group(1)), int(found.group(2)), int(found.group(3)))
    pre = found.group(4)
    if pre is None:
        return core + (1, ())
    parts = []
    for ident in pre.split("."):
        if ident.isascii() and ident.isdigit():
            if _NUMBER.fullmatch(ident) is None:       # a numeric identifier must be a number
                return None
            parts.append((1, int(ident)))              # numeric: newer than any alphanumeric
        else:
            parts.append((0, ident))
    return core + (0, tuple(parts))


def _heron(text: str):
    found = _HERON.fullmatch(text)
    if found is None:
        return None
    epoch, release, small, small_n, big, big_n = found.groups()
    numbers = [int(x) for x in release.split(".")]
    numbers += [0] * (5 - len(numbers))
    kind = small or big
    number = int(small_n if small else big_n) if kind else 0
    return int(epoch or 0), tuple(numbers), _HERON_RANK[kind], number


def _weight(char: str) -> int:
    """Order of one character of a non-digit run: `~`, the end of the run, letters, `.`, `+`."""
    if char == "~":
        return -1
    if char == ".":
        return 1000
    if char == "+":
        return 1001
    return ord(char)                                   # letters, compared as strings


_END = 0
_PAD = ((_END,), 0)


def _runs(text: str) -> tuple:
    """Alternating runs of a crane part, from the left: (non-digit run, digit run), ..."""
    pairs = []
    for found in _RUNS.finditer(text):
        word, digits = found.group(1), found.group(2)
        if not word and not digits:
            break
        pairs.append((tuple(_weight(c) for c in word) + (_END,), int(digits or 0)))
    return tuple(pairs)


@total_ordering
class CraneKey:
    """A crane version: epoch, upstream runs, revision runs.  A part that ends is taken as
    followed by empty runs, so `1.0~` is older than `1.0` and `1.0` equals `1.0.` ."""

    __slots__ = ("epoch", "upstream", "revision", "_hash")

    def __init__(self, epoch: int, upstream: tuple, revision: tuple):
        self.epoch = epoch
        self.upstream = _strip(upstream)
        self.revision = _strip(revision)
        self._hash = hash((epoch, self.upstream, self.revision))

    def _tuple(self):
        return self.epoch, self.upstream, self.revision

    def __eq__(self, other):
        return isinstance(other, CraneKey) and self._tuple() == other._tuple()

    def __lt__(self, other):
        if not isinstance(other, CraneKey):
            return NotImplemented
        if self.epoch != other.epoch:
            return self.epoch < other.epoch
        if self.upstream != other.upstream:
            return _less(self.upstream, other.upstream)
        return _less(self.revision, other.revision)

    def __hash__(self):
        return self._hash

    def __repr__(self):
        return f"CraneKey({self.epoch}, {self.upstream}, {self.revision})"


def _strip(pairs: tuple) -> tuple:
    end = len(pairs)
    while end and pairs[end - 1] == _PAD:
        end -= 1
    return pairs[:end]


def _less(a: tuple, b: tuple) -> bool:
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else _PAD
        y = b[i] if i < len(b) else _PAD
        if x != y:
            return x < y
    return False


def _crane(text: str):
    found = _CRANE.fullmatch(text)
    if found is None:
        return None
    epoch, upstream, revision = found.groups()
    if revision is None:
        revision = "0"
    for part in (upstream, revision):
        if any(len(run) > 9 for run in _DIGITS.findall(part)):
            return None
    return CraneKey(int(epoch or 0), _runs(upstream), _runs(revision))


_PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@lru_cache(maxsize=1 << 17)
def _parse(ecosystem: str, text: str):
    return _PARSERS[ecosystem](text)


def parse(ecosystem, text):
    """The key of a version of the ecosystem, or None for anything else."""
    if type(text) is not str or type(ecosystem) is not str or ecosystem not in _PARSERS:
        return None
    if len(text) > MAX_LENGTH:
        return None
    return _parse(ecosystem, text)


def key(ecosystem: str, text: str):
    """The key of a valid version; ValueError for anything else."""
    parsed = parse(ecosystem, text)
    if parsed is None:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return parsed


def same(ecosystem: str, a: str, b: str) -> bool:
    return key(ecosystem, a) == key(ecosystem, b)


def in_range(ecosystem: str, version: str, rng: dict) -> bool:
    """True when the version is inside one range {"introduced", "fixed"} (null bounds open)."""
    v = key(ecosystem, version)
    introduced, fixed = rng.get("introduced"), rng.get("fixed")
    if introduced is not None and v < key(ecosystem, introduced):
        return False
    if fixed is not None and not v < key(ecosystem, fixed):
        return False
    return True


def inside(ecosystem: str, version: str, ranges: list[dict]) -> bool:
    """True when the version is inside at least one of the ranges."""
    return any(in_range(ecosystem, version, rng) for rng in ranges)
