"""Stage-4 load test at the largest volume the spec allows.

20 teams, 300 deployments, 100 packages (each in one of the four ecosystems), 3,000 releases
(about half of them requiring one to three packages of their ecosystem), 600 advisories, 30
packages per deployment, 180 days with a plan every day, yanks and freezes all along.  Drives a
real `python -m app` over HTTP, keeps an independent model of the fleet (the four version orders,
requirements, `via`, exposures, summary, the plan rules with shared slots, requirements and the
set-based rule 4, yanks and freezes) and checks every answer against it.  It records the end of
every seventh day and later reads that day back with `as_of` (exposures, summary, deployments),
also after the concurrent requests, after an export and import, and after a kill, each answer
against 0.1 s.  It records the slowest response per endpoint against the 1 s limit, fires 50
concurrent requests and checks every answer, then kills the service without a shutdown and times
its start to the first healthy response (limit 60 s).

Stage 4 adds amendments and withdrawals of advisories, exploit flags with `since`, scans that
arrive up to 14 days late (and the 409 stale_time of 15), acceptances (and their refusals), and
teams that fail to carry out 1 upgrade in 10.  The model keeps an account of the exposures that
follows the requests, and a second one that replays the requests by moment (day, then the order
accepted) for a past day and for `known`; every `as_of` read is compared with the replay, every
end of day with what it showed when it was read with `known` equal to that day, and reads made
with `known` before the highest day are kept and read again after more days, after the
concurrent requests, an export and import and a kill (they must not change).

    python tools/stress.py [--port N] [--days 180] [--seed 1] [--url http://host:port]

Without --url it starts the service itself (a free port, temporary DATA_DIR).  Exit status 0
means every check held and every limit was kept.
"""
from __future__ import annotations

import argparse
import functools
import json
import os
import pathlib
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import httpx

STAGE = pathlib.Path(__file__).resolve().parent.parent
FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
LIMIT, WARN = 1.0, 0.5
RESET_LIMIT = 10.0
AS_OF_LIMIT = 0.1
RULE_4_SAMPLE = 120      # open exposures looked at for a closing set on most days
START_LIMIT = 60.0
ECOSYSTEMS = ("plain", "wren", "heron", "crane")

timings: dict[str, list[float]] = {}
failures: list[str] = []
lock = threading.Lock()


def fail(message: str) -> None:
    with lock:
        failures.append(message)
    if len(failures) <= 40:
        print("FAIL:", message, flush=True)


# ------------------------------------------------------------------ the four orders
# Written from the spec's description, separately from the service's own code.
def _crane_weight(c: str | None) -> int:
    if c is None:
        return 0
    if c == "~":
        return -1
    if c == ".":
        return 1000
    if c == "+":
        return 1001
    return ord(c)                                                    # letters


def crane_cmp(a: str, b: str) -> int:
    """One piece (upstream or revision): alternating non-digit and digit runs."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ca = _crane_weight(a[i]) if i < len(a) and not a[i].isdigit() else 0
            cb = _crane_weight(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ca != cb:
                return -1 if ca < cb else 1
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1
        x = y = 0
        while i < len(a) and a[i].isdigit():
            x = x * 10 + int(a[i])
            i += 1
        while j < len(b) and b[j].isdigit():
            y = y * 10 + int(b[j])
            j += 1
        if x != y:
            return -1 if x < y else 1
    return 0


def _crane_split(text: str):
    epoch, rest = (text.split(":", 1) if ":" in text else ("0", text))
    upstream, revision = (rest.rsplit("-", 1) if "-" in rest else (rest, "0"))
    return int(epoch), upstream, revision


def _crane_key(text: str):
    epoch, upstream, revision = _crane_split(text)

    class Key:
        def __lt__(self, other):
            return self.c(other) < 0

        def __gt__(self, other):
            return self.c(other) > 0

        def __eq__(self, other):
            return self.c(other) == 0

        def __hash__(self):
            return 0

        def c(self, other):
            if epoch != other.epoch:
                return -1 if epoch < other.epoch else 1
            return crane_cmp(upstream, other.upstream) or crane_cmp(revision, other.revision)

    k = Key()
    k.epoch, k.upstream, k.revision = epoch, upstream, revision
    return k


_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_HERON = re.compile(r"(?:(\d+)!)?(\d+(?:\.\d+){0,4})(?:(a|b|rc)(\d+)|\.(post|dev)(\d+))?")


@functools.lru_cache(maxsize=None)
def vkey(eco: str, text: str):
    if eco == "plain":
        return tuple(int(x) for x in text.split("."))
    if eco == "wren":
        core, _, _build = text.partition("+")
        core, dash, pre = core.partition("-")
        nums = tuple(int(x) for x in core.split("."))
        if not dash:
            return nums + (1, ())
        ids = tuple((1, int(x)) if x.isdigit() else (0, x) for x in pre.split("."))
        return nums + (0, ids)
    if eco == "heron":
        m = _HERON.fullmatch(text)
        epoch = int(m.group(1) or 0)
        rel = [int(x) for x in m.group(2).split(".")]
        rel += [0] * (5 - len(rel))
        word, n = (m.group(3), m.group(4)) if m.group(3) else (m.group(5), m.group(6))
        return (epoch, tuple(rel), _HERON_RANK[word], int(n) if n else 0)
    return _crane_key(text)


def same(eco, a, b):
    return not vkey(eco, a) < vkey(eco, b) and not vkey(eco, b) < vkey(eco, a)


def inside(eco: str, v: str, ranges: list[dict]) -> bool:
    x = vkey(eco, v)
    return any((r["introduced"] is None or not x < vkey(eco, r["introduced"])) and
               (r["fixed"] is None or x < vkey(eco, r["fixed"])) for r in ranges)


def make_version(eco: str, rng: random.Random) -> str:
    if eco == "plain":
        return f"{rng.randint(1, 3)}.{rng.randint(0, 11)}.{rng.randint(0, 5)}"
    if eco == "wren":
        text = f"{rng.randint(1, 3)}.{rng.randint(0, 11)}.{rng.randint(0, 3)}"
        if rng.random() < 0.3:
            text += "-" + ".".join(rng.choice(["alpha", "beta", "rc", "x1", "0", "1", "7", "12"])
                                   for _ in range(rng.randint(1, 3)))
        if rng.random() < 0.2:
            text += f"+b{rng.randint(1, 9)}"
        return text
    if eco == "heron":
        text = ".".join(str(rng.randint(0, 6)) for _ in range(rng.randint(1, 4)))
        if rng.random() < 0.15:
            text = f"{rng.randint(1, 2)}!" + text
        if rng.random() < 0.35:
            text += rng.choice(["a", "b", "rc", ".post", ".dev"]) + str(rng.randint(0, 5))
        return text
    text = ".".join(str(rng.randint(0, 9)) for _ in range(rng.randint(1, 3)))
    if rng.random() < 0.3:
        text += rng.choice(["~rc", "+git", "a", "~~", ".b"]) + str(rng.randint(0, 5))
    if rng.random() < 0.15:
        text = f"{rng.randint(1, 2)}:" + text
    if rng.random() < 0.5:
        text += f"-{rng.randint(0, 9)}"
    return text


def respelling(eco: str, text: str) -> str | None:
    """Another spelling of the same version, where one exists."""
    if eco == "wren":
        return text.split("+")[0] + "+again"
    if eco == "heron" and re.fullmatch(r"\d+(\.\d+){0,3}", text):
        return text + ".0"
    if eco == "crane" and "-" not in text:
        return text + "-0"
    return None


# ---------------------------------------------------------------------------- service
def free_port() -> int:
    import socket
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Service:
    def __init__(self, port: int, url: str | None):
        self.port = port or free_port()
        self.url = url or f"http://127.0.0.1:{self.port}"
        self.own = url is None
        self.dir = tempfile.mkdtemp(prefix="exposure-stress-")
        self.proc = None

    def start(self) -> float:
        env = {**os.environ, "PORT": str(self.port), "DATA_DIR": self.dir}
        began = time.time()
        if self.own:
            self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=STAGE, env=env,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        while time.time() - began < START_LIMIT + 10:
            try:
                if httpx.get(self.url + "/health", timeout=1.0).status_code == 200:
                    return time.time() - began
            except httpx.TransportError:
                pass
            if self.proc is not None and self.proc.poll() is not None:
                raise SystemExit(f"the service exited with {self.proc.returncode}")
            time.sleep(0.02)
        raise SystemExit("the service never became healthy")

    def kill(self) -> None:
        if self.proc is None:
            return
        if sys.platform == "win32":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                           capture_output=True)
        self.proc.kill()
        self.proc.wait()
        self.proc = None
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                httpx.get(self.url + "/health", timeout=0.3)
            except httpx.TransportError:
                break
            time.sleep(0.05)

    def close(self) -> None:
        self.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


class Client:
    def __init__(self, url: str):
        self.http = httpx.Client(base_url=url, timeout=httpx.Timeout(LIMIT, connect=5.0),
                                 limits=httpx.Limits(max_connections=80))
        self.slow = httpx.Client(base_url=url, timeout=RESET_LIMIT)
        self.tick = None            # told of the day of every request the service accepted

    def call(self, label, method, path, token=None, body=None, key=None, params=None, raw=None):
        head = {}
        if token:
            head["Authorization"] = f"Bearer {token}"
        if method == "POST" and key is None and not path.startswith("/_test"):
            key = uuid.uuid4().hex
        if key:
            head["Idempotency-Key"] = key
        content = raw if raw is not None else (json.dumps(body) if body is not None else None)
        if content is not None:
            head["Content-Type"] = "application/json"
        http = self.slow if path.startswith("/_test") else self.http
        began = time.perf_counter()
        try:
            r = http.request(method, path, headers=head, content=content, params=params)
        except httpx.TimeoutException:
            took = time.perf_counter() - began
            with lock:
                timings.setdefault(label, []).append(took)
            fail(f"{label}: no answer in {took:.2f} s")
            return 599, None
        took = time.perf_counter() - began
        with lock:
            timings.setdefault(label, []).append(took)
        try:
            answer = r.json()
        except ValueError:
            answer = None
        if (self.tick is not None and method == "POST" and not path.startswith("/_test")
                and r.status_code in (200, 201) and isinstance(body, dict)
                and type(body.get("day")) is int):
            with lock:
                self.tick(body["day"])
        return r.status_code, answer


# ------------------------------------------------------------------------------ model
class Oracle:
    """An independent account of the fleet, written from the spec.

    A package is (ecosystem, name); a version is the text a release was written with."""

    def __init__(self, reset):
        self.deps = {d["deployment_id"]: dict(d, running={}, freezes=[], last_scan=None)
                     for d in reset["deployments"]}
        self.scans = {d: [] for d in self.deps}          # (day, seq, packages), by (day, seq)
        self.crit_hist = {d: [(0, v["criticality"])] for d, v in self.deps.items()}
        self.win_hist = {d: [(0, list(v["windows"]))] for d, v in self.deps.items()}
        self.revs: dict[str, list] = {}                  # advisory -> [(day, seq, ranges, severity)]
        self.gone: dict[str, tuple] = {}                 # advisory -> (day, seq)
        self.flags: dict[str, tuple] = {}                # advisory -> (seq, exploited_day)
        self.acc: dict[tuple, list] = {}                 # (deployment, advisory) -> [(from, until, seq)]
        self.seq = 0                                     # requests accepted so far
        self.high = 0                                    # the highest accepted day
        self.highs: list[tuple] = []                     # (day, seq) each time the highest rose
        self.kept: dict[tuple, tuple] = {}               # (as_of, known) -> what it showed
        self.released: dict[tuple, list[str]] = {}       # package -> texts, oldest first
        self.yanked: dict[tuple, set] = {}
        self.adv: dict[str, dict] = {}
        self.by_pkg: dict[tuple, list[str]] = {}
        self.open: dict[tuple[str, str], list[int]] = {}
        self.day = 0
        self.wants: dict[tuple, list] = {}               # (package, text) -> [(package, range)]
        self.found: dict[tuple, list] = {}               # the same, found by version, cached
        self.vias: dict[str, dict] = {}                  # deployment -> package -> names
        self.ends: dict[int, dict] = {}                  # day -> what the end of it looked like

    # releases, yanks, freezes
    def knows(self, pkg, text):
        return any(same(pkg[0], text, t) for t in self.released.get(pkg, ()))

    def release(self, pkg, text, requires=()):
        rows = self.released.setdefault(pkg, [])
        rows.append(text)
        rows.sort(key=lambda t: vkey(pkg[0], t))
        self.wants[(pkg, text)] = [((pkg[0], r["package"]), r["range"]) for r in requires]

    def needs(self, pkg, text):
        """What the release of `pkg` that `text` is the same version as requires."""
        if (pkg, text) not in self.found:
            self.found[(pkg, text)] = next((w for (q, t), w in self.wants.items()
                                            if q == pkg and same(pkg[0], t, text)), [])
        return self.wants.get((pkg, text), self.found.get((pkg, text), []))

    def top_levels(self, dep_id):
        """For each package a deployment runs, the sorted names of the top-level packages that
        reach it (a top-level package is one no other run package requires)."""
        if dep_id not in self.vias:
            self.vias[dep_id] = self.via_of(self.deps[dep_id]["running"])
        return self.vias[dep_id]

    def via_of(self, running):
        edges = {k: [n for n, _ in self.needs(k, v) if n in running]
                 for k, v in running.items()}
        required = {n for found in edges.values() for n in found}
        via = {k: set() for k in running}
        for top in sorted(set(running) - required):
            seen, stack = set(), [top]
            while stack:
                k = stack.pop()
                if k not in seen:
                    seen.add(k)
                    via[k].add(top[1])
                    stack.extend(edges[k])
        return {k: sorted(names) for k, names in via.items()}

    def yank(self, pkg, text):
        self.yanked.setdefault(pkg, set()).add(text)

    def installable(self, pkg):
        gone = self.yanked.get(pkg, ())
        return [t for t in self.released.get(pkg, ()) if t not in gone]

    def frozen(self, dep_id, day):
        return any(a <= day <= b for a, b in self.deps[dep_id]["freezes"])

    @staticmethod
    def fix_days(sev):
        return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180

    # ---- what the service has accepted, in order
    def tick(self, day):
        """One more accepted request, of day `day`."""
        self.seq += 1
        if day > self.high:
            self.high = day
            self.highs.append((day, self.seq))
        self.day = self.high

    def cutoff(self, known):
        """Requests with a sequence below this are the ones `known` lets be seen."""
        if known is None:
            return float("inf")
        return next((seq for day, seq in self.highs if day > known), float("inf"))

    def record(self, aid):
        a = self.adv[aid]
        return {"advisory_id": aid, "ecosystem": a["ecosystem"], "package": a["package"],
                "ranges": a["ranges"], "severity": a["severity"], "likelihood": a["likelihood"],
                "published_day": a["published_day"], "exploited_day": a["exploited_day"],
                "amended_day": a.get("amended_day"), "withdrawn_day": a.get("withdrawn_day")}

    def live(self):
        return sorted(aid for aid, a in self.adv.items() if not a.get("gone"))

    def publish(self, a, day):
        pkg = (a["ecosystem"], a["package"])
        self.adv[a["advisory_id"]] = dict(a, exploited_day=None, published_day=day)
        self.revs[a["advisory_id"]] = [(day, self.seq, a["ranges"], a["severity"])]
        self.by_pkg.setdefault(pkg, []).append(a["advisory_id"])
        for dep_id, d in self.deps.items():
            v = d["running"].get(pkg)
            if v is not None and inside(pkg[0], v, a["ranges"]):
                self.open[(dep_id, a["advisory_id"])] = [day, day + self.fix_days(a["severity"])]

    def amend(self, aid, day, ranges=None, severity=None):
        a = self.adv[aid]
        if ranges is not None:
            a["ranges"] = ranges
        if severity is not None:
            a["severity"] = severity
        a["amended_day"] = day
        self.revs[aid].append((day, self.seq, a["ranges"], a["severity"]))
        pkg = (a["ecosystem"], a["package"])
        for dep_id, d in self.deps.items():
            v = d["running"].get(pkg)
            holds = v is not None and inside(pkg[0], v, a["ranges"])
            if holds and (dep_id, aid) not in self.open:
                self.open[(dep_id, aid)] = [day, day + self.fix_days(a["severity"])]
            elif not holds:
                self.open.pop((dep_id, aid), None)
        for key, entry_ in self.open.items():
            if key[1] == aid:
                entry_[1] = entry_[0] + self.fix_days(a["severity"])

    def withdraw(self, aid, day):
        a = self.adv[aid]
        a["gone"], a["withdrawn_day"] = True, day
        self.gone[aid] = (day, self.seq)
        for key in [k for k in self.open if k[1] == aid]:
            del self.open[key]

    def exploit(self, aid, day, since=None):
        self.adv[aid]["exploited_day"] = day if since is None else since
        self.flags[aid] = (self.seq, self.adv[aid]["exploited_day"])

    def accept(self, dep_id, aid, frm, until):
        self.acc.setdefault((dep_id, aid), []).append((frm, until, self.seq))

    def accepted_until(self, dep_id, aid, day, cutoff=float("inf")):
        best = None
        for frm, until, seq in self.acc.get((dep_id, aid), ()):
            if seq < cutoff and frm <= day <= until and (best is None or until > best):
                best = until
        return best

    def change(self, dep_id, day, criticality=None, windows=None):
        d = self.deps[dep_id]
        if criticality is not None:
            d["criticality"] = criticality
            self.crit_hist[dep_id].append((day, criticality))
        if windows is not None:
            d["windows"] = windows
            self.win_hist[dep_id].append((day, list(windows)))

    @staticmethod
    def at_day(history, day):
        found = history[0][1]
        for when, value in history:
            if when <= day:
                found = value
        return found

    def scan(self, dep_id, packages, day):
        d = self.deps[dep_id]
        late = day < self.high
        entry_ = (day, self.seq, dict(packages))
        scans = self.scans[dep_id]
        i = len(scans)
        while i and scans[i - 1][0] > day:
            i -= 1
        scans.insert(i, entry_)
        d["running"] = dict(scans[-1][2])
        d["last_scan"] = scans[-1][0]
        self.vias.pop(dep_id, None)
        if late:
            opened, _ = self.replay_dep(dep_id, float("inf"), float("inf"))
            for key in [k for k in self.open if k[0] == dep_id and k[1] not in opened]:
                del self.open[key]
            for aid, when in opened.items():
                if (dep_id, aid) not in self.open:
                    self.open[(dep_id, aid)] = [when, when + self.fix_days(self.adv[aid]["severity"])]
                else:
                    self.open[(dep_id, aid)][0] = when
                    self.open[(dep_id, aid)][1] = when + self.fix_days(self.adv[aid]["severity"])
            return
        held = set()
        for pkg, ver in packages.items():
            for aid in self.by_pkg.get(pkg, ()):
                if not self.adv[aid].get("gone") and inside(pkg[0], ver, self.adv[aid]["ranges"]):
                    held.add(aid)
        for key in [k for k in self.open if k[0] == dep_id and k[1] not in held]:
            del self.open[key]
        for aid in held:
            if (dep_id, aid) not in self.open:
                self.open[(dep_id, aid)] = [day, day + self.fix_days(self.adv[aid]["severity"])]

    # ---- the moments, replayed from the requests
    def replay_dep(self, dep_id, as_of, cutoff):
        """What a deployment was exposed to at the end of day `as_of`, as far as the requests
        before `cutoff` said: {advisory: opened day}, and what it ran."""
        scans = [s for s in self.scans[dep_id] if s[0] <= as_of and s[1] < cutoff]
        ever = {pkg for s in scans for pkg in s[2]}
        events = [(s[0], s[1], "scan", None, s[2]) for s in scans]
        watch: dict[tuple, list] = {}
        for pkg in ever:
            for aid in self.by_pkg.get(pkg, ()):
                watch.setdefault(pkg, []).append(aid)
                for day, seq, ranges, _ in self.revs[aid]:
                    if day <= as_of and seq < cutoff:
                        events.append((day, seq, "revision", aid, ranges))
                if aid in self.gone and self.gone[aid][0] <= as_of and self.gone[aid][1] < cutoff:
                    events.append((self.gone[aid][0], self.gone[aid][1], "withdrawal", aid, None))
        events.sort(key=lambda e: (e[0], e[1]))
        running: dict = {}
        ranges_of: dict = {}
        gone: set = set()
        opened: dict = {}

        def settle(aid, day):
            a = self.adv[aid]
            pkg = (a["ecosystem"], a["package"])
            version = running.get(pkg)
            holds = (aid in ranges_of and aid not in gone and version is not None
                     and inside(pkg[0], version, ranges_of[aid]))
            if holds and aid not in opened:
                opened[aid] = day
            elif not holds:
                opened.pop(aid, None)

        for day, _, kind, aid, payload in events:
            if kind == "scan":
                running = dict(payload)
                for pkg in set(running) | ever:
                    for adv_id in watch.get(pkg, ()):
                        settle(adv_id, day)
            elif kind == "revision":
                ranges_of[aid] = payload
                settle(aid, day)
            else:
                gone.add(aid)
                settle(aid, day)
        return opened, running

    def sev_at(self, aid, day, cutoff):
        found = None
        for rday, seq, _, severity in self.revs[aid]:
            if rday <= day and seq < cutoff:
                found = severity
        return found

    def view_at(self, as_of, known=None):
        """The rows and the summary of day `as_of` as known at the end of day `known` (None: as
        known now), worked out from the requests alone."""
        cutoff = self.cutoff(known)
        rows, summary = [], {"day": as_of, "open_exposures": 0, "overdue": 0,
                             "exploited_open": 0, "risk": 0}
        for dep_id in sorted(self.deps):
            opened, running = self.replay_dep(dep_id, as_of, cutoff)
            if not opened:
                continue
            via = self.via_of(running)
            crit = self.at_day(self.crit_hist[dep_id], as_of)
            for aid in sorted(opened):
                a = self.adv[aid]
                key = (a["ecosystem"], a["package"])
                severity = self.sev_at(aid, as_of, cutoff)
                fix_by = opened[aid] + self.fix_days(severity)
                flag = self.flags.get(aid)
                exploited = flag is not None and flag[0] < cutoff and flag[1] <= as_of
                until = self.accepted_until(dep_id, aid, as_of, cutoff)
                late = as_of > fix_by and until is None
                rows.append({"deployment_id": dep_id, "advisory_id": aid,
                             "ecosystem": a["ecosystem"], "package": a["package"],
                             "version": running[key], "via": via[key],
                             "opened_day": opened[aid], "fix_by": fix_by, "exploited": exploited,
                             "overdue": late, "accepted_until": until})
                summary["open_exposures"] += 1
                summary["exploited_open"] += exploited
                if until is None:
                    summary["overdue"] += late
                    w = crit * severity
                    w *= 10 if exploited else 1
                    w *= 5 if as_of > fix_by else 1
                    summary["risk"] += w
        return rows, summary

    def weight(self, dep_id, aid, day):
        a, fix_by = self.adv[aid], self.open[(dep_id, aid)][1]
        if self.accepted_until(dep_id, aid, day) is not None:
            return 0
        w = self.deps[dep_id]["criticality"] * a["severity"]
        if a["exploited_day"] is not None and a["exploited_day"] <= day:
            w *= 10
        if day > fix_by:
            w *= 5
        return w

    def summary(self):
        s = {"day": self.day, "open_exposures": len(self.open), "overdue": 0,
             "exploited_open": 0, "risk": 0}
        for (dep_id, aid), (_, fix_by) in self.open.items():
            if self.accepted_until(dep_id, aid, self.day) is None:
                s["overdue"] += self.day > fix_by
            s["exploited_open"] += self.adv[aid]["exploited_day"] is not None
            s["risk"] += self.weight(dep_id, aid, self.day)
        return s

    def rows(self, ecosystem=None):
        out = []
        for (dep_id, aid), (opened, fix_by) in sorted(self.open.items()):
            a = self.adv[aid]
            if ecosystem is not None and a["ecosystem"] != ecosystem:
                continue
            key = (a["ecosystem"], a["package"])
            until = self.accepted_until(dep_id, aid, self.day)
            out.append({"deployment_id": dep_id, "advisory_id": aid, "ecosystem": a["ecosystem"],
                        "package": a["package"], "version": self.deps[dep_id]["running"][key],
                        "via": self.top_levels(dep_id)[key],
                        "opened_day": opened, "fix_by": fix_by,
                        "exploited": a["exploited_day"] is not None,
                        "overdue": self.day > fix_by and until is None,
                        "accepted_until": until})
        return out

    def freeze_day(self, day, watch):
        """Remember what the end of `day` looks like as it is known now (as_of=day and
        known=day): nothing that comes later may change it."""
        self.ends[day] = {"summary": self.summary(), "rows": self.rows()}

    def deployment_at(self, dep_id, as_of):
        d = self.deps[dep_id]
        scans = [s for s in self.scans[dep_id] if s[0] <= as_of]
        running = scans[-1][2] if scans else {}
        return {"deployment_id": dep_id, "team_id": d["team_id"],
                "criticality": self.at_day(self.crit_hist[dep_id], as_of),
                "windows": list(self.at_day(self.win_hist[dep_id], as_of)),
                "packages": [{"ecosystem": e, "package": p, "version": v}
                             for (e, p), v in sorted(running.items())],
                "last_scan_day": scans[-1][0] if scans else None}

    def deployment(self, dep_id):
        d = self.deps[dep_id]
        return {"deployment_id": dep_id, "team_id": d["team_id"], "criticality": d["criticality"],
                "windows": list(d["windows"]), "packages": self.deployment_packages(dep_id),
                "last_scan_day": d["last_scan"]}

    def deployment_packages(self, dep_id):
        return [{"ecosystem": e, "package": p, "version": v}
                for (e, p), v in sorted(self.deps[dep_id]["running"].items())]

    # ---- the plan: rules 1 to 4 of stage 3
    @staticmethod
    def cost(upgrades):
        """A plain upgrade takes a slot of its own; upgrades of one package of another ecosystem
        to one version share one."""
        plain, shared = 0, set()
        for u in upgrades:
            if u["ecosystem"] == "plain":
                plain += 1
            else:
                shared.add((u["ecosystem"], u["package"], u["version"]))
        return plain + len(shared)

    def broken(self, dep_id, upgrades):
        """The first requirement on or of a package the upgrades move on a deployment that does
        not hold once they are carried out together, or None."""
        running = dict(self.deps[dep_id]["running"])
        moved = set()
        for u in upgrades:
            if u["deployment_id"] == dep_id:
                key = (u["ecosystem"], u["package"])
                running[key] = u["version"]
                moved.add(key)
        if not moved:
            return None
        for key, v in running.items():
            for need, wanted in self.needs(key, v):
                if (key in moved or need in moved) and not (
                        running.get(need) is not None and inside(need[0], running[need], [wanted])):
                    return key, v, need, wanted
        return None

    def closing_set(self, dep_id, key, ranges, upgrades, slots, done):
        """A set of upgrades of one deployment that rule 3 lets join the plan, moving `key` out
        of the advisory's ranges, or None.  Exact: a requirement left broken is mended by moving
        the required package into its range or the requiring one to any newer release, each
        package at most once."""
        running = self.deps[dep_id]["running"]

        def newer(pkg):
            if pkg not in running or (dep_id, pkg) in done:
                return []
            return [t for t in self.installable(pkg) if vkey(pkg[0], running[pkg]) < vkey(pkg[0], t)]

        seen = set()

        def search(chosen):
            mark = frozenset(chosen.items())
            if mark in seen:
                return None
            seen.add(mark)
            extra = [{"deployment_id": dep_id, "ecosystem": p[0], "package": p[1], "version": t}
                     for p, t in chosen.items()]
            if self.cost(upgrades + extra) > slots:
                return None
            problem = self.broken(dep_id, upgrades + extra)
            if problem is None:
                return extra
            holder, _, need, wanted = problem
            options = [(need, t) for t in newer(need)
                       if need not in chosen and inside(need[0], t, [wanted])]
            options += [(holder, t) for t in newer(holder) if holder not in chosen]
            for pkg, t in options:
                found = search({**chosen, pkg: t})
                if found:
                    return found
            return None

        for t in newer(key):
            if not inside(key[0], t, ranges):
                found = search({key: t})
                if found:
                    return found
        return None

    def plan_problems(self, day, slots, upgrades, rng=None, sample=None):
        """What is wrong with a plan.  Rule 4 looks at every open exposure when `sample` is None,
        else at that many of them."""
        bad = []
        seen = set()
        for u in upgrades:
            eco = u.get("ecosystem")
            pkg = (eco, u["package"])
            d = self.deps.get(u["deployment_id"])
            if eco not in ECOSYSTEMS:
                bad.append(f"no ecosystem {u}")
                continue
            if d is None:
                bad.append(f"unknown deployment {u}")
                continue
            if (u["deployment_id"], pkg) in seen:
                bad.append(f"repeated {u}")
            seen.add((u["deployment_id"], pkg))
            if day % 7 not in d["windows"]:
                bad.append(f"outside its windows {u}")
            if self.frozen(u["deployment_id"], day):
                bad.append(f"frozen {u}")
            have = d["running"].get(pkg)
            if have is None:
                bad.append(f"not running {u}")
            elif u["version"] not in self.installable(pkg):
                bad.append(f"not released, or yanked {u}")
            elif not vkey(eco, have) < vkey(eco, u["version"]):
                bad.append(f"not newer {u}")
        if any(u.get("ecosystem") not in ECOSYSTEMS or u["deployment_id"] not in self.deps
               for u in upgrades):
            return bad
        used = self.cost(upgrades)
        if used > slots:
            bad.append(f"{used} slots used of {slots}")
        for dep_id in sorted({u["deployment_id"] for u in upgrades}):
            problem = self.broken(dep_id, upgrades)
            if problem:
                key, v, need, wanted = problem
                bad.append(f"{dep_id}: {key} {v} requires {need} in {wanted}, which would "
                           f"run {self.deps[dep_id]['running'].get(need)} or the version moved to")
        if used < slots:
            keys = sorted(self.open)
            if sample is not None and len(keys) > sample:
                keys = rng.sample(keys, sample)
            for dep_id, aid in keys:
                if self.accepted_until(dep_id, aid, day) is not None:
                    continue                                # rule 4 leaves accepted ones off
                d = self.deps[dep_id]
                a = self.adv[aid]
                pkg = (a["ecosystem"], a["package"])
                if day % 7 not in d["windows"] or self.frozen(dep_id, day) or \
                        (dep_id, pkg) in seen:
                    continue
                found = self.closing_set(dep_id, pkg, a["ranges"], upgrades, slots, seen)
                if found:
                    bad.append(f"slots left but {dep_id} could close {aid} with "
                               f"{[(u['package'], u['version']) for u in found]}")
                    break
        return bad


# ----------------------------------------------------------------------------- driver
def fleet_body(rng):
    teams = [{"team_id": f"team{i:02d}", "token": f"team-token-{i:02d}"} for i in range(20)]
    deps = []
    for i in range(300):
        windows = sorted(rng.sample(range(7), rng.choice([1, 1, 2, 3, 7])))
        deps.append({"deployment_id": f"dep-{i:03d}", "team_id": teams[i % 20]["team_id"],
                     "criticality": rng.randint(1, 5), "windows": windows})
    return {"teams": teams, "deployments": deps, "feed_token": FEED, "scanner_token": SCANNER,
            "ops_token": OPS}


def check(label, got, want):
    if got != want:
        fail(f"{label}: expected {str(want)[:300]} got {str(got)[:300]}")


def all_exposures(cl, token=OPS, **params):
    rows, after = [], None
    label = "GET /exposures?as_of" if "as_of" in params else "GET /exposures"
    while True:
        p = {"limit": 500, **params, **({"after": after} if after else {})}
        status, body = cl.call(label, "GET", "/exposures", token, params=p)
        if status != 200:
            fail(f"{label} answered {status}")
            return rows
        rows += body["exposures"]
        if not body["has_more"]:
            return rows
        after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"


def verify_state(cl, model, where, deep=True):
    check(f"{where}: summary", cl.call("GET /summary", "GET", "/summary", OPS)[1],
          model.summary())
    got = all_exposures(cl)
    want = model.rows()
    if got != want:
        extra = [r for r in got if r not in want][:2]
        missing = [r for r in want if r not in got][:2]
        fail(f"{where}: {len(got)} exposures listed, {len(want)} expected; "
             f"unexpected {extra} missing {missing}")
    if deep:
        for eco in ECOSYSTEMS:
            check(f"{where}: exposures of {eco}", all_exposures(cl, ecosystem=eco),
                  model.rows(eco))
        # the incremental account and the one replayed from the requests agree
        replayed_rows, replayed_summary = model.view_at(model.day)
        check(f"{where}: replayed summary", replayed_summary, model.summary())
        if replayed_rows != want:
            fail(f"{where}: the replayed rows differ from the incremental ones: "
                 f"{[r for r in replayed_rows if r not in want][:2]} / "
                 f"{[r for r in want if r not in replayed_rows][:2]}")


def read_view(cl, as_of, known=None, label="as_of"):
    params = {"as_of": as_of, **({"known": known} if known is not None else {})}
    tag = "?as_of&known" if known is not None else "?as_of"
    status, summary = cl.call(f"GET /summary{tag}", "GET", "/summary", OPS, params=params)
    if status != 200:
        fail(f"{label}: summary answered {status}")
    return all_exposures(cl, **params), summary


def compare_view(where, as_of, known, got, want_rows, want_summary):
    rows, summary = got
    check(f"{where}: summary as_of {as_of} known {known}", summary, want_summary)
    if rows != want_rows:
        extra = [r for r in rows if r not in want_rows][:2]
        missing = [r for r in want_rows if r not in rows][:2]
        fail(f"{where}: as_of {as_of} known {known}: {len(rows)} exposures listed, "
             f"{len(want_rows)} expected; unexpected {extra} missing {missing}")


def verify_past(cl, model, days, where, deep=True, replays=2):
    """Read days back: the end of each as it was known then (it can never change), as it is
    known now (what late scans said since), and as known some days after."""
    for position, day in enumerate(days):
        snap = model.ends[day]
        compare_view(where, day, day, read_view(cl, day, day), snap["rows"], snap["summary"])
        if position >= replays:
            continue
        rows, summary = model.view_at(day)
        compare_view(where, day, None, read_view(cl, day), rows, summary)
        known = min(model.high, day + 9)
        if known not in (day, model.high):
            rows, summary = model.view_at(day, known)
            compare_view(where, day, known, read_view(cl, day, known), rows, summary)
            model.kept[(day, known)] = (rows, summary)
        for dep_id in model.watch[:None if deep else 4]:
            status, body = cl.call("GET /deployments/{id}?as_of", "GET",
                                   f"/deployments/{dep_id}", OPS, params={"as_of": day})
            check(f"{where}: deployment {dep_id} as_of {day}", body and body.get("deployment"),
                  model.deployment_at(dep_id, day))
        if deep and snap["rows"]:
            eco = snap["rows"][len(snap["rows"]) // 2]["ecosystem"]
            check(f"{where}: as_of {day} exposures of {eco}", all_exposures(cl, as_of=day,
                                                                           known=day,
                                                                           ecosystem=eco),
                  [r for r in snap["rows"] if r["ecosystem"] == eco])


def verify_kept(cl, model, where, limit=None):
    """Reads of the past that were made when a later day existed still show what they showed."""
    for (as_of, known), (rows, summary) in list(model.kept.items())[:limit]:
        compare_view(where, as_of, known, read_view(cl, as_of, known), rows, summary)


def record_known(cl, model, as_of, known, where):
    """A read at (as_of, known), against the replay, kept to be read again later."""
    rows, summary = model.view_at(as_of, known)
    compare_view(where, as_of, known, read_view(cl, as_of, known), rows, summary)
    if known < model.high:
        model.kept[(as_of, known)] = (rows, summary)


def refused_known(cl, highest):
    """`known` outside as_of..highest, not a day, or without as_of: 422 on both endpoints."""
    for path in ("/exposures", "/summary"):
        cases = [({"known": 3}, "known without as_of"),
                 ({"as_of": 5, "known": 4}, "known below as_of"),
                 ({"as_of": 5, "known": highest + 1}, "known above the highest day"),
                 ({"as_of": 5, "known": "x"}, "known not a day"),
                 ({"as_of": 5, "known": "5.0"}, "known not an integer"),
                 ({"as_of": 5, "known": -1}, "known negative"),
                 ({"as_of": highest + 1, "known": 5}, "as_of checked first"),
                 ({"as_of": 5, "known": ""}, "known empty")]
        for params, what in cases:
            status, body = cl.call(f"GET {path}?known (refused)", "GET", path, OPS, params=params)
            check(f"{what} on {path}", (status, body and body["error"]["code"]),
                  (422, "validation_failed"))


def refused_as_of(cl, highest):
    """Values as_of does not take: 422 validation_failed, on all three endpoints."""
    for path in ("/exposures", "/summary", "/deployments/dep-000"):
        for value in (-1, highest + 1, highest + 1000, "x", "1.5", "", "1e2", "03x", "0x3"):
            status, body = cl.call(f"GET {path}?as_of (refused)", "GET", path, OPS,
                                   params={"as_of": value})
            check(f"as_of={value!r} on {path}", (status, body and body["error"]["code"]),
                  (422, "validation_failed"))


def entry(eco, pkg, version, explicit=False):
    e = {"package": pkg, "version": version}
    if eco != "plain" or explicit:
        e["ecosystem"] = eco
    return e


def scan(cl, model, dep_id, running, day, rng=None):
    body = {"day": day, "packages": [entry(e, p, v, explicit=bool(rng and rng.random() < 0.2))
                                     for (e, p), v in sorted(running.items())]}
    status, got = cl.call("POST /deployments/{id}/scans", "POST", f"/deployments/{dep_id}/scans",
                          SCANNER, body)
    check(f"scan {dep_id}", status, 200)
    if status == 200:
        model.scan(dep_id, running, day)
        # what the deployment runs now: a late scan changes it only if no later scan exists
        check(f"scan {dep_id} answer", got["deployment"]["packages"],
              model.deployment_packages(dep_id))
        check(f"scan {dep_id} last_scan_day", got["deployment"]["last_scan_day"],
              model.deps[dep_id]["last_scan"])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=None, help="default: a free port")
    ap.add_argument("--days", type=int, default=180)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--url")
    args = ap.parse_args()
    rng = random.Random(args.seed)
    svc = Service(args.port, args.url)
    startup = {}
    try:
        startup["first start"] = svc.start()
        cl = Client(svc.url)
        reset = fleet_body(rng)
        status, _ = cl.call("POST /_test/reset", "POST", "/_test/reset", body=reset)
        check("reset status", status, 204)
        model = Oracle(reset)
        cl.tick = model.tick
        # 100 packages: a name can live in two ecosystems
        packages = [(ECOSYSTEMS[i % 4], f"pkg-{i % 70:03d}") for i in range(100)]
        assert len(set(packages)) == 100
        feed = lambda path, body: cl.call(f"POST {path}", "POST", path, FEED, body)

        # --- releases: 30 versions per package, 15 on day 0, the rest spread over the days
        later: dict = {}
        known: dict = {p: [] for p in packages}
        for p in packages:
            while len(known[p]) < 30:
                v = make_version(p[0], rng)
                if any(same(p[0], v, w) for w in known[p]):
                    continue
                known[p].append(v)
        # half of the packages require one to three others of their ecosystem; mostly ones
        # earlier in the list, now and then a later one, so there are cycles too
        base: dict = {}
        for p in packages:
            peers = [q for q in packages if q[0] == p[0] and q != p]
            mine = [q for q in peers if packages.index(q) < packages.index(p)]
            pool = mine if mine and rng.random() < 0.92 else peers
            base[p] = rng.sample(pool, rng.randint(1, min(3, len(pool)))) \
                if rng.random() < 0.5 else []

        def make_requires(p):
            out = []
            for q in base[p]:
                if rng.random() < 0.1:
                    continue
                vs = sorted(known[q], key=lambda t: vkey(q[0], t))
                a, b = sorted(rng.sample(vs, 2), key=lambda t: vkey(q[0], t))
                out.append({"package": q[1],
                            "range": {"introduced": None if rng.random() < 0.25 else a,
                                      "fixed": None if rng.random() < 0.2 else b}})
            return out

        reqs = {(p, v): make_requires(p) for p in packages for v in known[p]}
        sent = {"releases": 0, "with requires": 0}

        def release_body(p, v, day):
            body = entry_release(p, v, day, rng)
            body["requires"] = reqs[(p, v)]
            sent["releases"] += 1
            sent["with requires"] += bool(reqs[(p, v)])
            return body

        for p in packages:
            for j, v in enumerate(known[p]):
                if j < 15:
                    status, got = feed("/releases", release_body(p, v, 0))
                    check("release", status, 201)
                    if status == 201:
                        check("release answer", got["release"],
                              {"ecosystem": p[0], "package": p[1], "version": v, "day": 0,
                               "requires": reqs[(p, v)]})
                    model.release(p, v, reqs[(p, v)])
                else:
                    later.setdefault(p, []).append(v)
        schedule = {d: [] for d in range(args.days)}
        for p, vs in later.items():
            for v in vs:
                schedule[rng.randrange(args.days)].append((p, v))

        # --- advisories: 100 on day 0, 500 over the days
        def make_ranges(p):
            vs = sorted(known[p], key=lambda t: vkey(p[0], t))
            ranges = []
            for _ in range(rng.choice([1, 1, 1, 2, 3])):
                a, b = sorted(rng.sample(vs, 2), key=lambda t: vkey(p[0], t))
                lo = None if rng.random() < 0.2 else a
                hi = None if rng.random() < 0.1 else b
                if lo is not None and hi is not None and not vkey(p[0], lo) < vkey(p[0], hi):
                    continue
                ranges.append({"introduced": lo, "fixed": hi})
            if not ranges:
                ranges = [{"introduced": None, "fixed": vs[len(vs) // 2]}]
            return ranges

        def make_advisory(i, day):
            p = rng.choice(packages)
            ranges = make_ranges(p)
            return {"advisory_id": f"ADV-{i:04d}", "ecosystem": p[0], "package": p[1],
                    "ranges": ranges, "severity": rng.randint(0, 100),
                    "likelihood": rng.randint(0, 1000), "day": day}

        adv_schedule = {d: [] for d in range(args.days)}
        for i in range(600):
            day = 0 if i < 100 else rng.randrange(args.days)
            adv_schedule[day].append(i)

        # --- initial scans on day 0: 30 packages each, most with what they require
        def initial_running():
            first = rng.sample(packages, 18)
            running = {p: rng.choice(model.released[p]) for p in first}
            for p in first:
                for q, wanted in model.needs(p, running[p]):
                    if q not in running and len(running) < 30 and rng.random() < 0.85:
                        fits = [t for t in model.released[q] if inside(q[0], t, [wanted])]
                        if fits:
                            running[q] = rng.choice(fits)
            while len(running) < 30:
                q = rng.choice(packages)
                if q not in running:
                    running[q] = rng.choice(model.released[q])
            return running

        for dep_id in model.deps:
            scan(cl, model, dep_id, initial_running(), 0, rng)

        ids = sorted(model.deps)
        watch = rng.sample(ids, 12)
        model.watch = watch
        exploitable: list[str] = []
        flagged: list[str] = []
        withdrawn: list[str] = []
        plans_made = 0
        late_scans = failed_upgrades = accepted_n = 0
        yank_log, freeze_log = [], []
        for day in range(args.days):
            model.day = day
            for p, v in schedule[day]:
                status, got = feed("/releases", release_body(p, v, day))
                check("release", status, 201)
                if status == 201:
                    check("release answer", got["release"].get("requires"), reqs[(p, v)])
                model.release(p, v, reqs[(p, v)])
            # the same version written another way is the same release
            if rng.random() < 0.25:
                p = rng.choice(packages)
                other = respelling(p[0], rng.choice(model.released[p]))
                if other is not None:
                    status, got = feed("/releases", entry_release(p, other, day, rng))
                    check("release of another spelling", status, 409)
            # yanks
            for _ in range(rng.choice([0, 0, 1, 2])):
                p = rng.choice(packages)
                avail = model.installable(p)
                if len(avail) < 3:
                    continue
                v = rng.choice(avail)
                spelling = respelling(p[0], v) if rng.random() < 0.3 else None
                body = entry_release(p, spelling or v, day, rng)
                status, got = cl.call("POST /yanks", "POST", "/yanks", FEED, body,
                                      key=f"yank-{day}-{v}")
                check(f"yank {body}", status, 200)
                if status == 200:
                    check("yank answer", got["yank"], {"ecosystem": p[0], "package": p[1],
                                                       "version": v, "day": day})
                    model.yank(p, v)
                    yank_log.append((p, v, day, got, body))
            if rng.random() < 0.3 and yank_log:
                p, v, _, _, _ = rng.choice(yank_log)
                status, got = feed("/yanks", entry_release(p, v, day, rng))
                check("a second yank", status, 409)
                check("a second yank code", got and got["error"]["code"], "already_yanked")
            # freezes
            if rng.random() < 0.5:
                dep_id = rng.choice(ids)
                start = day + rng.randint(0, 6)
                until = start + rng.randint(0, 9)
                token = OPS
                if rng.random() < 0.4:
                    token = f"team-token-{model.deps[dep_id]['team_id'][4:]}"
                status, got = cl.call("POST /freezes", "POST", "/freezes", token,
                                      {"deployment_id": dep_id, "from": start, "until": until,
                                       "day": day})
                check("freeze", status, 201)
                if status == 201:
                    check("freeze answer", got["freeze"].get("deployment_id"), dep_id)
                    model.deps[dep_id]["freezes"].append((start, until))
                    freeze_log.append((dep_id, start, until, day, token, got))
            if rng.random() < 0.05:
                dep_id = rng.choice(ids)
                other = f"team-token-{(int(model.deps[dep_id]['team_id'][4:]) + 1) % 20:02d}"
                status, _ = cl.call("POST /freezes", "POST", "/freezes", other,
                                    {"deployment_id": dep_id, "from": day, "until": day,
                                     "day": day})
                check("another team's freeze", status, 404)
            for i in adv_schedule[day]:
                a = make_advisory(i, day)
                status, got = feed("/advisories", a)
                check(f"advisory {a['advisory_id']}", status, 201)
                model.publish(a, day)
                exploitable.append(a["advisory_id"])
                want = dict(a, published_day=day, exploited_day=None, amended_day=None,
                            withdrawn_day=None)
                want.pop("day")
                check("advisory body", got and got.get("advisory"), want)
            if exploitable and rng.random() < 0.35:
                aid = exploitable.pop(rng.randrange(len(exploitable)))
                body = {"day": day}
                if rng.random() < 0.35:
                    body["since"] = rng.randint(model.adv[aid]["published_day"], day)
                status, got = cl.call("POST /advisories/{id}/exploited", "POST",
                                      f"/advisories/{aid}/exploited", FEED, body)
                check("exploited", status, 200)
                if status == 200:
                    model.exploit(aid, day, body.get("since"))
                    check("exploited answer", got["advisory"], model.record(aid))
                    flagged.append(aid)
            if rng.random() < 0.1 and exploitable:
                # refused flags change nothing: since after the day, and before publication
                aid = rng.choice(exploitable)
                for since, code, want in ((day + 1, "validation_failed", 422),
                                          (-1, "validation_failed", 422),
                                          (model.adv[aid]["published_day"] - 1,
                                           "before_publication", 409)):
                    if since < 0 and want == 409:
                        continue
                    status, got = cl.call("POST /advisories/{id}/exploited (refused)", "POST",
                                          f"/advisories/{aid}/exploited", FEED,
                                          {"day": day, "since": since})
                    check(f"flag with since {since}", (status, got and got["error"]["code"]),
                          (want, code))
            if flagged and rng.random() < 0.1:
                aid = rng.choice(flagged)
                if not model.adv[aid].get("gone"):
                    status, got = cl.call("POST /advisories/{id}/exploited (refused)", "POST",
                                          f"/advisories/{aid}/exploited", FEED, {"day": day})
                    check("a second flag", (status, got and got["error"]["code"]),
                          (409, "already_exploited"))
            # amendments: ranges, severity or both
            for _ in range(rng.choice([0, 0, 1, 1, 2, 3])):
                live = model.live()
                if not live:
                    break
                aid = rng.choice(live)
                a = model.adv[aid]
                body, roll = {"day": day}, rng.random()
                if roll < 0.35 or roll > 0.8:
                    body["severity"] = rng.randint(0, 100)
                if roll >= 0.35:
                    body["ranges"] = make_ranges((a["ecosystem"], a["package"]))
                status, got = cl.call("POST /advisories/{id}/amendments", "POST",
                                      f"/advisories/{aid}/amendments", FEED, body)
                check(f"amendment of {aid}", status, 200)
                if status == 200:
                    model.amend(aid, day, body.get("ranges"), body.get("severity"))
                    check("amendment answer", got["advisory"], model.record(aid))
            if rng.random() < 0.15:
                live = model.live()
                if live:
                    aid = rng.choice(live)
                    status, got = cl.call("POST /advisories/{id}/withdrawal", "POST",
                                          f"/advisories/{aid}/withdrawal", FEED, {"day": day})
                    check(f"withdrawal of {aid}", status, 200)
                    if status == 200:
                        model.withdraw(aid, day)
                        check("withdrawal answer", got["advisory"], model.record(aid))
                        if aid in exploitable:
                            exploitable.remove(aid)
                        withdrawn.append(aid)
            if withdrawn and rng.random() < 0.3:
                aid = rng.choice(withdrawn)
                for path, body in ((f"/advisories/{aid}/amendments",
                                    {"day": day, "severity": 50}),
                                   (f"/advisories/{aid}/withdrawal", {"day": day}),
                                   (f"/advisories/{aid}/exploited", {"day": day})):
                    status, got = cl.call("POST (a withdrawn advisory)", "POST", path, FEED, body)
                    check(f"{path} of a withdrawn advisory", (status, got and got["error"]["code"]),
                          (409, "withdrawn"))
            if rng.random() < 0.3:
                dep_id = rng.choice(ids)
                change = {"day": day, "criticality": rng.randint(1, 5)}
                if rng.random() < 0.5:
                    change["windows"] = sorted(rng.sample(range(7), rng.randint(1, 4)))
                status, got = cl.call("POST /deployments/{id}/changes", "POST",
                                      f"/deployments/{dep_id}/changes", OPS, change)
                check("change", status, 200)
                model.change(dep_id, day, change["criticality"], change.get("windows"))
            # teams deploying on their own; a yanked release may still be what they report
            for dep_id in rng.sample(ids, 3):
                running = dict(model.deps[dep_id]["running"])
                p = rng.choice(sorted(running))
                running[p] = rng.choice(model.released[p])
                scan(cl, model, dep_id, running, day, rng)
            # scans that arrive late: up to 14 days behind the highest day, about one in twelve
            for _ in range(rng.randint(2, 8)):
                if day == 0:
                    break
                dep_id = rng.choice(ids)
                then = day - rng.randint(1, min(14, day))
                before = [s_ for s_ in model.scans[dep_id] if s_[0] <= then]
                running = dict(before[-1][2] if before else model.deps[dep_id]["running"])
                for p in rng.sample(sorted(running), 2):
                    running[p] = rng.choice(model.released[p])
                scan(cl, model, dep_id, running, then, rng)
                late_scans += 1
            if day > 14 and rng.random() < 0.15:
                # more than 14 days behind: refused, and nothing changes
                dep_id = rng.choice(ids)
                status, got = cl.call("POST /deployments/{id}/scans (stale)", "POST",
                                      f"/deployments/{dep_id}/scans", SCANNER,
                                      {"day": day - 15, "packages": [
                                          entry(e, p_, v) for (e, p_), v
                                          in sorted(model.deps[dep_id]["running"].items())]})
                check("a scan 15 days behind", (status, got and got["error"]["code"]),
                      (409, "stale_time"))
            # acceptances of exposures that have been open a while
            if model.open and rng.random() < 0.7:
                keys = sorted(model.open)
                today = 0
                for dep_id, aid in rng.sample(keys, min(len(keys), 40)):
                    if today == 3:
                        break
                    opened_ = model.open[(dep_id, aid)][0]
                    if model.adv[aid]["severity"] >= 40 or day - opened_ < 7 or rng.random() > 0.4:
                        continue
                    team_ = model.deps[dep_id]["team_id"]
                    token = OPS if rng.random() < 0.4 else f"team-token-{team_[4:]}"
                    until = day + rng.randint(0, 40)
                    status, got = cl.call("POST /acceptances", "POST", "/acceptances", token,
                                          {"deployment_id": dep_id, "advisory_id": aid,
                                           "until": until, "day": day})
                    check("acceptance", status, 201)
                    if status == 201:
                        model.accept(dep_id, aid, day, until)
                        check("acceptance answer", got, {"acceptance": {
                            "deployment_id": dep_id, "advisory_id": aid, "from": day,
                            "until": until}})
                        accepted_n += 1
                        today += 1
            if rng.random() < 0.15:
                dep_id = rng.choice(ids)
                team_ = model.deps[dep_id]["team_id"]
                held = {k[1] for k in model.open if k[0] == dep_id}
                free = [a_ for a_ in model.adv if a_ not in held]
                tries = [(OPS, dep_id, "ADV-no-such", day, 409, "not_exposed"),
                         (OPS, dep_id, rng.choice(free), day, 409, "not_exposed"),
                         (OPS, "dep-no-such", rng.choice(free), day, 404, "not_found"),
                         (f"team-token-{(int(team_[4:]) + 1) % 20:02d}", dep_id,
                          rng.choice(free), day, 404, "not_found"),
                         (OPS, dep_id, rng.choice(free), day - 1, 422, "validation_failed")]
                for token, d_, a_, until, want, code in tries:
                    status, got = cl.call("POST /acceptances (refused)", "POST", "/acceptances",
                                          token, {"deployment_id": d_, "advisory_id": a_,
                                                  "until": until, "day": day})
                    check(f"refused acceptance {d_} {a_}",
                          (status, got and got["error"]["code"]), (want, code))
            # the plan
            slots = rng.choice([0, 1, 5, 20, 20, 40, 40, 100, 1000])
            status, got = cl.call("POST /plans", "POST", "/plans", OPS,
                                  {"day": day, "slots": slots})
            check(f"plan day {day} status", status, 201)
            if status == 201:
                plans_made += 1
                plan = got["plan"]
                check("plan header", (plan["day"], plan["slots"]), (day, slots))
                whole = day % 45 == 44 or day == args.days - 1
                problems = model.plan_problems(day, slots, plan["upgrades"], rng,
                                               None if whole else RULE_4_SAMPLE)
                if problems:
                    fail(f"plan of day {day} (slots {slots}): {problems[:3]}")
                # the teams carry the upgrades out; the scanner reports each deployment
                by_dep = {}
                for u in plan["upgrades"]:
                    if rng.random() < 0.1:
                        failed_upgrades += 1            # the team fails to carry this one out
                        continue
                    by_dep.setdefault(u["deployment_id"], {})[(u.get("ecosystem"), u["package"])] \
                        = u["version"]
                for dep_id, ups in by_dep.items():
                    if dep_id in model.deps and all(k[0] in ECOSYSTEMS for k in ups):
                        running = {**model.deps[dep_id]["running"], **ups}
                        scan(cl, model, dep_id, running, day, rng)
            if day % 7 == 6 or day == args.days - 1:
                model.freeze_day(day, watch + rng.sample(ids, 3))
            if day % 20 == 19 or day == args.days - 1:
                verify_state(cl, model, f"day {day}", deep=day % 60 == 59 or day == args.days - 1)
                before = sorted(d for d in model.ends if d < day)
                verify_past(cl, model, rng.sample(before, min(2, len(before))), f"day {day}",
                            deep=False)
                if day >= 20:
                    as_of = rng.randint(max(0, day - 20), day - 1)
                    record_known(cl, model, as_of, rng.randint(as_of, day - 1), f"day {day}")
                    verify_kept(cl, model, f"day {day}", limit=3)
                print(f"day {day}: {len(model.open)} open exposures, "
                      f"risk {model.summary()['risk']}, {len(model.ends)} days kept", flush=True)

        # --- reads at full size
        for dep_id in rng.sample(ids, 30):
            status, got = cl.call("GET /deployments/{id}", "GET", f"/deployments/{dep_id}", OPS)
            d = model.deps[dep_id]
            want = {"deployment_id": dep_id, "team_id": d["team_id"],
                    "criticality": d["criticality"], "windows": d["windows"],
                    "packages": model.deployment_packages(dep_id),
                    "last_scan_day": model.deps[dep_id]["last_scan"]}
            check(f"deployment {dep_id}", got and got["deployment"], want)
        for dep_id in rng.sample(ids, 20):
            team = model.deps[dep_id]["team_id"]
            token = f"team-token-{team[4:]}"
            mine = all_exposures(cl, token)
            check(f"team {team} exposures", mine,
                  [r for r in model.rows() if model.deps[r["deployment_id"]]["team_id"] == team])
        for aid in rng.sample(sorted(model.adv), 20):
            cl.call("GET /advisories/{id}", "GET", f"/advisories/{aid}", OPS)

        # --- 50 concurrent requests
        day = args.days
        model.day = day
        base_summary = model.summary()
        base_rows = model.rows()
        first_id = ids[0]

        def read_one(i):
            kind = i % 5
            if kind == 0:
                return ("sum", cl.call("GET /summary", "GET", "/summary", OPS))
            if kind == 1:
                return ("exp", cl.call("GET /exposures", "GET", "/exposures", OPS,
                                       params={"limit": 100}))
            if kind == 2:
                return ("dep", cl.call("GET /deployments/{id}", "GET", f"/deployments/{ids[i]}",
                                       OPS))
            if kind == 3:
                return ("adv", cl.call("GET /advisories/{id}", "GET", "/advisories/ADV-0005",
                                       OPS))
            return ("one", cl.call("GET /exposures", "GET", "/exposures", OPS,
                                   params={"deployment_id": first_id}))

        # the day must be raised first so the concurrent writes share one day
        status, _ = feed("/releases", {"package": "conc-0", "version": "1.0.0", "day": day})
        check("raise day", status, 201)
        model.release(("plain", "conc-0"), "1.0.0")
        with ThreadPoolExecutor(max_workers=50) as pool:
            for _ in range(4):
                results = list(pool.map(read_one, range(50)))
                for kind, (status, body) in results:
                    if status != 200:
                        fail(f"concurrent read {kind} answered {status}")
                        continue
                    if kind == "sum":
                        check("concurrent summary", body, dict(base_summary, day=day))
                    elif kind == "exp":
                        check("concurrent exposures", body["exposures"], base_rows[:100])
                    elif kind == "one":
                        check("concurrent exposures of one deployment", body["exposures"],
                              [r for r in base_rows if r["deployment_id"] == first_id][:100])

            # 50 identical requests with one key: one effect, one answer
            same_body = {"package": "conc-same", "version": "1.0.0", "day": day}
            key = "concurrent-same-key"
            answers = list(pool.map(lambda _: cl.call("POST /releases", "POST", "/releases",
                                                      FEED, same_body, key=key), range(50)))
            check("50 repeats of one key: one answer", len({json.dumps(a, sort_keys=True)
                                                           for a in answers}), 1)
            check("50 repeats of one key: status", answers[0][0], 201)
            check("the repeated release exists once",
                  cl.call("POST /releases", "POST", "/releases", FEED, same_body)[0], 409)
            model.release(("plain", "conc-same"), "1.0.0")

            # 50 distinct releases, in every ecosystem
            def conc_release(i, extra=None):
                eco = ECOSYSTEMS[i % 4]
                body = {"package": f"conc-{i + 1}", "day": day,
                        "version": "1.0.0" if eco in ("plain", "wren") else "1.0"}
                if eco != "plain":
                    body["ecosystem"] = eco
                return eco, body
            answers = list(pool.map(lambda i: cl.call("POST /releases", "POST", "/releases", FEED,
                                                      conc_release(i)[1]), range(50)))
            check("50 distinct releases", [a[0] for a in answers], [201] * 50)
            for i in range(50):
                eco, body = conc_release(i)
                model.release((eco, body["package"]), body["version"])
            again = list(pool.map(lambda i: cl.call("POST /releases", "POST", "/releases", FEED,
                                                    conc_release(i)[1]), range(50)))
            check("50 releases repeated with new keys", [a[0] for a in again], [409] * 50)

            # 50 identical yanks with one key: one yank; and 50 yanks of one release: one wins
            codes = [a[0] for a in pool.map(lambda _: cl.call("POST /yanks", "POST", "/yanks", FEED,
                                                              {"ecosystem": "heron",
                                                               "package": "conc-3",
                                                               "version": "1.0", "day": day}),
                                            range(50))]
            check("50 yanks of one release", sorted(codes), [200] + [409] * 49)
            model.yank(("heron", "conc-3"), "1.0")
            answers = list(pool.map(lambda _: cl.call("POST /yanks", "POST", "/yanks", FEED,
                                                      {"ecosystem": "crane", "package": "conc-4",
                                                       "version": "1.0", "day": day},
                                                      key="concurrent-yank-key"), range(50)))
            check("50 repeats of one yank key: one answer",
                  len({json.dumps(a, sort_keys=True) for a in answers}), 1)
            check("50 repeats of one yank key: status", answers[0][0], 200)
            model.yank(("crane", "conc-4"), "1.0")

            # 50 freezes of different deployments at once
            def one_freeze(i):
                return cl.call("POST /freezes", "POST", "/freezes", OPS,
                               {"deployment_id": ids[i], "from": day, "until": day + 1,
                                "day": day})
            check("50 concurrent freezes", [a[0] for a in pool.map(one_freeze, range(50))],
                  [201] * 50)
            for i in range(50):
                model.deps[ids[i]]["freezes"].append((day, day + 1))

            # 50 plans for one day: exactly one is made
            answers = list(pool.map(lambda _: cl.call("POST /plans", "POST", "/plans", OPS,
                                                      {"day": day, "slots": 30}), range(50)))
            codes = sorted(a[0] for a in answers)
            check("50 plans for one day", codes, [201] + [409] * 49)
            made = [a[1] for a in answers if a[0] == 201][0]["plan"]
            for problem in model.plan_problems(day, 30, made["upgrades"]):
                fail(f"concurrent plan: {problem}")
            plans_made += 1

            # 50 scans of different deployments at once
            rng_versions = {}
            for i in range(50):
                p = sorted(model.deps[ids[i]]["running"])[0]
                rng_versions[i] = rng.choice(model.released[p])

            def one_scan(i):
                dep_id = ids[i]
                running = dict(model.deps[dep_id]["running"])
                p = sorted(running)[0]
                running[p] = rng_versions[i]
                body = {"day": day, "packages": [entry(e, q, v) for (e, q), v
                                                 in sorted(running.items())]}
                return dep_id, running, cl.call("POST /deployments/{id}/scans", "POST",
                                                f"/deployments/{dep_id}/scans", SCANNER, body)
            outcomes = list(pool.map(one_scan, range(50)))
            check("50 concurrent scans", [o[2][0] for o in outcomes], [200] * 50)
            for dep_id, running, _ in outcomes:
                model.scan(dep_id, running, day)
        verify_state(cl, model, "after the concurrent requests")
        stored = sorted(model.ends)
        verify_past(cl, model, stored, "after the concurrent requests", deep=False)
        status, got = cl.call("GET /summary?as_of", "GET", "/summary", OPS,
                              params={"as_of": args.days})
        check("as_of the highest day is now", got, model.summary())
        check("as_of the highest day lists now", all_exposures(cl, as_of=args.days),
              model.rows())
        refused_as_of(cl, args.days)
        refused_known(cl, args.days)
        verify_kept(cl, model, "after the concurrent requests", limit=8)

        # --- the export/import round trip at full size
        status, doc = cl.call("GET /_test/export", "GET", "/_test/export")
        check("export status", status, 200)
        size = len(json.dumps(doc))
        status, _ = cl.call("POST /_test/import", "POST", "/_test/import", body=doc)
        check("import status", status, 204)
        verify_state(cl, model, "after export and import")
        verify_past(cl, model, stored[::3] + stored[-2:], "after export and import")
        verify_kept(cl, model, "after export and import")

        # --- kill without a shutdown, time the start
        before = (cl.call("GET /summary", "GET", "/summary", OPS)[1], all_exposures(cl))
        deps_before = [cl.call("GET /deployments/{id}", "GET", f"/deployments/{d}", OPS)[1]
                       for d in ids[:40]]
        svc.kill()
        if svc.own:
            startup["after kill"] = svc.start()
            cl = Client(svc.url)
            cl.tick = model.tick
            after = (cl.call("GET /summary", "GET", "/summary", OPS)[1], all_exposures(cl))
            check("state after the kill", after, before)
            verify_past(cl, model, stored[1::3] + stored[-2:], "after the kill")
            verify_kept(cl, model, "after the kill")
            check("deployments after the kill",
                  [cl.call("GET /deployments/{id}", "GET", f"/deployments/{d}", OPS)[1]
                   for d in ids[:40]], deps_before)
            sample = {"package": "conc-same", "version": "1.0.0", "day": day}
            status, body = cl.call("POST /releases", "POST", "/releases", FEED, sample,
                                   key="concurrent-same-key")
            check("a stored key after the kill", status, 201)
            status, body = cl.call("POST /yanks", "POST", "/yanks", FEED,
                                   {"ecosystem": "crane", "package": "conc-4", "version": "1.0",
                                    "day": day}, key="concurrent-yank-key")
            check("a stored yank key after the kill", status, 200)
            for p, v, yday, first, sent in yank_log[:30]:
                status, body = cl.call("POST /yanks", "POST", "/yanks", FEED, sent,
                                       key=f"yank-{yday}-{v}")
                check("an earlier yank key after the kill", (status, body), (200, first))
            # the yanks and freezes still steer the next plan
            status, got = cl.call("POST /plans", "POST", "/plans", OPS,
                                  {"day": day + 1, "slots": 1000})
            check("a plan after the kill", status, 201)
            if status == 201:
                problems = model.plan_problems(day + 1, 1000, got["plan"]["upgrades"])
                if problems:
                    fail(f"plan after the kill: {problems[:3]}")
        print(f"late scans sent: {late_scans}; upgrades the teams failed to carry out: "
              f"{failed_upgrades}; acceptances: {accepted_n}; withdrawn advisories: "
              f"{len(withdrawn)}; flagged: {len(flagged)}; reads kept: {len(model.kept)}")
        report(startup, plans_made, size)
    finally:
        svc.close()
    return 1 if failures else 0


def entry_release(pkg, version, day, rng=None):
    body = {"package": pkg[1], "version": version, "day": day}
    if pkg[0] != "plain" or (rng is not None and rng.random() < 0.2):
        body["ecosystem"] = pkg[0]
    return body


def report(startup, plans, export_bytes):
    print()
    print(f"{'endpoint':36} {'calls':>6} {'mean ms':>8} {'p95 ms':>8} {'max ms':>8}  verdict")
    worst = 0.0
    for label in sorted(timings):
        xs = sorted(timings[label])
        p95 = xs[min(len(xs) - 1, int(len(xs) * 0.95))]
        mx = xs[-1]
        limit = RESET_LIMIT if "/_test/" in label else AS_OF_LIMIT if "as_of" in label else LIMIT
        worst = max(worst, mx / limit)
        verdict = "FAIL" if mx > limit else ("slow" if mx > (WARN if limit == LIMIT else
                                                             limit / 2) else "ok")
        if verdict == "FAIL":
            fail(f"{label}: slowest answer {mx:.2f} s against a {limit:.0f} s limit")
        print(f"{label:36} {len(xs):>6} {statistics.mean(xs) * 1000:>8.1f} {p95 * 1000:>8.1f} "
              f"{mx * 1000:>8.1f}  {verdict}")
    print()
    for name, took in startup.items():
        verdict = "ok" if took < START_LIMIT else "FAIL"
        if verdict == "FAIL":
            fail(f"start {name}: {took:.1f} s")
        print(f"start to first healthy ({name}): {took:.2f} s of {START_LIMIT:.0f} s  {verdict}")
    print(f"plans made: {plans}; export document: {export_bytes / 1e6:.2f} MB")
    print(f"slowest answer is {worst * 100:.0f}% of its limit")
    print("RESULT:", "FAIL (%d)" % len(failures) if failures else "ok")


if __name__ == "__main__":
    sys.exit(main())
