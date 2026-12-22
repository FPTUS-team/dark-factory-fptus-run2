"""Profile POST /plans at the largest volume the spec allows (the world of tools/stress.py).

    python tools/profile_plans.py [--days 4,20,48,80] [--slots 40,1000] [--seed 1] [--top 15]
                                  [--cache DIR] [--rebuild]

First run: replays tools/stress.py's whole world (seed 1: 300 deployments x 30 packages, 3,000
releases with about half requiring others, 600 advisories, yanks, freezes, scans and a plan every
day) against the service *in this process* (no HTTP), and keeps the journal as it stood just
before the plan of each wanted day in --cache (default: a folder in the temp directory). Then,
and on every later run straight from the cache, it loads each journal into a fresh Service and
calls `planner.plan(fleet, day, slots)` once per (day, slots) under cProfile, as the server does,
and prints for each case the wall time, the search nodes of the exhaustive fill (rule 4) and
whether its budget ran out, the top functions by cumulative time and the self time per file.
Nothing here changes the planner or the model; `EXPOSURE_PLANNER` is honoured as in the server.
"""
from __future__ import annotations

import argparse
import cProfile
import json
import os
import pathlib
import pstats
import shutil
import sys
import tempfile
import time
from urllib.parse import urlencode

STAGE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(STAGE))
sys.path.insert(0, str(STAGE / "tools"))

from app import planner                 # noqa: E402
from app.server import Service          # noqa: E402

OPS = "ops-token"


class Enough(Exception):
    """Raised inside the replay once the last wanted day has been kept."""


def build_cache(cache: pathlib.Path, days: list[int], seed: int) -> dict:
    """Replay the stress world in-process and keep the journal before each wanted day's plan."""
    import stress                       # tools/stress.py; its main() is the generator

    work = tempfile.mkdtemp(prefix="exposure-profile-")
    service = Service(work)
    cache.mkdir(parents=True, exist_ok=True)
    real_slots: dict[int, int] = {}

    class Stand:                        # replaces stress.Service: nothing to start
        url = "in-process"
        dir = work

        def __init__(self, *_):
            pass

        def start(self):
            return 0.0

        def kill(self):
            pass

        def close(self):
            pass

    class Local:                        # replaces stress.Client: calls the service directly
        def __init__(self, _url):
            pass

        def call(self, label, method, path, token=None, body=None, key=None, params=None,
                 raw=None):
            if path == "/plans" and body["day"] in days and body["day"] not in real_slots:
                real_slots[body["day"]] = body["slots"]
                shutil.copyfile(os.path.join(work, "journal.jsonl"),
                                cache / f"day-{body['day']}.jsonl")
            if path == "/plans" and body["day"] > max(days):
                raise Enough
            headers = {}
            if token:
                headers["authorization"] = f"Bearer {token}"
            if method == "POST" and key is None and not path.startswith("/_test"):
                key = f"k{time.perf_counter_ns()}"
            if key:
                headers["idempotency-key"] = key
            content = raw if raw is not None else (json.dumps(body).encode()
                                                   if body is not None else b"")
            target = path + ("?" + urlencode(params) if params else "")
            status, out = service.handle(method, target, headers, content)
            try:
                return status, json.loads(out) if out else None
            except ValueError:
                return status, None

    stress.Service, stress.Client = Stand, Local
    sys.argv = ["stress", "--seed", str(seed)]
    began = time.time()
    try:
        stress.main()
    except Enough:
        pass
    meta = {"seed": seed, "days": days, "real_slots": real_slots,
            "replay_seconds": round(time.time() - began, 1)}
    (cache / "meta.json").write_text(json.dumps(meta))
    shutil.rmtree(work, ignore_errors=True)
    return meta


SEEN = {"calls": 0, "budgets": []}


def watch_fill():
    """Wrap the planner's search once, so each plan reports its node budget and call count."""
    seen = SEEN
    original = planner._View.solutions

    def solutions(self, *args, **kwargs):
        seen["calls"] += 1
        nodes = kwargs.get("nodes")
        if isinstance(nodes, list) and not any(nodes is b for b in seen["budgets"]):
            seen["budgets"].append(nodes)
        return original(self, *args, **kwargs)

    planner._View.solutions = solutions


def short(path: str) -> str:
    name = os.path.basename(path)
    if path.startswith(str(STAGE)):
        return name
    return "stdlib/other" if name.endswith(".py") or path.startswith("~") else name


def by_file(stats: pstats.Stats) -> dict:
    out: dict[str, float] = {}
    for (path, _line, _name), (_cc, _nc, tottime, _ct, _callers) in stats.stats.items():
        out[short(path)] = out.get(short(path), 0.0) + tottime
    return out


def profile_case(cache: pathlib.Path, day: int, slots: int, top: int) -> None:
    work = tempfile.mkdtemp(prefix="exposure-profile-")
    shutil.copyfile(cache / f"day-{day}.jsonl", os.path.join(work, "journal.jsonl"))
    began = time.perf_counter()
    service = Service(work)
    loaded = time.perf_counter() - began
    fleet = service.fleet
    seen = SEEN
    try:
        began = time.perf_counter()
        plan = planner.plan(fleet, day, slots)
        plain = time.perf_counter() - began
        profile = cProfile.Profile()
        seen["calls"], seen["budgets"] = 0, []
        profile.enable()
        plan = planner.plan(fleet, day, slots)
        profile.disable()
    finally:
        shutil.rmtree(work, ignore_errors=True)
    left = [b[0] for b in seen["budgets"]]
    print(f"\n=== day {day}, slots {slots}: {len(plan)} upgrades, {len(fleet.open_exposures())} "
          f"open exposures; plain wall {plain * 1000:.0f} ms (journal replay {loaded:.2f} s)")
    print(f"    search calls {seen['calls']}; fill budget {planner.FILL_NODES} nodes: "
          f"{'RAN OUT' if left and min(left) <= 0 else 'not exhausted'}; "
          f"nodes used {[planner.FILL_NODES - n for n in left]}")
    stats = pstats.Stats(profile)
    total = stats.total_tt
    print(f"    under cProfile: {total * 1000:.0f} ms")
    print("    self time per file: " + ", ".join(
        f"{name} {t * 1000:.0f} ms" for name, t in sorted(by_file(stats).items(),
                                                           key=lambda kv: -kv[1])[:6]))
    print(f"    top {top} by cumulative time:")
    rows = sorted(stats.stats.items(), key=lambda kv: -kv[1][3])[:top]
    print(f"      {'cum ms':>8} {'self ms':>8} {'calls':>9}  function")
    for (path, line, name), (_cc, calls, tottime, cumtime, _callers) in rows:
        print(f"      {cumtime * 1000:8.0f} {tottime * 1000:8.0f} {calls:9d}  "
              f"{short(path)}:{line} {name}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", default="4,20,48,80")
    ap.add_argument("--slots", default="40,1000")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--cache", default=os.path.join(tempfile.gettempdir(),
                                                    "exposure-plan-profile"))
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    days = [int(d) for d in args.days.split(",")]
    slots = [int(s) for s in args.slots.split(",")]
    cache = pathlib.Path(args.cache)
    meta_file = cache / "meta.json"
    if args.rebuild or not meta_file.exists() or any(
            not (cache / f"day-{d}.jsonl").exists() for d in days):
        print("replaying the stress world in this process ...", flush=True)
        meta = build_cache(cache, days, args.seed)
        print(f"kept the journals of days {days} in {cache} "
              f"(replay {meta['replay_seconds']} s; the slots the stress run asked on those "
              f"days: {meta['real_slots']})")
    else:
        print(f"using the journals in {cache}: {meta_file.read_text()}")
    watch_fill()
    print(f"planner policy: {os.environ.get(planner.POLICY_ENV, 'best')}")
    for day in days:
        for count in slots:
            profile_case(cache, day, count, args.top)
    return 0


if __name__ == "__main__":
    sys.exit(main())
