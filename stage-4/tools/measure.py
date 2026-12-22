"""Measure the planner the way the Exposure score does (participant guide, "The Exposure score").

For each seed a quarter of the stage's simulator (`world_4.make_quarter`) is played twice against
the service: once with the starting policy (EXPOSURE_PLANNER=start) and once with the planner
under test (variable unset). The quarter's loss is the §11 loss the simulator keeps; the score of a
quarter is `held.quarter_score(loss, start_loss)`. Quarters are audited with `world_4.audit` (every
day's reads of the past and of what was known, `--audit all`; `--audit sparse` reads a few days).

Two ways to reach the service:
  --mode http    starts `python -m app` twice (ports from --port, one per policy, separate
                 DATA_DIRs) and plays the quarters over HTTP: the real thing, slower.
  --mode inproc  (default) plays the quarters straight against `app.model.Fleet`: same
                 simulator, same planner, same model, no HTTP; used for tuning.

Seed sets: TUNING seeds may be looked at while changing the planner; HELDOUT seeds, which are
disjoint and include other quarter sizes, decide whether a change is kept.

Usage (from stage-4/, kickoff checkout in EXPOSURE_KICKOFF or --kickoff):
    python tools/measure.py                       # tuning + held-out, in process
    python tools/measure.py --set heldout --mode http --port 8301
    python tools/measure.py --seeds 5,6 --size largest --profile shared
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent                                   # stage-4/
DEFAULT_KICKOFF = "D:/03_Development_Projects/band-work/run2/kickoff"
CACHE = HERE / ".start_losses.json"                  # the starting policy's loss never changes

SIZES = {                                            # make_quarter keyword arguments
    "default": {},                                   # 200 deployments, 60 packages, 90 days
    "small": {"deployments": 60, "teams": 4, "packages": 30, "advisories": 150, "days": 60},
    "wide": {"deployments": 300, "teams": 20, "packages": 100, "advisories": 600, "days": 90},
    "largest": {"deployments": 300, "teams": 20, "packages": 100, "advisories": 600,
                "days": 180},
}
WAVE_PACKAGES, WAVE_ADVISORIES = 15, 5               # what the bundle profiles add (5 waves)
# (seed, size, profile): the profiles of stage 4 are standard, shared, staggered and interrupted
TUNING = [(1, "default", "standard"), (2, "default", "shared"), (3, "small", "staggered"),
          (4, "default", "interrupted"), (5, "small", "interrupted"), (6, "wide", "staggered")]
HELDOUT = [(101, "default", "standard"), (102, "default", "shared"),
           (103, "small", "staggered"), (104, "default", "interrupted"),
           (105, "wide", "standard"), (106, "largest", "shared"),
           (107, "small", "interrupted"), (108, "default", "staggered")]
# the largest quarter of each profile, from seeds nobody tunes on
LARGEST = [(201, "largest", "standard"), (202, "largest", "shared"),
           (203, "largest", "staggered"), (204, "largest", "interrupted")]
PROFILES = ("standard", "shared", "staggered", "interrupted")


def sizes(size: str, profile: str) -> dict:
    """make_quarter's sizes: a bundle profile keeps the data volume of spec section 2 by having
    fewer ordinary packages and advisories (each wave adds three packages and an advisory)."""
    found = dict(SIZES[size])
    if profile != "standard" and size in ("wide", "largest"):
        found["packages"] -= WAVE_PACKAGES
        found["advisories"] -= WAVE_ADVISORIES
    return found


def load_world(kickoff: str):
    """Import the simulator and the score helper from the kickoff checkout."""
    sys.path.insert(0, str(pathlib.Path(kickoff) / "challenges" / "exposure" / "test"))
    sys.path.insert(0, str(ROOT))
    import held                                       # pylint: disable=import-error,import-outside-toplevel
    import world_4                                    # pylint: disable=import-error,import-outside-toplevel
    return world_4, held


# --- a service in process -------------------------------------------------------------------

class InProcess:
    """`world_4`'s service interface answered by `app.model.Fleet` directly (no HTTP, no
    authentication, no retries)."""

    def __init__(self, world_4):
        self.world = world_4
        self.fleet = None
        self.calls, self.slowest = 0, 0.0

    def reset(self, body: dict) -> None:
        from app.model import Fleet                  # pylint: disable=import-outside-toplevel
        self.fleet = Fleet(body)

    def get(self, path: str, token: str, **params) -> dict:
        del token
        parts = path.strip("/").split("/")
        started = time.monotonic()
        as_of = int(params["as_of"]) if params.get("as_of") is not None else None
        known = int(params["known"]) if params.get("known") is not None else None
        if parts == ["exposures"]:
            after = params.get("after")
            out = self.fleet.exposures(
                ecosystem=params.get("ecosystem") or None,
                limit=int(params.get("limit", 100)),
                after=tuple(after.split("/")) if after else None, as_of=as_of, known=known)
        elif parts == ["summary"]:
            out = self.fleet.summary(as_of=as_of, known=known)
        elif parts[0] == "deployments":
            out = self.fleet.deployment(parts[1], as_of=as_of)
        elif parts[0] == "advisories":
            out = self.fleet.advisory(parts[1])
        else:
            raise self.world.WorldError(f"GET {path} is not served in process")
        self.slowest = max(self.slowest, time.monotonic() - started)
        self.calls += 1
        return out

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:
        del token, key
        from app.errors import ApiError              # pylint: disable=import-outside-toplevel
        parts, fleet = path.strip("/").split("/"), self.fleet
        started = time.monotonic()
        try:
            if parts == ["releases"]:
                out, status = fleet.release(body.get("ecosystem", "plain"), body["package"],
                                            body["version"], body["day"],
                                            requires=body.get("requires")), 201
            elif parts == ["advisories"]:
                out, status = fleet.publish({**body, "ecosystem": body.get("ecosystem", "plain")}), 201
            elif parts == ["yanks"]:
                out, status = fleet.yank(body.get("ecosystem", "plain"), body["package"],
                                         body["version"], body["day"]), 200
            elif parts == ["freezes"]:
                out, status = fleet.freeze(body["deployment_id"], body["from"], body["until"],
                                           body["day"]), 201
            elif parts[0] == "advisories" and parts[2] == "exploited":
                out, status = fleet.exploited(parts[1], body["day"], body.get("since")), 200
            elif parts[0] == "advisories" and parts[2] == "amendments":
                out, status = fleet.amend(parts[1], body["day"], body.get("ranges"),
                                          body.get("severity")), 200
            elif parts[0] == "advisories" and parts[2] == "withdrawal":
                out, status = fleet.withdraw(parts[1], body["day"]), 200
            elif parts == ["acceptances"]:
                out, status = fleet.accept(body["deployment_id"], body["advisory_id"],
                                           body["until"], body["day"]), 201
                if "acceptance" not in out:
                    out = {"acceptance": out}
            elif parts[0] == "deployments" and parts[2] == "scans":
                packages = [{"ecosystem": "plain", **p} for p in body["packages"]]
                out, status = fleet.scan(parts[1], body["day"], packages), 200
            elif parts[0] == "deployments" and parts[2] == "changes":
                out, status = fleet.change(parts[1], body["day"], body.get("criticality"),
                                           body.get("windows")), 200
            elif parts == ["tokens"]:
                out, status = fleet.give_token(body["token"], body["day"], body.get("role"),
                                               body.get("team_id")), 200
            elif parts == ["plans"]:
                out, status = fleet.plan(body["day"], body["slots"]), 201
            else:
                raise self.world.WorldError(f"POST {path} is not served in process")
            if status == 200 and parts[0] == "advisories" and "advisory" not in out:
                out = {"advisory": out}
        except ApiError as error:
            out, status = {"error": {"code": error.code, "message": error.message}}, error.status
        self.slowest = max(self.slowest, time.monotonic() - started)
        self.calls += 1
        return status, out

    def close(self) -> None:
        """Nothing to close."""


# --- a service over HTTP -----------------------------------------------------------------------

class Served:
    """`python -m app` started on `port` with its own DATA_DIR and planner policy."""

    def __init__(self, port: int, policy: str):
        self.port = port
        self.data = tempfile.TemporaryDirectory(prefix="exposure-measure-", ignore_cleanup_errors=True)
        env = {**os.environ, "PORT": str(port), "DATA_DIR": self.data.name}
        env.pop("EXPOSURE_PLANNER", None)
        if policy == "start":
            env["EXPOSURE_PLANNER"] = "start"
        self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=ROOT, env=env)
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1):
                    return
            except OSError:
                time.sleep(0.3)
        self.stop()
        raise RuntimeError(f"service on port {port} never became healthy")

    def stop(self) -> None:
        """Stop the process this object started and remove its data."""
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.data.cleanup()


# --- playing a quarter ------------------------------------------------------------------------

def play(world_4, service, quarter: dict) -> dict:
    """One quarter played to its end and audited; the loss and the slowest call."""
    played = world_4.World(quarter, service, 4)
    played.play()
    world_4.audit(played, days=None if os.environ.get("MEASURE_AUDIT") == "sparse" else "all")
    return {"loss": played.result.loss, "slowest": round(service.slowest, 3)}


def run_quarter(world_4, mode: str, port: int, seed: int, size: str, profile: str,
                policy: str) -> dict:
    """Play the quarter of `seed` at `size` and `profile` under `policy` ("start" or "best")."""
    quarter = world_4.make_quarter(seed, profile=profile, **sizes(size, profile))
    if mode == "inproc":
        old = os.environ.pop("EXPOSURE_PLANNER", None)
        if policy == "start":
            os.environ["EXPOSURE_PLANNER"] = "start"
        try:
            return play(world_4, InProcess(world_4), quarter)
        finally:
            os.environ.pop("EXPOSURE_PLANNER", None)
            if old is not None:
                os.environ["EXPOSURE_PLANNER"] = old
    served = Served(port, policy)
    try:
        http = world_4.Http(f"http://127.0.0.1:{port}")
        try:
            return play(world_4, http, quarter)
        finally:
            http.close()
    finally:
        served.stop()


_WORLD = None


def _init(kickoff: str, params: list[str]) -> None:
    """Worker start: load the simulator and set the planner's tunables."""
    global _WORLD                                    # pylint: disable=global-statement
    _WORLD, _ = load_world(kickoff)
    from app import planner                          # pylint: disable=import-outside-toplevel
    for item in params:
        name, value = item.split("=", 1)
        if not hasattr(planner, name):
            raise SystemExit(f"app.planner has no tunable {name}")
        setattr(planner, name, type(getattr(planner, name))(float(value)))


def _job(task: tuple) -> dict:
    """One quarter under one policy; a rule break or misreport is returned, not raised."""
    mode, port, seed, size, profile, policy = task
    try:
        return run_quarter(_WORLD, mode, port, seed, size, profile, policy)
    except Exception as error:                       # pylint: disable=broad-exception-caught
        return {"loss": None, "broke": f"{type(error).__name__}: {error}"[:300]}


def measure(args) -> int:
    """Print start_loss, loss and score per seed and the mean of each seed set."""
    import concurrent.futures                        # pylint: disable=import-outside-toplevel
    _, held = load_world(args.kickoff)
    cache = json.loads(CACHE.read_text()) if CACHE.is_file() else {}
    sets = {"tuning": TUNING, "heldout": HELDOUT, "largest": LARGEST}
    if args.seeds:
        sets = {"seeds": [(int(s), args.size, args.profile) for s in args.seeds.split(",")]}
    elif args.set != "both":
        sets = {args.set: sets[args.set]}
    else:
        sets = {k: v for k, v in sets.items() if k != "largest"}
    status = 0
    # one worker's `--port` pair would collide in http mode: workers use consecutive pairs
    with concurrent.futures.ProcessPoolExecutor(
            max_workers=args.jobs, initializer=_init,
            initargs=(args.kickoff, args.param)) as pool:
        for name, rows in sets.items():
            print(f"== {name} ({args.mode})")
            started = time.time()
            need = [(args.mode, args.port + 2 * i, seed, size, profile, "start")
                    for i, (seed, size, profile) in enumerate(rows)
                    if f"{seed}/{size}/{profile}" not in cache or args.refresh]
            for task, got in zip(need, pool.map(_job, need)):
                if got["loss"] is None:
                    raise SystemExit(f"the starting policy broke on {task[2:5]}: {got['broke']}")
                cache[f"{task[2]}/{task[3]}/{task[4]}"] = got["loss"]
            CACHE.write_text(json.dumps(cache, indent=1))
            tasks = [(args.mode, args.port + 2 * i + 1, seed, size, profile, "best")
                     for i, (seed, size, profile) in enumerate(rows)]
            scores = []
            for (seed, size, profile), got in zip(rows, pool.map(_job, tasks)):
                start_loss = cache[f"{seed}/{size}/{profile}"]
                if got["loss"] is None:
                    score, status, note = 0.0, 1, f"BROKE {got['broke']}"
                else:
                    score = held.quarter_score(got["loss"], start_loss)
                    note = f"slowest call {got['slowest']} s"
                scores.append(score)
                print(f"seed {seed:>4} {size:<8} {profile:<9} start_loss {start_loss:>12} loss "
                      f"{got['loss']!s:>12} score {score:>5}  {note}", flush=True)
            print(f"-- {name} mean score {sum(scores) / len(scores):.2f} "
                  f"({time.time() - started:.0f} s)", flush=True)
    return status


def main() -> int:
    """Command line."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--mode", choices=("inproc", "http"), default="inproc")
    parser.add_argument("--set", choices=("tuning", "heldout", "both", "largest"), default="both")
    parser.add_argument("--audit", choices=("all", "sparse"), default="all",
                        help="reads of the past: every day, or a few")
    parser.add_argument("--seeds", help="comma-separated seeds to play instead of a set")
    parser.add_argument("--size", choices=sorted(SIZES), default="default")
    parser.add_argument("--profile", choices=PROFILES,
                        default="standard", help="the stage-4 profile of --seeds")
    parser.add_argument("--port", type=int, default=8301,
                        help="start policy's port; the planner under test uses port + 1")
    parser.add_argument("--kickoff", default=os.environ.get("EXPOSURE_KICKOFF", DEFAULT_KICKOFF))
    parser.add_argument("--param", action="append", default=[], metavar="NAME=VALUE",
                        help="set a tunable of app.planner for this run (in process only)")
    parser.add_argument("--jobs", type=int, default=4, help="quarters played at once")
    parser.add_argument("--refresh", action="store_true", help="replay the start policy too")
    args = parser.parse_args()
    os.environ["MEASURE_AUDIT"] = args.audit
    return measure(args)


if __name__ == "__main__":
    sys.exit(main())
