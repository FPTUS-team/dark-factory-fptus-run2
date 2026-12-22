"""Stage-1 load test at the largest volume the spec allows.

20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories, 30 packages per
deployment, 180 days with a plan every day.  Drives a real `python -m app` over HTTP, keeps an
independent model of the fleet (exposures, summary, plan rules) and checks every answer
against it, records the slowest response per endpoint against the 1 s limit, fires 50
concurrent requests and checks every answer, then kills the service without a shutdown and
times its start to the first healthy response (limit 60 s).

    python tools/stress.py [--port 8204] [--days 180] [--seed 1] [--url http://host:port]

Without --url it starts the service itself (port 8204, temporary DATA_DIR).  Exit status 0
means every check held and every limit was kept.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import random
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
START_LIMIT = 60.0

timings: dict[str, list[float]] = {}
failures: list[str] = []
lock = threading.Lock()


def fail(message: str) -> None:
    with lock:
        failures.append(message)
    if len(failures) <= 40:
        print("FAIL:", message, flush=True)


def vk(v: str) -> tuple[int, int, int]:
    a, b, c = v.split(".")
    return int(a), int(b), int(c)


def inside(v: str, ranges: list[dict]) -> bool:
    x = vk(v)
    return any((r["introduced"] is None or x >= vk(r["introduced"])) and
               (r["fixed"] is None or x < vk(r["fixed"])) for r in ranges)


# ---------------------------------------------------------------------------- service
class Service:
    def __init__(self, port: int, url: str | None):
        self.port = port
        self.url = url or f"http://127.0.0.1:{port}"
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
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, None


# ------------------------------------------------------------------------------ model
class Oracle:
    """An independent account of the fleet, written from the spec."""

    def __init__(self, reset):
        self.deps = {d["deployment_id"]: dict(d, running={}) for d in reset["deployments"]}
        self.released: dict[str, list[str]] = {}
        self.adv: dict[str, dict] = {}
        self.by_pkg: dict[str, list[str]] = {}
        self.open: dict[tuple[str, str], list[int]] = {}
        self.day = 0

    def release(self, pkg, ver):
        self.released.setdefault(pkg, []).append(ver)
        self.released[pkg].sort(key=vk)

    @staticmethod
    def fix_days(sev):
        return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180

    def publish(self, a, day):
        self.adv[a["advisory_id"]] = dict(a, exploited_day=None)
        self.by_pkg.setdefault(a["package"], []).append(a["advisory_id"])
        for dep_id, d in self.deps.items():
            v = d["running"].get(a["package"])
            if v is not None and inside(v, a["ranges"]):
                self.open[(dep_id, a["advisory_id"])] = [day, day + self.fix_days(a["severity"])]

    def scan(self, dep_id, packages, day):
        d = self.deps[dep_id]
        d["running"] = dict(packages)
        held = set()
        for pkg, ver in packages.items():
            for aid in self.by_pkg.get(pkg, ()):
                if inside(ver, self.adv[aid]["ranges"]):
                    held.add(aid)
        for key in [k for k in self.open if k[0] == dep_id and k[1] not in held]:
            del self.open[key]
        for aid in held:
            if (dep_id, aid) not in self.open:
                self.open[(dep_id, aid)] = [day, day + self.fix_days(self.adv[aid]["severity"])]

    def weight(self, dep_id, aid, day):
        a, fix_by = self.adv[aid], self.open[(dep_id, aid)][1]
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
            s["overdue"] += self.day > fix_by
            s["exploited_open"] += self.adv[aid]["exploited_day"] is not None
            s["risk"] += self.weight(dep_id, aid, self.day)
        return s

    def rows(self):
        out = []
        for (dep_id, aid), (opened, fix_by) in sorted(self.open.items()):
            a = self.adv[aid]
            out.append({"deployment_id": dep_id, "advisory_id": aid, "package": a["package"],
                        "version": self.deps[dep_id]["running"][a["package"]],
                        "opened_day": opened, "fix_by": fix_by,
                        "exploited": a["exploited_day"] is not None,
                        "overdue": self.day > fix_by})
        return out

    def plan_problems(self, day, slots, upgrades):
        bad = []
        if len(upgrades) > slots:
            bad.append("more upgrades than slots")
        seen = set()
        for u in upgrades:
            d = self.deps.get(u["deployment_id"])
            if d is None:
                bad.append(f"unknown deployment {u}")
                continue
            if (u["deployment_id"], u["package"]) in seen:
                bad.append(f"repeated {u}")
            seen.add((u["deployment_id"], u["package"]))
            if day % 7 not in d["windows"]:
                bad.append(f"outside its windows {u}")
            have = d["running"].get(u["package"])
            if have is None:
                bad.append(f"not running {u}")
            elif u["version"] not in self.released.get(u["package"], ()):
                bad.append(f"not released {u}")
            elif vk(u["version"]) <= vk(have):
                bad.append(f"not newer {u}")
        if len(upgrades) < slots:
            for (dep_id, aid) in self.open:
                d = self.deps[dep_id]
                pkg = self.adv[aid]["package"]
                if day % 7 not in d["windows"] or (dep_id, pkg) in seen:
                    continue
                have = d["running"][pkg]
                for v in self.released[pkg]:
                    if vk(v) > vk(have) and not inside(v, self.adv[aid]["ranges"]):
                        bad.append(f"slots left but {dep_id} {pkg}->{v} would close {aid}")
                        break
                else:
                    continue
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
    while True:
        p = {"limit": 500, **params, **({"after": after} if after else {})}
        status, body = cl.call("GET /exposures", "GET", "/exposures", token, params=p)
        if status != 200:
            fail(f"GET /exposures answered {status}")
            return rows
        rows += body["exposures"]
        if not body["has_more"]:
            return rows
        after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"


def verify_state(cl, model, where):
    check(f"{where}: summary", cl.call("GET /summary", "GET", "/summary", OPS)[1],
          model.summary())
    got = all_exposures(cl)
    want = model.rows()
    if got != want:
        extra = [r for r in got if r not in want][:2]
        missing = [r for r in want if r not in got][:2]
        fail(f"{where}: {len(got)} exposures listed, {len(want)} expected; "
             f"unexpected {extra} missing {missing}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8204)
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
        packages = [f"pkg-{i:03d}" for i in range(100)]
        feed = lambda path, body: cl.call(f"POST {path}", "POST", path, FEED, body)

        # --- releases: 15 versions per package on day 0, the other 15 spread over the days
        later = {}
        for p in packages:
            for j in range(30):
                v = f"{1 + j // 12}.{j % 12}.{rng.randint(0, 3)}"
                if v in [x for x in model.released.get(p, [])] or v in later.get(p, ()):
                    v = f"{1 + j // 12}.{j % 12}.{4 + j}"
                if j < 15:
                    status, _ = feed("/releases", {"package": p, "version": v, "day": 0})
                    check("release", status, 201)
                    model.release(p, v)
                else:
                    later.setdefault(p, []).append(v)
        schedule = {d: [] for d in range(args.days)}
        for p, vs in later.items():
            for v in vs:
                schedule[rng.randrange(args.days)].append((p, v))

        # --- advisories: 100 on day 0, 500 over the days
        def make_advisory(i, day):
            p = rng.choice(packages)
            vs = sorted(set(model.released[p] + [v for v, in [(x,) for x in later.get(p, [])]]),
                        key=vk)
            ranges = []
            for _ in range(rng.choice([1, 1, 1, 2, 3])):
                a, b = sorted(rng.sample(vs, 2), key=vk)
                lo = None if rng.random() < 0.2 else a
                hi = None if rng.random() < 0.1 else b
                if lo is not None and hi is not None and vk(lo) >= vk(hi):
                    continue
                ranges.append({"introduced": lo, "fixed": hi})
            if not ranges:
                ranges = [{"introduced": None, "fixed": vs[len(vs) // 2]}]
            return {"advisory_id": f"ADV-{i:04d}", "package": p, "ranges": ranges,
                    "severity": rng.randint(0, 100), "likelihood": rng.randint(0, 1000),
                    "day": day}

        adv_schedule = {d: [] for d in range(args.days)}
        for i in range(600):
            day = 0 if i < 100 else rng.randrange(args.days)
            adv_schedule[day].append(i)

        # --- initial scans on day 0: 30 packages each
        for dep_id in model.deps:
            running = {p: rng.choice(model.released[p]) for p in rng.sample(packages, 30)}
            body = {"day": 0, "packages": [{"package": p, "version": v}
                                           for p, v in sorted(running.items())]}
            status, got = cl.call("POST /deployments/{id}/scans", "POST",
                                  f"/deployments/{dep_id}/scans", SCANNER, body)
            check(f"scan {dep_id}", status, 200)
            model.scan(dep_id, running, 0)

        ids = sorted(model.deps)
        exploitable: list[str] = []
        plans_made = 0
        for day in range(args.days):
            model.day = day
            for p, v in schedule[day]:
                status, _ = feed("/releases", {"package": p, "version": v, "day": day})
                check("release", status, 201)
                model.release(p, v)
            for i in adv_schedule[day]:
                a = make_advisory(i, day)
                status, got = feed("/advisories", a)
                check(f"advisory {a['advisory_id']}", status, 201)
                model.publish(a, day)
                exploitable.append(a["advisory_id"])
                want = dict(a, published_day=day, exploited_day=None)
                want.pop("day")
                check("advisory body", got and got.get("advisory"), want)
            if exploitable and rng.random() < 0.35:
                aid = exploitable.pop(rng.randrange(len(exploitable)))
                status, got = cl.call("POST /advisories/{id}/exploited", "POST",
                                      f"/advisories/{aid}/exploited", FEED, {"day": day})
                check("exploited", status, 200)
                model.adv[aid]["exploited_day"] = day
            if rng.random() < 0.3:
                dep_id = rng.choice(ids)
                change = {"day": day, "criticality": rng.randint(1, 5)}
                if rng.random() < 0.5:
                    change["windows"] = sorted(rng.sample(range(7), rng.randint(1, 4)))
                status, got = cl.call("POST /deployments/{id}/changes", "POST",
                                      f"/deployments/{dep_id}/changes", OPS, change)
                check("change", status, 200)
                model.deps[dep_id]["criticality"] = change["criticality"]
                if "windows" in change:
                    model.deps[dep_id]["windows"] = change["windows"]
            # teams deploying on their own
            for dep_id in rng.sample(ids, 3):
                running = dict(model.deps[dep_id]["running"])
                p = rng.choice(sorted(running))
                running[p] = rng.choice(model.released[p])
                scan(cl, model, dep_id, running, day)
            # the plan
            slots = rng.choice([0, 1, 5, 20, 20, 40, 40, 100, 1000])
            status, got = cl.call("POST /plans", "POST", "/plans", OPS,
                                  {"day": day, "slots": slots})
            check(f"plan day {day} status", status, 201)
            if status == 201:
                plans_made += 1
                plan = got["plan"]
                check("plan header", (plan["day"], plan["slots"]), (day, slots))
                problems = model.plan_problems(day, slots, plan["upgrades"])
                if problems:
                    fail(f"plan of day {day} (slots {slots}): {problems[:3]}")
                # the teams carry the upgrades out; the scanner reports each deployment
                by_dep = {}
                for u in plan["upgrades"]:
                    by_dep.setdefault(u["deployment_id"], {})[u["package"]] = u["version"]
                for dep_id, ups in by_dep.items():
                    if dep_id in model.deps:
                        running = {**model.deps[dep_id]["running"], **ups}
                        scan(cl, model, dep_id, running, day)
            if day % 20 == 19 or day == args.days - 1:
                verify_state(cl, model, f"day {day}")
                print(f"day {day}: {len(model.open)} open exposures, "
                      f"risk {model.summary()['risk']}", flush=True)

        # --- reads at full size
        for dep_id in rng.sample(ids, 30):
            status, got = cl.call("GET /deployments/{id}", "GET", f"/deployments/{dep_id}", OPS)
            d = model.deps[dep_id]
            want = {"deployment_id": dep_id, "team_id": d["team_id"],
                    "criticality": d["criticality"], "windows": d["windows"],
                    "packages": [{"package": p, "version": v}
                                 for p, v in sorted(d["running"].items())],
                    "last_scan_day": got["deployment"]["last_scan_day"] if got else None}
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
        model.release("conc-0", "1.0.0")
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
            same = {"package": "conc-same", "version": "1.0.0", "day": day}
            key = "concurrent-same-key"
            answers = list(pool.map(lambda _: cl.call("POST /releases", "POST", "/releases",
                                                      FEED, same, key=key), range(50)))
            check("50 repeats of one key: one answer", len({json.dumps(a, sort_keys=True)
                                                           for a in answers}), 1)
            check("50 repeats of one key: status", answers[0][0], 201)
            check("the repeated release exists once",
                  cl.call("POST /releases", "POST", "/releases", FEED, same)[0], 409)
            model.release("conc-same", "1.0.0")

            # 50 distinct releases
            def one_release(i):
                return cl.call("POST /releases", "POST", "/releases", FEED,
                               {"package": f"conc-{i + 1}", "version": "1.0.0", "day": day})
            answers = list(pool.map(one_release, range(50)))
            check("50 distinct releases", [a[0] for a in answers], [201] * 50)
            for i in range(50):
                model.release(f"conc-{i + 1}", "1.0.0")
            again = list(pool.map(lambda i: cl.call("POST /releases", "POST", "/releases", FEED,
                                                    {"package": f"conc-{i + 1}",
                                                     "version": "1.0.0", "day": day}),
                                  range(50)))
            check("50 releases repeated with new keys", [a[0] for a in again], [409] * 50)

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
            def one_scan(i):
                dep_id = ids[i]
                running = dict(model.deps[dep_id]["running"])
                p = sorted(running)[0]
                running[p] = rng_versions[i]
                body = {"day": day, "packages": [{"package": q, "version": v}
                                                 for q, v in sorted(running.items())]}
                return dep_id, running, cl.call("POST /deployments/{id}/scans", "POST",
                                                f"/deployments/{dep_id}/scans", SCANNER, body)
            rng_versions = {}
            for i in range(50):
                p = sorted(model.deps[ids[i]]["running"])[0]
                rng_versions[i] = rng.choice(model.released[p])
            outcomes = list(pool.map(one_scan, range(50)))
            check("50 concurrent scans", [o[2][0] for o in outcomes], [200] * 50)
            for dep_id, running, _ in outcomes:
                model.scan(dep_id, running, day)
        verify_state(cl, model, "after the concurrent requests")

        # --- the export/import round trip at full size
        status, doc = cl.call("GET /_test/export", "GET", "/_test/export")
        check("export status", status, 200)
        size = len(json.dumps(doc))
        status, _ = cl.call("POST /_test/import", "POST", "/_test/import", body=doc)
        check("import status", status, 204)
        verify_state(cl, model, "after export and import")

        # --- kill without a shutdown, time the start
        before = (cl.call("GET /summary", "GET", "/summary", OPS)[1], all_exposures(cl))
        svc.kill()
        if svc.own:
            startup["after kill"] = svc.start()
            cl = Client(svc.url)
            after = (cl.call("GET /summary", "GET", "/summary", OPS)[1], all_exposures(cl))
            check("state after the kill", after, before)
            sample = {"package": "conc-same", "version": "1.0.0", "day": day}
            status, body = cl.call("POST /releases", "POST", "/releases", FEED, sample,
                                   key="concurrent-same-key")
            check("a stored key after the kill", status, 201)
        report(startup, plans_made, size)
    finally:
        svc.close()
    return 1 if failures else 0


rng_versions: dict = {}


def scan(cl, model, dep_id, running, day):
    body = {"day": day, "packages": [{"package": p, "version": v}
                                     for p, v in sorted(running.items())]}
    status, got = cl.call("POST /deployments/{id}/scans", "POST", f"/deployments/{dep_id}/scans",
                          SCANNER, body)
    check(f"scan {dep_id}", status, 200)
    model.scan(dep_id, running, day)


def report(startup, plans, export_bytes):
    print()
    print(f"{'endpoint':32} {'calls':>6} {'mean ms':>8} {'p95 ms':>8} {'max ms':>8}  verdict")
    worst = 0.0
    for label in sorted(timings):
        xs = sorted(timings[label])
        p95 = xs[min(len(xs) - 1, int(len(xs) * 0.95))]
        mx = xs[-1]
        limit = RESET_LIMIT if "/_test/" in label else LIMIT
        worst = max(worst, mx / limit)
        verdict = "FAIL" if mx > limit else ("slow" if mx > (WARN if limit == LIMIT else 5) else "ok")
        if verdict == "FAIL":
            fail(f"{label}: slowest answer {mx:.2f} s against a {limit:.0f} s limit")
        print(f"{label:32} {len(xs):>6} {statistics.mean(xs) * 1000:>8.1f} {p95 * 1000:>8.1f} "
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
