"""Stage 3 in the model: reading the fleet as it stood at the end of an earlier day."""
import random
import time

import pytest

from app.errors import ApiError
from app.model import Fleet
from test_model_support import adv, reset_body, scan_of


def err(call, *args, **kw):
    with pytest.raises(ApiError) as caught:
        call(*args, **kw)
    return caught.value


def need(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def libz_wren(**kw):
    f = Fleet(reset_body(**kw))
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        f.release("wren", "libz", v, 0)
    return f


def run(f, dep, day, **pkgs):
    return f.scan(dep, day, scan_of(*[("wren", p, v) for p, v in pkgs.items()]))


def rows_at(f, day, **kw):
    return f.exposures(as_of=day, limit=10 ** 6, **kw)["exposures"]


# ------------------------------------------------------------------------ the examples
def test_an_exposure_is_read_as_it_stood_before_the_upgrade():
    f = libz_wren()
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren",
                  severity=80))
    run(f, "d1", 0, libz="1.0.0")
    run(f, "d1", 2, libz="1.1.0")
    assert [(r["deployment_id"], r["version"]) for r in rows_at(f, 0)] == [("d1", "1.0.0")]
    assert [(r["deployment_id"], r["version"]) for r in rows_at(f, 1)] == [("d1", "1.0.0")]
    assert rows_at(f, 2) == []
    assert f.exposures()["exposures"] == []
    assert f.summary(as_of=1) == {"day": 1, "open_exposures": 1, "overdue": 0,
                                  "exploited_open": 0, "risk": 3 * 80}
    assert f.summary(as_of=2)["open_exposures"] == 0
    assert f.summary()["day"] == 2


def test_an_exposure_that_opened_and_closed_on_one_day_is_absent():
    f = libz_wren()
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren"))
    run(f, "d1", 3, libz="1.0.0")
    run(f, "d1", 3, libz="1.1.0")
    run(f, "d1", 4, libz="1.1.0")
    assert all(rows_at(f, d) == [] for d in range(5))
    assert f.summary(as_of=3)["open_exposures"] == 0


def test_an_exposure_that_closed_and_opened_again_on_one_day_is_open_at_its_end():
    f = libz_wren()
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren"))
    run(f, "d1", 1, libz="1.0.0")
    run(f, "d1", 5, libz="1.1.0")
    run(f, "d1", 5, libz="1.0.0")
    assert [(r["opened_day"], r["version"]) for r in rows_at(f, 4)] == [(1, "1.0.0")]
    assert [(r["opened_day"], r["version"]) for r in rows_at(f, 5)] == [(5, "1.0.0")]


def test_an_advisory_published_later_is_absent_before_its_day():
    f = libz_wren()
    run(f, "d1", 0, libz="1.0.0")
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren",
                  day=4))
    assert rows_at(f, 3) == []
    assert [r["advisory_id"] for r in rows_at(f, 4)] == ["A1"]
    assert f.summary(as_of=3)["open_exposures"] == 0


def test_exploited_and_overdue_are_worked_out_for_the_day_read():
    f = libz_wren()
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren",
                  severity=95, day=0))
    run(f, "d1", 0, libz="1.0.0")                   # fix_by 7, criticality 3
    f.exploited("A1", 5)
    f.release("wren", "libz", "9.0.0", 20)           # moves the fleet to day 20
    assert [(r["exploited"], r["overdue"], r["fix_by"]) for r in rows_at(f, 4)] == \
        [(False, False, 7)]
    assert [(r["exploited"], r["overdue"]) for r in rows_at(f, 5)] == [(True, False)]
    assert [(r["exploited"], r["overdue"]) for r in rows_at(f, 7)] == [(True, False)]
    assert [(r["exploited"], r["overdue"]) for r in rows_at(f, 8)] == [(True, True)]
    assert f.summary(as_of=4) == {"day": 4, "open_exposures": 1, "overdue": 0,
                                  "exploited_open": 0, "risk": 3 * 95}
    assert f.summary(as_of=5)["risk"] == 3 * 95 * 10
    assert f.summary(as_of=7)["risk"] == 3 * 95 * 10
    assert f.summary(as_of=8) == {"day": 8, "open_exposures": 1, "overdue": 1,
                                  "exploited_open": 1, "risk": 3 * 95 * 10 * 5}
    assert f.summary()["day"] == 20


def test_the_summary_weighs_with_the_criticality_of_the_day():
    f = libz_wren()
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], ecosystem="wren",
                  severity=60))
    run(f, "d1", 0, libz="1.0.0")                   # criticality 3
    f.change("d1", 4, criticality=5)
    f.change("d1", 6, windows=[1, 2])
    f.release("wren", "libz", "9.0.0", 10)
    assert [f.summary(as_of=d)["risk"] for d in (0, 3, 4, 5, 10)] == \
        [180, 180, 300, 300, 300]


def test_a_deployment_is_read_as_it_stood():
    f = libz_wren()
    d0 = f.deployment("d1")
    assert d0["deployment"]["last_scan_day"] is None
    run(f, "d1", 1, libz="1.0.0")
    f.change("d1", 2, criticality=4)
    f.change("d1", 3, windows=[2, 4])
    run(f, "d1", 5, libz="1.2.0")
    f.change("d1", 6, criticality=1, windows=[0])
    f.release("wren", "libz", "9.0.0", 7)
    got = {d: f.deployment("d1", as_of=d)["deployment"] for d in range(8)}
    assert got[0] == {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
                      "packages": [], "last_scan_day": None}
    assert (got[1]["criticality"], got[1]["windows"], got[1]["last_scan_day"]) == (3, [0], 1)
    assert got[1]["packages"] == [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]
    assert (got[2]["criticality"], got[2]["windows"]) == (4, [0])
    assert (got[3]["criticality"], got[3]["windows"]) == (4, [2, 4])
    assert got[4] == got[3]
    assert got[5]["packages"][0]["version"] == "1.2.0" and got[5]["last_scan_day"] == 5
    assert (got[6]["criticality"], got[6]["windows"], got[6]["last_scan_day"]) == (1, [0], 5)
    assert got[7] == got[6]
    assert got[7] == f.deployment("d1")["deployment"]
    # an unknown deployment is still 404, whatever day is asked
    assert err(f.deployment, "zz", as_of=1).status == 404


def test_a_deployment_that_was_never_scanned_has_no_packages():
    f = libz_wren()
    f.release("wren", "libz", "9.0.0", 3)
    got = f.deployment("d2", as_of=3)["deployment"]
    assert (got["packages"], got["last_scan_day"]) == ([], None)


def test_via_is_as_it_was_then():
    f = Fleet(reset_body())
    f.release("wren", "libz", "1.0.0", 0)
    f.release("wren", "api", "1.0.0", 0, [need("libz")])
    f.release("wren", "api", "2.0.0", 0)
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": None}], ecosystem="wren"))
    run(f, "d1", 1, libz="1.0.0", api="1.0.0")
    run(f, "d1", 3, libz="1.0.0", api="2.0.0")
    f.release("wren", "libz", "1.1.0", 5)
    assert [r["via"] for r in rows_at(f, 1)] == [["api"]]
    assert [r["via"] for r in rows_at(f, 2)] == [["api"]]
    assert [r["via"] for r in rows_at(f, 3)] == [["libz"]]
    assert [r["via"] for r in f.exposures()["exposures"]] == [["libz"]]


# -------------------------------------------------------------------- filters and pages
def spread_fleet():
    f = Fleet(reset_body(deployments=4, teams=2))
    for eco in ("wren", "heron"):
        f.release(eco, "libz", "1.0" if eco == "heron" else "1.0.0", 0)
        f.release(eco, "libz", "2.0" if eco == "heron" else "2.0.0", 0)
        f.publish(adv(f"A-{eco}", "libz", [{"introduced": None, "fixed": None}], ecosystem=eco))
    f.publish(adv("A-b", "libz", [{"introduced": None, "fixed": "2.0.0"}], ecosystem="wren"))
    for n, dep in enumerate(("d1", "d2", "d3", "d4"), start=1):
        f.scan(dep, n, scan_of(("wren", "libz", "1.0.0"), ("heron", "libz", "1.0")))
    f.release("wren", "libz", "3.0.0", 9)
    return f


def test_filters_limit_and_after_apply_to_the_past():
    f = spread_fleet()
    everything = rows_at(f, 4)
    assert len(everything) == 12
    assert everything == sorted(everything, key=lambda r: (r["deployment_id"], r["advisory_id"]))
    assert rows_at(f, 2) == [r for r in everything if r["deployment_id"] in ("d1", "d2")]
    assert [r["deployment_id"] for r in rows_at(f, 4, team_id="t1")] == ["d1"] * 3 + ["d3"] * 3
    assert rows_at(f, 4, ecosystem="heron") == [r for r in everything
                                                if r["ecosystem"] == "heron"]
    assert rows_at(f, 4, deployment_id="d3") == [r for r in everything
                                                 if r["deployment_id"] == "d3"]
    assert rows_at(f, 2, deployment_id="d3") == []
    assert err(f.exposures, team_id="t1", deployment_id="d2", as_of=4).status == 404
    assert err(f.exposures, deployment_id="zz", as_of=4).status == 404
    paged, after = [], None
    while True:
        page = f.exposures(as_of=4, limit=5, after=after)
        paged += page["exposures"]
        if not page["has_more"]:
            break
        last = page["exposures"][-1]
        after = (last["deployment_id"], last["advisory_id"])
    assert paged == everything
    exact = f.exposures(as_of=4, limit=12)
    assert (len(exact["exposures"]), exact["has_more"]) == (12, False)
    assert f.exposures(as_of=4, limit=11)["has_more"] is True
    assert f.exposures(as_of=4, after=("d4", "zzz"))["exposures"] == []
    assert f.exposures(as_of=4, after=("a", "a"))["exposures"] == everything


def test_the_day_read_may_be_the_current_day():
    f = spread_fleet()
    assert f.exposures(as_of=f.day, limit=100) == f.exposures(limit=100)
    assert f.summary(as_of=f.day) == f.summary()
    for dep in ("d1", "d4"):
        assert f.deployment(dep, as_of=f.day) == f.deployment(dep)


# ---------------------------------------------------------------------------- the range
def test_the_day_must_be_a_day_the_fleet_has_reached():
    f = libz_wren()
    f.release("wren", "libz", "9.0.0", 6)
    for bad in (-1, 7, 100, 2.0, "3", {}, True, [3], 10 ** 12):
        for call in (lambda: f.exposures(as_of=bad), lambda: f.summary(as_of=bad),
                     lambda: f.deployment("d1", as_of=bad)):
            e = err(call)
            assert (e.status, e.code) == (422, "validation_failed"), bad
    for good in (0, 3, 6):
        f.exposures(as_of=good)
        f.summary(as_of=good)
        f.deployment("d1", as_of=good)


def test_history_floor_starts_at_zero_and_bounds_the_days_that_can_be_read():
    f = libz_wren()
    assert f.history_floor == 0
    f.release("wren", "libz", "9.0.0", 6)
    f.history_floor = 4
    for bad in (0, 3):
        assert err(f.summary, as_of=bad).code == "validation_failed"
        assert err(f.exposures, as_of=bad).status == 422
        assert err(f.deployment, "d1", as_of=bad).status == 422
    assert f.summary(as_of=4)["day"] == 4
    assert f.summary()["day"] == 6                          # without as_of nothing changes


def test_an_unknown_deployment_is_not_found_not_invalid_when_the_day_is_good():
    f = libz_wren()
    assert err(f.deployment, "zz", as_of=0).status == 404


# ------------------------------------------------------------- later requests change nothing
def test_what_was_read_for_a_past_day_stays_true_as_the_fleet_moves_on():
    f = libz_wren()
    f.publish(adv("A1", "libz", [{"introduced": None, "fixed": "1.2.0"}], ecosystem="wren"))
    run(f, "d1", 1, libz="1.0.0")
    run(f, "d2", 1, libz="1.1.0")
    f.release("wren", "libz", "9.0.0", 2)
    seen = {d: (rows_at(f, d), f.summary(as_of=d), f.deployment("d1", as_of=d)) for d in range(3)}
    for day in range(3, 40):
        f.publish(adv(f"B{day}", "libz", [{"introduced": None, "fixed": "9.0.0"}],
                      ecosystem="wren", day=day))
        run(f, "d1", day, libz="1.2.0" if day % 2 else "1.0.0")
        f.change("d1", day, criticality=1 + day % 5)
        f.exploited("A1", day) if day == 20 else None
        for d in range(3):
            assert (rows_at(f, d), f.summary(as_of=d), f.deployment("d1", as_of=d)) == seen[d]


# --------------------------------------------------------- a random history, replayed
ECOS = {"plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"],
        "wren": ["1.0.0", "1.0.0-rc.1", "1.1.0", "1.2.0", "2.0.0"],
        "heron": ["1", "1.1", "1.2", "2.0", "2.1"]}


def build_history(seed, days=60):
    """A random but valid run of requests, as (method, args, day) tuples that worked."""
    rng = random.Random(seed)
    f = Fleet(reset_body(deployments=6, teams=3))
    names = {eco: [f"p{i}" for i in range(5)] for eco in ECOS}
    released, adv_ids, log = set(), [], []

    def apply(method, *args, day):
        try:
            getattr(f, method)(*args)
        except ApiError:
            return False
        log.append((method, args, day))
        return True

    for day in range(days):
        for _ in range(rng.randint(1, 4)):
            roll = rng.random()
            eco = rng.choice(list(ECOS))
            if roll < 0.3:
                package, version = rng.choice(names[eco]), rng.choice(ECOS[eco])
                reqs = []
                for other in rng.sample([n for n in names[eco] if n != package],
                                        rng.randint(0, 3)):
                    lo, hi = sorted(rng.sample(ECOS[eco], 2), key=lambda t: ECOS[eco].index(t))
                    reqs.append(need(other, None if rng.random() < 0.3 else lo,
                                     None if rng.random() < 0.3 else hi))
                if apply("release", eco, package, version, day, reqs, day=day):
                    released.add((eco, package, version))
            elif roll < 0.45:
                package = rng.choice(names[eco])
                lo, hi = sorted(rng.sample(ECOS[eco], 2), key=lambda t: ECOS[eco].index(t))
                body = adv(f"A{len(adv_ids)}", package,
                           [{"introduced": None if rng.random() < 0.3 else lo, "fixed": hi}],
                           severity=rng.randint(0, 100), day=day, ecosystem=eco)
                if apply("publish", body, day=day):
                    adv_ids.append(body["advisory_id"])
            elif roll < 0.8:
                dep = f"d{rng.randint(1, 6)}"
                mine = sorted(r for r in released if r[0] == eco)
                chosen, seen = [], set()
                for _e, package, version in rng.sample(mine, min(len(mine), rng.randint(0, 6))):
                    if (package) not in seen:
                        seen.add(package)
                        chosen.append((eco, package, version))
                apply("scan", dep, day, scan_of(*chosen), day=day)
            elif roll < 0.9:
                dep = f"d{rng.randint(1, 6)}"
                if rng.random() < 0.5:
                    apply("change", dep, day, rng.randint(1, 5), None, day=day)
                else:
                    apply("change", dep, day, None, sorted(rng.sample(range(7), 3)), day=day)
            elif adv_ids:
                apply("exploited", rng.choice(adv_ids), day, day=day)
    return f, log


def replay(log, upto):
    """The fleet as it was after every request with day <= upto, moved on to day `upto`."""
    g = Fleet(reset_body(deployments=6, teams=3))
    for method, args, day in log:
        if day <= upto:
            getattr(g, method)(*args)
    g.release("plain", f"marker-{upto}", "1.0.0", upto)           # no exposure, only the day
    return g


@pytest.mark.parametrize("seed", range(6))
def test_every_day_of_a_random_history_reads_as_a_replay_of_it(seed):
    f, log = build_history(seed)
    assert f.exposures()["exposures"], "the history should leave something open"
    opened = 0
    for day in range(f.day + 1):
        g = replay(log, day)
        assert g.day == day
        want = g.exposures(limit=10 ** 6)["exposures"]
        opened += len(want)
        assert rows_at(f, day) == want, day
        assert f.summary(as_of=day) == g.summary(), day
        for dep in ("d1", "d2", "d3", "d4", "d5", "d6"):
            assert f.deployment(dep, as_of=day) == g.deployment(dep), (day, dep)
            assert rows_at(f, day, deployment_id=dep) == \
                g.exposures(deployment_id=dep, limit=10 ** 6)["exposures"]
        for team in ("t1", "t2", "t3"):
            assert rows_at(f, day, team_id=team) == \
                g.exposures(team_id=team, limit=10 ** 6)["exposures"]
        for eco in ECOS:
            assert rows_at(f, day, ecosystem=eco) == \
                g.exposures(ecosystem=eco, limit=10 ** 6)["exposures"]
        page = f.exposures(as_of=day, limit=3)
        assert page == g.exposures(limit=3)
        if page["exposures"]:
            last = page["exposures"][-1]
            after = (last["deployment_id"], last["advisory_id"])
            assert f.exposures(as_of=day, limit=3, after=after) == \
                g.exposures(limit=3, after=after)
    assert opened > 20, "the comparison should have had exposures to compare"
    assert any(row["via"] and row["via"] != [row["package"]]
               for day in range(f.day + 1) for row in rows_at(f, day)), "some via is not itself"


@pytest.mark.parametrize("seed", range(3))
def test_the_same_reads_in_another_order_give_the_same_answers(seed):
    f, log = build_history(seed)
    days = list(range(f.day + 1))
    first = {d: (rows_at(f, d), f.summary(as_of=d)) for d in days}
    random.Random(seed).shuffle(days)
    for d in days:
        assert (rows_at(f, d), f.summary(as_of=d)) == first[d]


# ------------------------------------------------------------------------------- the speed
def test_reads_of_the_past_are_fast_at_the_largest_volume():
    rng = random.Random(7)
    deployments = 300
    f = Fleet(reset_body(deployments=deployments, teams=20))
    packages = [("wren" if i % 2 else "plain", f"pkg-{i:03d}") for i in range(100)]
    vs = {"plain": [f"{a}.{b}.0" for a in (1, 2) for b in range(6)],
          "wren": [f"{a}.{b}.0" for a in (1, 2) for b in range(6)]}
    for eco, name in packages:
        for i, v in enumerate(vs[eco]):
            reqs = []
            if rng.random() < 0.5:
                peers = [p for e, p in packages if e == eco and p != name]
                reqs = [need(p, None, "2.0.0") for p in rng.sample(peers, rng.randint(1, 3))]
            f.release(eco, name, v, 0, reqs)
    for i in range(600):
        eco, name = rng.choice(packages)
        lo, hi = sorted(rng.sample(vs[eco], 2), key=vs[eco].index)
        f.publish(adv(f"A{i:03d}", name, [{"introduced": lo, "fixed": hi}], ecosystem=eco,
                      severity=rng.randint(0, 100), day=0))
    for day in range(180):
        for dep in [f"d{i + 1}" for i in rng.sample(range(deployments), 60)]:
            chosen = rng.sample(packages, 30)
            f.scan(dep, day, scan_of(*[(e, p, rng.choice(vs[e])) for e, p in chosen]))
    slowest = 0.0
    for day in (0, 1, 60, 120, 178, 179):
        began = time.perf_counter()
        rows = rows_at(f, day)
        summary = f.summary(as_of=day)
        spent = time.perf_counter() - began
        slowest = max(slowest, spent)
        assert summary["open_exposures"] == len(rows)
    page_began = time.perf_counter()
    for day in range(0, 180, 9):
        f.exposures(as_of=day, limit=100)
        f.summary(as_of=day)
        f.deployment("d17", as_of=day)
    per_call = (time.perf_counter() - page_began) / 20
    assert slowest < 1.5, slowest            # whole listings of thousands of rows
    assert per_call < 0.1, per_call
