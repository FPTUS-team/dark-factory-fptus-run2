"""Stage 4 by example: amendments, withdrawals, late scans, `since`, `known` and acceptances."""
import pytest

from app.errors import ApiError
from app.model import Fleet
from test_model_support import adv, libz_fleet, scan_body


def err(call, *a, **k):
    with pytest.raises(ApiError) as caught:
        call(*a, **k)
    return caught.value


def rows(f, **k):
    return f.exposures(**k)["exposures"]


def ids(f, **k):
    return [(r["deployment_id"], r["opened_day"]) for r in rows(f, **k)]


def exposed(f):
    """d1 and d3 run libz in range of A1 (published day 0, 75: fix by day 30)."""
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    f.scan("d3", 0, scan_body(libz="1.1.0"))
    f.scan("d2", 0, scan_body(libz="1.2.0"))
    return f


# ---------------------------------------------------------------- amendments and withdrawals
def test_an_amendment_changes_the_ranges_from_its_day_on():
    f = exposed(libz_fleet())
    assert ids(f) == [("d1", 0), ("d3", 0)]
    got = f.amend("A1", 3, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    assert got["advisory"]["amended_day"] == 3 and got["advisory"]["withdrawn_day"] is None
    assert got["advisory"]["ranges"] == [{"introduced": "1.0.0", "fixed": "1.1.0"}]
    assert ids(f) == [("d1", 0)]
    assert ids(f, as_of=2) == [("d1", 0), ("d3", 0)]
    assert ids(f, as_of=3) == [("d1", 0)]
    assert f.summary()["open_exposures"] == 1 and f.summary(as_of=2)["open_exposures"] == 2


def test_an_amendment_may_widen_the_ranges_and_opens_from_that_day():
    f = exposed(libz_fleet())
    f.scan("d3", 1, scan_body(libz="1.2.0"))        # d3 leaves the range on day 1
    assert ids(f) == [("d1", 0)]
    f.amend("A1", 4, ranges=[{"introduced": "1.0.0", "fixed": "1.3.0"}])
    assert ids(f) == [("d1", 0), ("d2", 4), ("d3", 4)]
    assert ids(f, as_of=3) == [("d1", 0)]


def test_an_amendment_of_the_severity_moves_fix_by_for_the_day_read():
    f = exposed(libz_fleet())
    f.amend("A1", 3, severity=95)
    assert [r["fix_by"] for r in rows(f)] == [7, 7]
    assert [r["fix_by"] for r in rows(f, as_of=2)] == [30, 30]
    assert [r["fix_by"] for r in rows(f, as_of=3)] == [7, 7]
    f.amend("A1", 4, severity=10)
    assert [r["fix_by"] for r in rows(f)] == [180, 180]
    assert [r["fix_by"] for r in rows(f, as_of=3)] == [7, 7]


def test_an_amendment_must_change_something_and_not_a_withdrawn_advisory():
    f = exposed(libz_fleet())
    assert err(f.amend, "A1", 3).status == 422
    assert err(f.amend, "nope", 3, severity=1).status == 404
    assert f.day == 0
    f.withdraw("A1", 5)
    for call in (lambda: f.amend("A1", 6, severity=1), lambda: f.withdraw("A1", 6),
                 lambda: f.exploited("A1", 6)):
        e = err(call)
        assert (e.status, e.code) == (409, "withdrawn")
    assert f.day == 5
    assert f.advisory("A1")["advisory"]["withdrawn_day"] == 5


def test_a_withdrawal_closes_exposures_from_its_day_on():
    f = exposed(libz_fleet())
    got = f.withdraw("A1", 4)
    assert got["advisory"]["withdrawn_day"] == 4
    assert rows(f) == [] and f.summary()["open_exposures"] == 0
    assert ids(f, as_of=3) == [("d1", 0), ("d3", 0)]
    assert rows(f, as_of=4) == []
    assert err(f.withdraw, "nope", 5).status == 404
    assert f.advisories_of("plain", "libz") == []


def test_an_advisory_is_covered_by_nothing_before_it_is_published():
    f = libz_fleet()
    f.scan("d1", 0, scan_body(libz="1.0.0"))
    f.publish(adv(day=3))
    assert ids(f) == [("d1", 3)]
    assert rows(f, as_of=2) == []


# ------------------------------------------------------------------------------ late scans
def test_a_late_scan_opens_an_exposure_in_the_past():
    f2 = libz_fleet()
    f2.publish(adv(day=0))
    f2.scan("d3", 0, scan_body(libz="1.2.0"))
    f2.scan("d3", 20, scan_body(libz="1.2.0"))
    f2.scan("d1", 6, scan_body(libz="1.0.0"))
    (row,) = rows(f2)
    assert (row["deployment_id"], row["opened_day"], row["fix_by"]) == ("d1", 6, 36)
    assert ids(f2, as_of=6) == [("d1", 6)] and ids(f2, as_of=5) == []
    assert f2.deployment("d1")["deployment"]["last_scan_day"] == 6


def test_a_late_scan_is_in_force_only_until_the_next_later_scan():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d1", 0, scan_body(libz="1.2.0"))
    f.scan("d1", 10, scan_body(libz="1.2.0"))
    f.scan("d2", 12, scan_body(libz="1.2.0"))
    f.scan("d1", 4, scan_body(libz="1.0.0"))          # in force from day 4 to day 10
    assert rows(f) == []
    assert ids(f, as_of=6) == [("d1", 4)] and ids(f, as_of=9) == [("d1", 4)]
    assert rows(f, as_of=10) == []
    assert rows(f, as_of=3) == []
    assert f.deployment("d1")["deployment"]["last_scan_day"] == 10


def test_a_late_scan_may_close_an_exposure_in_the_past():
    f = exposed(libz_fleet())
    f.scan("d2", 9, scan_body(libz="1.2.0"))
    f.scan("d1", 9, scan_body(libz="1.0.0"))
    f.scan("d1", 5, scan_body(libz="1.2.0"))          # d1 was already on 1.2.0 on day 5 ...
    assert ids(f, as_of=4) == [("d1", 0), ("d3", 0)]
    assert ids(f, as_of=5) == [("d3", 0)]
    assert ids(f, as_of=9) == [("d1", 9), ("d3", 0)]  # ... and was exposed again on day 9


def test_known_shows_the_past_as_it_was_known_then():
    f = libz_fleet()
    f.publish(adv(day=0))
    f.scan("d3", 0, scan_body(libz="1.2.0"))
    f.scan("d1", 0, scan_body(libz="1.2.0"))
    f.scan("d3", 20, scan_body(libz="1.2.0"))          # the highest day is now 20
    f.scan("d1", 6, scan_body(libz="1.0.0"))          # arrives late
    assert ids(f, as_of=6) == [("d1", 6)]
    assert ids(f, as_of=6, known=6) == []             # at the end of day 6 nobody had heard
    assert ids(f, as_of=6, known=19) == []
    assert ids(f, as_of=6, known=20) == [("d1", 6)]
    assert f.summary(as_of=6, known=6)["open_exposures"] == 0
    assert f.summary(as_of=6, known=20)["open_exposures"] == 1
    # still the same after more days have come
    f.scan("d3", 25, scan_body(libz="1.2.0"))
    assert ids(f, as_of=6, known=6) == []
    assert ids(f, as_of=6, known=20) == [("d1", 6)]


def test_known_is_validated_after_as_of():
    f = exposed(libz_fleet())
    f.scan("d3", 8, scan_body(libz="1.1.0"))
    for kwargs in ({"as_of": 5, "known": 4}, {"as_of": 5, "known": 9}, {"known": 5},
                   {"as_of": 5, "known": "5"}, {"as_of": 5, "known": True}):
        for read in (f.exposures, f.summary):
            kw = dict(kwargs)
            assert err(read, **kw).status == 422
    assert f.exposures(as_of=5, known=8)["exposures"] == f.exposures(as_of=5)["exposures"]
    assert f.summary(as_of=5, known=5)["day"] == 5


# ------------------------------------------------------------------------------------ since
def test_an_exploit_flag_may_carry_the_day_it_started():
    f = exposed(libz_fleet())
    f.scan("d3", 5, scan_body(libz="1.1.0"))
    got = f.exploited("A1", 5, since=2)
    assert got["advisory"]["exploited_day"] == 2
    assert f.day == 5
    assert all(r["exploited"] for r in rows(f))
    assert [r["exploited"] for r in rows(f, as_of=1)] == [False, False]
    assert [r["exploited"] for r in rows(f, as_of=2)] == [True, True]
    assert f.summary(as_of=1)["exploited_open"] == 0
    assert f.summary(as_of=2)["exploited_open"] == 2
    assert err(f.exploited, "A1", 6).code == "already_exploited"


def test_the_flag_is_not_known_before_it_arrived():
    f = exposed(libz_fleet())
    f.scan("d3", 5, scan_body(libz="1.1.0"))
    f.exploited("A1", 5, since=2)
    assert [r["exploited"] for r in rows(f, as_of=3, known=3)] == [False, False]
    assert [r["exploited"] for r in rows(f, as_of=3, known=4)] == [False, False]
    assert [r["exploited"] for r in rows(f, as_of=3, known=5)] == [True, True]
    assert f.summary(as_of=3, known=4)["exploited_open"] == 0
    assert f.summary(as_of=3, known=5)["exploited_open"] == 2


def test_since_before_publication_is_refused():
    f = libz_fleet()
    f.publish(adv(day=4))
    e = err(f.exploited, "A1", 6, since=3)
    assert (e.status, e.code) == (409, "before_publication") and f.day == 4
    assert f.advisory("A1")["advisory"]["exploited_day"] is None
    assert f.exploited("A1", 6, since=4)["advisory"]["exploited_day"] == 4


# ------------------------------------------------------------------------------ acceptances
def test_an_acceptance_stops_an_exposure_counting():
    f = exposed(libz_fleet())
    f.scan("d1", 40, scan_body(libz="1.0.0"))          # day 40: both are past day 30
    before = f.summary()
    assert before["overdue"] == 2 and before["risk"] > 0
    got = f.accept("d1", "A1", 50, 40)
    assert got == {"deployment_id": "d1", "advisory_id": "A1", "from": 40, "until": 50}
    by = {r["deployment_id"]: r for r in rows(f)}
    assert by["d1"]["accepted_until"] == 50 and by["d1"]["overdue"] is False
    assert by["d3"]["accepted_until"] is None and by["d3"]["overdue"] is True
    after = f.summary()
    assert (after["open_exposures"], after["overdue"]) == (2, 1)
    assert after["risk"] == 1 * 75 * 5                  # only d3 (criticality 1) is left
    assert f.summary(as_of=39)["risk"] == before["risk"]
    f.scan("d1", 51, scan_body(libz="1.0.0"))          # the acceptance has run out
    assert [r["accepted_until"] for r in rows(f)] == [None, None]
    assert f.summary()["overdue"] == 2


def test_acceptance_refusals():
    f = exposed(libz_fleet())
    f.scan("d1", 3, scan_body(libz="1.0.0"))
    assert err(f.accept, "nope", "A1", 9, 3).status == 404
    for args in (("d1", "ghost", 9, 3), ("d2", "A1", 9, 3)):
        e = err(f.accept, *args)
        assert (e.status, e.code) == (409, "not_exposed")
    assert err(f.accept, "d1", "A1", 2, 3).status == 422
    assert f.day == 3
    f.withdraw("A1", 4)
    assert err(f.accept, "d1", "A1", 9, 4).code == "not_exposed"


def test_an_acceptance_covers_only_its_days_and_the_highest_wins():
    f = exposed(libz_fleet())
    f.scan("d1", 40, scan_body(libz="1.0.0"))
    f.accept("d1", "A1", 42, 40)
    f.accept("d1", "A1", 60, 41)
    assert [r["accepted_until"] for r in rows(f) if r["deployment_id"] == "d1"] == [60]
    f.scan("d1", 43, scan_body(libz="1.0.0"))
    row = next(r for r in rows(f) if r["deployment_id"] == "d1")
    assert row["accepted_until"] == 60 and row["overdue"] is False
    assert [r["accepted_until"] for r in rows(f, as_of=40) if r["deployment_id"] == "d1"] == [42]
    assert [r["accepted_until"] for r in rows(f, as_of=39) if r["deployment_id"] == "d1"] == \
        [None]


def test_the_planner_sees_acceptances_and_not_withdrawn_advisories():
    f = exposed(libz_fleet())
    assert {r["deployment_id"]: r["accepted_until"] for r in f.open_exposures()} == \
        {"d1": None, "d3": None}
    f.accept("d1", "A1", 10, 2)
    assert {r["deployment_id"]: r["accepted_until"] for r in f.open_exposures()} == \
        {"d1": 10, "d3": None}
    assert [a["advisory_id"] for a in f.advisories_of("plain", "libz")] == ["A1"]
    f.withdraw("A1", 3)
    assert f.open_exposures() == [] and f.advisories_of("plain", "libz") == []


def test_every_new_mutation_leaves_nothing_behind_when_refused():
    f = exposed(libz_fleet())
    f.publish(adv(advisory_id="B", package="libz", day=0))
    snap = f.snapshot()
    for call in (lambda: f.amend("nope", 9, severity=5), lambda: f.withdraw("nope", 9),
                 lambda: f.exploited("nope", 9), lambda: f.accept("d1", "ghost", 12, 9),
                 lambda: f.exploited("B", 9, since=-1 + 0 * 1)):
        try:
            call()
        except ApiError:
            pass
    assert f.snapshot() == snap and f.day == 0


def test_a_snapshot_keeps_everything_stage_4_adds():
    f = exposed(libz_fleet())
    f.amend("A1", 2, severity=95)
    f.scan("d1", 5, scan_body(libz="1.0.0"))
    f.exploited("A1", 5, since=1)
    f.accept("d1", "A1", 20, 6)
    f.scan("d3", 3, scan_body(libz="1.2.0"))           # late
    f.publish(adv(advisory_id="B", package="libz", day=7))
    f.withdraw("B", 8)
    again = Fleet.restore(f.snapshot())
    assert again.snapshot() == f.snapshot()
    for as_of in range(0, 9):
        for known in (None, as_of, 8):
            assert rows(again, as_of=as_of, known=known) == rows(f, as_of=as_of, known=known)
            assert again.summary(as_of=as_of, known=known) == f.summary(as_of=as_of, known=known)
    assert rows(again) == rows(f) and again.advisory("A1") == f.advisory("A1")
    assert again.advisory("B")["advisory"]["withdrawn_day"] == 8


def test_plans_made_lists_the_plans_and_survives_a_snapshot():
    f = exposed(libz_fleet())
    assert f.plans_made() == {}
    f.plan(1, 2)
    f.plan(3, 1)
    made = f.plans_made()
    assert sorted(made) == [1, 3]
    assert set(made[1]) == {"upgrades"}
    assert all(set(u) == {"deployment_id", "ecosystem", "package", "version"}
               for p in made.values() for u in p["upgrades"])
    size = len(made[1]["upgrades"])
    assert size > 0
    made[1]["upgrades"].clear()                            # a copy
    assert len(f.plans_made()[1]["upgrades"]) == size
    again = Fleet.restore(f.snapshot())
    assert again.plans_made() == f.plans_made()


def test_plans_made_since_keeps_only_the_later_days():
    f = exposed(libz_fleet())
    f.plan(1, 2)
    f.plan(3, 1)
    f.plan(5, 1)
    everything = f.plans_made()
    assert sorted(f.plans_made(since=None)) == [1, 3, 5]
    assert sorted(f.plans_made(since=3)) == [3, 5]
    assert sorted(f.plans_made(since=4)) == [5]
    assert f.plans_made(since=6) == {}
    assert f.plans_made(since=-10) == everything
    assert f.plans_made(since=3)[3] == everything[3]
    f.plans_made(since=3)[5]["upgrades"].clear()           # still a copy
    assert f.plans_made()[5] == everything[5]
