"""Stage 4 over HTTP: amendments and withdrawals, exploit flags with `since`, late scans, `known`
reads, acceptances, the checked order of every new request, export and import, restarts and the
import of an export of the frozen stage-3 service.

Same plumbing as test_http_contract.py: a real `python -m app` on a free port, fresh state per
test; the stage-3 service on a free port of its own for the import test.
"""
from __future__ import annotations

import copy
import json

import pytest

from test_http_contract import (FEED, FLEET, HAVE_SERVER, NOBODY, OPS, SCANNER, STAGE, T1,  # noqa: F401
                                T2, Api, Server, api, expect, server, server_b)
from test_http_ecosystems import strip_plain

pytestmark = pytest.mark.skipif(not HAVE_SERVER, reason="app/server.py is not in the tree yet")

STAGE_3 = STAGE.parent / "stage-3"
RANGE = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


def amend(api, advisory_id="A1", day=1, token=FEED, **fields):
    return api.post(token, f"/advisories/{advisory_id}/amendments", {"day": day, **fields})


def withdraw(api, advisory_id="A1", day=1, token=FEED, **kw):
    return api.post(token, f"/advisories/{advisory_id}/withdrawal", {"day": day}, **kw)


def flag(api, advisory_id="A1", day=1, token=FEED, **fields):
    return api.post(token, f"/advisories/{advisory_id}/exploited", {"day": day, **fields})


def accept(api, deployment="d1", advisory="A1", until=40, day=1, token=OPS, **kw):
    return api.post(token, "/acceptances", {"deployment_id": deployment, "advisory_id": advisory,
                                            "until": until, "day": day}, **kw)


def seen(api, **params):
    return [(e["deployment_id"], e["advisory_id"], e["opened_day"]) for e in api.exposures(**params)]


def exposed(api):
    """libz 1.0.0 .. 1.2.0 on day 0, A1 (75) published on day 0; d1 runs 1.0.0, d3 1.1.0, d2
    1.2.0."""
    api.reset()
    api.libz()
    expect(api.advisory(day=0), 201)
    expect(api.scan("d1", 0, {"libz": "1.0.0"}), 200)
    expect(api.scan("d3", 0, {"libz": "1.1.0"}), 200)
    expect(api.scan("d2", 0, {"libz": "1.2.0"}), 200)
    return api


# ------------------------------------------------------------ amendments and withdrawals
def test_an_amendment_answers_with_the_record_and_changes_exposures(api):
    exposed(api)
    got = expect(amend(api, day=3, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}],
                       severity=95), 200).body
    assert got == {"advisory": {
        "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 95,
        "likelihood": 100, "published_day": 0, "exploited_day": None, "amended_day": 3,
        "withdrawn_day": None}}
    assert expect(api.get(OPS, "/advisories/A1"), 200).body == got
    assert seen(api) == [("d1", "A1", 0)]
    assert [e["fix_by"] for e in api.exposures()] == [7]
    assert seen(api, as_of=2) == [("d1", "A1", 0), ("d3", "A1", 0)]
    assert [e["fix_by"] for e in api.exposures(as_of=2)] == [30, 30]
    assert [e["fix_by"] for e in api.exposures(as_of=3)] == [7]
    assert api.summary(as_of=2)["open_exposures"] == 2 and api.summary()["open_exposures"] == 1
    # one field is enough, and the other keeps its value
    got = expect(amend(api, day=4, severity=10), 200).body["advisory"]
    assert got["severity"] == 10 and got["ranges"] == [{"introduced": "1.0.0", "fixed": "1.1.0"}]
    assert got["amended_day"] == 4
    got = expect(amend(api, day=5, ranges=RANGE), 200).body["advisory"]
    assert got["severity"] == 10 and got["ranges"] == RANGE
    assert seen(api) == [("d1", "A1", 0), ("d3", "A1", 5)]     # widened: d3 is exposed again


def test_an_amendment_may_use_the_versions_of_the_advisorys_ecosystem(api):
    api.reset()
    for v in ("1.0", "1.1", "2.0"):
        expect(api.release("libh", v, 0, ecosystem="heron"), 201)
    expect(api.advisory(package="libh", ecosystem="heron",
                        ranges=[{"introduced": None, "fixed": "1.1"}]), 201)
    expect(api.scan("d1", 0, {"heron/libh": "1.0"}), 200)
    assert seen(api) == [("d1", "A1", 0)]
    expect(amend(api, day=2, ranges=[{"introduced": None, "fixed": "1.0"}]), 200)
    assert seen(api) == []
    expect(amend(api, day=3, ranges=[{"introduced": "1.0.0", "fixed": "1.0"}]), 422,
           "validation_failed")                      # "1.0.0" is 1.0 in heron: not older
    expect(amend(api, day=3, ranges=[{"introduced": "1.0", "fixed": "1.1"}]), 200)
    assert seen(api) == [("d1", "A1", 3)]
    expect(amend(api, day=3, ranges=[{"introduced": "x", "fixed": None}]), 422, "validation_failed")


def test_a_withdrawal_ends_exposure_and_every_later_change(api):
    exposed(api)
    got = expect(withdraw(api, day=4), 200).body["advisory"]
    assert got["withdrawn_day"] == 4 and got["amended_day"] is None
    assert api.exposures() == [] and api.summary()["open_exposures"] == 0
    assert seen(api, as_of=3) == [("d1", "A1", 0), ("d3", "A1", 0)]
    assert api.exposures(as_of=4) == []
    for reply in (amend(api, day=5, severity=1), withdraw(api, day=5), flag(api, day=5)):
        expect(reply, 409, "withdrawn")
    assert api.summary()["day"] == 4
    # a scan after the withdrawal opens nothing
    expect(api.scan("d2", 6, {"libz": "1.0.0"}), 200)
    assert api.exposures() == []
    assert expect(api.get(OPS, "/advisories/A1"), 200).body["advisory"]["withdrawn_day"] == 4


def test_the_advisory_record_always_carries_the_new_fields(api):
    api.reset()
    api.libz()
    got = expect(api.advisory(day=2), 201).body["advisory"]
    assert got["amended_day"] is None and got["withdrawn_day"] is None
    got = expect(flag(api, day=3), 200).body["advisory"]
    assert got["amended_day"] is None and got["withdrawn_day"] is None


def test_amendments_and_withdrawals_repeat_their_answers_per_key(api):
    exposed(api)
    first = expect(api.post(FEED, "/advisories/A1/amendments", {"day": 2, "severity": 50},
                            key="am-1"), 200)
    again = api.post(FEED, "/advisories/A1/amendments", {"day": 2, "severity": 50}, key="am-1")
    assert again.same() == first.same()
    expect(api.post(FEED, "/advisories/A1/amendments", {"day": 2, "severity": 51}, key="am-1"),
           409, "idempotency_key_reuse")
    gone = expect(withdraw(api, day=3, key="wd-1"), 200)
    assert withdraw(api, day=3, key="wd-1").same() == gone.same()
    expect(withdraw(api, day=3), 409, "withdrawn")
    # a repeat after the advisory is withdrawn is still the first answer
    assert api.post(FEED, "/advisories/A1/amendments", {"day": 2, "severity": 50},
                    key="am-1").same() == first.same()


# ---------------------------------------------------------------------------- exploit flags
def test_a_flag_may_carry_since(api):
    exposed(api)
    got = expect(flag(api, day=5, since=2), 200).body["advisory"]
    assert got["exploited_day"] == 2
    assert api.summary()["day"] == 5
    assert all(e["exploited"] for e in api.exposures())
    assert [e["exploited"] for e in api.exposures(as_of=1)] == [False, False]
    assert [e["exploited"] for e in api.exposures(as_of=2)] == [True, True]
    assert api.summary(as_of=1)["exploited_open"] == 0
    assert api.summary(as_of=2)["exploited_open"] == 2
    expect(flag(api, day=6), 409, "already_exploited")
    # without since it is the flag's day, as before
    api2 = exposed(api)
    expect(api2.advisory("A2", day=0), 201)
    assert expect(flag(api2, "A2", day=7), 200).body["advisory"]["exploited_day"] == 7


def test_bad_since_values(api):
    exposed(api)
    for bad in (-1, 2, 1.5, "1", None, True, [1]):
        expect(flag(api, day=1, since=bad), 422, "validation_failed")
    expect(flag(api, day=1, since=1, extra=1), 422, "validation_failed")
    assert api.get(OPS, "/advisories/A1").body["advisory"]["exploited_day"] is None
    api.advisory("A2", day=4)
    expect(flag(api, "A2", day=6, since=3), 409, "before_publication")
    assert api.get(OPS, "/advisories/A2").body["advisory"]["exploited_day"] is None
    expect(flag(api, "A2", day=6, since=4), 200)
    expect(flag(api, "A1", day=6, since=1), 200)


# ---------------------------------------------------------------------------- late scans
def test_a_scan_may_be_up_to_14_days_late(api):
    exposed(api)
    expect(api.release("libq", "1.0.0", 30), 201)               # the highest day is 30
    expect(api.scan("d1", 15, {"libz": "1.0.0"}), 409, "stale_time")
    r = expect(api.scan("d3", 16, {"libz": "1.2.0"}), 200)       # 14 behind
    assert r.body["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz",
                                                 "version": "1.2.0"}]
    assert r.body["deployment"]["last_scan_day"] == 16
    assert api.summary()["day"] == 30
    expect(api.change("d1", 29, criticality=2), 409, "stale_time")   # every other request keeps §3
    expect(api.plan(29, 1), 409, "stale_time")
    assert seen(api) == [("d1", "A1", 0)]
    assert seen(api, as_of=15) == [("d1", "A1", 0), ("d3", "A1", 0)]
    assert seen(api, as_of=16) == [("d1", "A1", 0)]
    assert expect(api.get(OPS, "/deployments/d3"), 200).body["deployment"]["last_scan_day"] == 16


def test_a_late_scan_is_in_force_only_until_the_next_later_scan(api):
    exposed(api)
    expect(api.scan("d2", 10, {"libz": "1.2.0"}), 200)
    expect(api.scan("d1", 12, {"libz": "1.2.0"}), 200)
    expect(api.scan("d2", 5, {"libz": "1.0.0"}), 200)           # late, in force from 5 to 10
    d2 = lambda: [(d, a, o) for d, a, o in seen(api, as_of=12) if d == "d2"]
    assert d2() == []
    assert [e for e in seen(api, as_of=7) if e[0] == "d2"] == [("d2", "A1", 5)]
    assert [e for e in seen(api, as_of=10) if e[0] == "d2"] == []
    dep = expect(api.get(OPS, "/deployments/d2"), 200).body["deployment"]
    assert dep["last_scan_day"] == 10 and dep["packages"][0]["version"] == "1.2.0"
    dep = expect(api.get(OPS, "/deployments/d2", params={"as_of": 7}), 200).body["deployment"]
    assert dep["last_scan_day"] == 5 and dep["packages"][0]["version"] == "1.0.0"


def test_a_late_scan_opens_an_exposure_in_the_past(api):
    api.reset()
    api.libz()
    api.advisory(day=0)
    expect(api.scan("d3", 0, {"libz": "1.2.0"}), 200)
    expect(api.scan("d1", 0, {"libz": "1.2.0"}), 200)
    expect(api.scan("d3", 20, {"libz": "1.2.0"}), 200)
    expect(api.scan("d1", 6, {"libz": "1.0.0"}), 200)
    rows = api.exposures()
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in rows] == [("d1", 6, 36)]
    assert seen(api, as_of=6) == [("d1", "A1", 6)] and seen(api, as_of=5) == []
    # as it was known: not before the late scan came in
    assert seen(api, as_of=6, known=6) == []
    assert seen(api, as_of=6, known=19) == []
    assert seen(api, as_of=6, known=20) == [("d1", "A1", 6)]
    assert api.summary(as_of=6, known=6)["open_exposures"] == 0
    assert api.summary(as_of=6, known=20)["open_exposures"] == 1


# --------------------------------------------------------------------------------- known
def test_known_needs_as_of_and_lies_between_as_of_and_the_highest_day(api):
    exposed(api)
    expect(api.scan("d3", 8, {"libz": "1.1.0"}), 200)
    for path in ("/exposures", "/summary"):
        for params in ({"known": 5}, {"as_of": 5, "known": 4}, {"as_of": 5, "known": 9},
                       {"as_of": 5, "known": "x"}, {"as_of": 5, "known": "5.0"},
                       {"as_of": 5, "known": ""}, {"as_of": 5, "known": -1},
                       {"as_of": 9, "known": 5}, {"as_of": 5, "known": 1e1}):
            expect(api.get(OPS, path, params=params), 422, "validation_failed")
        for params in ({"as_of": 5, "known": 5}, {"as_of": 5, "known": 8}, {"as_of": 0, "known": 8}):
            expect(api.get(OPS, path, params=params), 200)
    # the team's own view takes it too
    expect(api.get(T1, "/exposures", params={"as_of": 1, "known": 2}), 200)
    # as_of is read first
    expect(api.get(OPS, "/summary", params={"as_of": 99, "known": "x"}), 422)


def test_known_shows_the_past_as_the_service_knew_it(api):
    exposed(api)
    expect(flag(api, day=5, since=2), 200)
    expect(amend(api, day=6, severity=95), 200)
    expect(api.scan("d3", 3, {"libz": "1.2.0"}), 200)       # a late scan, accepted on day 6
    assert [e["exploited"] for e in api.exposures(as_of=3, known=4)] == [False, False]
    assert [e["exploited"] for e in api.exposures(as_of=3, known=5)] == [True, True]
    assert seen(api, as_of=3, known=4) == [("d1", "A1", 0), ("d3", "A1", 0)]
    assert seen(api, as_of=3, known=5) == [("d1", "A1", 0), ("d3", "A1", 0)]
    assert seen(api, as_of=3, known=6) == [("d1", "A1", 0)]
    assert seen(api, as_of=3) == [("d1", "A1", 0)]
    before = (api.exposures(as_of=3, known=4), api.summary(as_of=3, known=4))
    expect(api.release("libq", "1.0.0", 30), 201)           # more days pass
    expect(api.scan("d1", 20, {"libz": "1.2.0"}), 200)
    assert (api.exposures(as_of=3, known=4), api.summary(as_of=3, known=4)) == before


def test_known_with_the_team_view_and_filters(api):
    exposed(api)
    expect(api.release("libq", "1.0.0", 3), 201)
    mine = api.exposures(T1, as_of=2, known=2)
    assert {e["deployment_id"] for e in mine} <= {"d1", "d3"}
    one = api.exposures(deployment_id="d1", as_of=2, known=2)
    assert [e["deployment_id"] for e in one] == ["d1"]
    page = expect(api.get(OPS, "/exposures", params={"as_of": 2, "known": 2, "limit": 1}), 200).body
    assert page["has_more"] is True and len(page["exposures"]) == 1
    after = f"{page['exposures'][0]['deployment_id']}/{page['exposures'][0]['advisory_id']}"
    page = expect(api.get(OPS, "/exposures", params={"as_of": 2, "known": 2, "after": after}),
                  200).body
    assert [e["deployment_id"] for e in page["exposures"]] == ["d3"]


# --------------------------------------------------------------------------- acceptances
def test_an_acceptance_stops_an_exposure_counting(api):
    exposed(api)
    expect(api.scan("d1", 40, {"libz": "1.0.0"}), 200)
    before = api.summary()
    assert before["overdue"] == 2 and before["risk"] > 0
    got = expect(accept(api, until=50, day=40), 201).body
    assert got == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 40,
                                  "until": 50}}
    by = {e["deployment_id"]: e for e in api.exposures()}
    assert by["d1"]["accepted_until"] == 50 and by["d1"]["overdue"] is False
    assert by["d3"]["accepted_until"] is None and by["d3"]["overdue"] is True
    after = api.summary()
    assert (after["open_exposures"], after["overdue"], after["risk"]) == (2, 1, 1 * 75 * 5)
    assert api.summary(as_of=39)["risk"] == before["risk"]
    assert [e["accepted_until"] for e in api.exposures(as_of=39)] == [None, None]
    assert [e["accepted_until"] for e in api.exposures(T1)] == [50, None]
    assert expect(api.get(T1, "/exposures"), 200).body["exposures"][0]["accepted_until"] == 50


def test_who_may_accept_what(api):
    exposed(api)
    expect(accept(api, token=T1), 201)                       # its own deployment
    expect(accept(api, deployment="d3", token=T1), 201)
    expect(accept(api, token=T2), 404, "not_found")           # another team's
    expect(accept(api, deployment="d2", advisory="A1", token=T2), 409, "not_exposed")
    expect(accept(api, token=FEED), 403, "forbidden")
    expect(accept(api, token=SCANNER), 403, "forbidden")
    expect(accept(api, token="nope"), 401, "unauthenticated")
    expect(accept(api, token=None), 401, "unauthenticated")
    expect(accept(api, deployment="nope"), 404, "not_found")
    expect(accept(api, advisory="nope"), 409, "not_exposed")
    expect(accept(api, deployment="d2"), 409, "not_exposed")        # d2 runs 1.2.0
    expect(accept(api, until=0, day=1), 422, "validation_failed")


def test_acceptance_bodies(api):
    exposed(api)
    good = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 1}
    for change in ({"until": "9"}, {"until": 9.5}, {"until": None}, {"until": True},
                   {"day": -1}, {"day": "1"}, {"deployment_id": 1}, {"advisory_id": ""},
                   {"until": 0}):
        expect(api.post(OPS, "/acceptances", {**good, **change}), 422, "validation_failed")
    for key in good:
        body = dict(good)
        body.pop(key)
        expect(api.post(OPS, "/acceptances", body), 422, "validation_failed")
    expect(api.post(OPS, "/acceptances", {**good, "extra": 1}), 422, "validation_failed")
    expect(api.post(OPS, "/acceptances", raw="{"), 422, "validation_failed")
    expect(api.post(OPS, "/acceptances", [good]), 422, "validation_failed")
    assert api.summary()["day"] == 0
    expect(api.post(OPS, "/acceptances", {**good, "until": 1}), 201)      # until may equal day


def test_an_acceptance_is_idempotent(api):
    exposed(api)
    first = expect(accept(api, key="acc-1"), 201)
    assert accept(api, key="acc-1").same() == first.same()
    expect(accept(api, until=41, key="acc-1"), 409, "idempotency_key_reuse")
    # another acceptance of the same pair with another key is a second acceptance
    expect(accept(api, until=60, key="acc-2"), 201)
    assert [e["accepted_until"] for e in api.exposures() if e["deployment_id"] == "d1"] == [60]
    # a repeat after the exposure closed still answers as it did
    expect(api.scan("d1", 3, {"libz": "1.2.0"}), 200)
    assert accept(api, key="acc-1").same() == first.same()
    expect(accept(api, until=70, day=3), 409, "not_exposed")


def test_the_highest_until_covering_the_day_wins_and_it_ends(api):
    exposed(api)
    expect(api.scan("d1", 40, {"libz": "1.0.0"}), 200)
    expect(accept(api, until=42, day=40), 201)
    expect(accept(api, until=60, day=41), 201)
    row = lambda **p: [e for e in api.exposures(**p) if e["deployment_id"] == "d1"][0]
    assert row()["accepted_until"] == 60
    assert row(as_of=40)["accepted_until"] == 42
    assert row(as_of=39)["accepted_until"] is None and row(as_of=39)["overdue"] is True
    expect(api.scan("d1", 61, {"libz": "1.0.0"}), 200)
    assert row()["accepted_until"] is None and row()["overdue"] is True


def test_an_accepted_exposure_is_left_off_a_plan(api):
    api.reset()
    api.libz()
    api.advisory(day=0)
    expect(api.scan("d3", 0, {"libz": "1.0.0"}), 200)
    plan = expect(api.plan(1, 1), 201).body["plan"]
    assert [(u["deployment_id"], u["version"]) for u in plan["upgrades"]] == [("d3", "1.2.0")]
    expect(accept(api, deployment="d3", until=2, day=2), 201)
    plan = expect(api.plan(2, 1), 201).body["plan"]
    assert plan["upgrades"] == []
    expect(api.scan("d3", 3, {"libz": "1.0.0"}), 200)
    expect(accept(api, deployment="d3", until=3, day=3), 201)       # accepted on day 3 only
    assert expect(api.plan(3, 1), 201).body["plan"]["upgrades"] == []
    plan = expect(api.plan(4, 1), 201).body["plan"]
    assert [(u["deployment_id"], u["version"]) for u in plan["upgrades"]] == [("d3", "1.2.0")]


def test_a_withdrawn_advisory_is_left_off_a_plan(api):
    exposed(api)
    expect(withdraw(api, day=1), 200)
    assert expect(api.plan(2, 5), 201).body["plan"]["upgrades"] == []


# ------------------------------------------------------------------------------ the order
def test_every_new_request_checks_in_the_documented_order(api):
    exposed(api)
    expect(api.advisory("A2", day=0), 201)
    expect(api.release("libq", "1.0.0", 30), 201)               # the highest day is 30
    amendment = ("/advisories/A1/amendments", FEED)
    withdrawal = ("/advisories/A2/withdrawal", FEED)
    acceptance = ("/acceptances", OPS)
    for (path, token), wrong in ((amendment, SCANNER), (withdrawal, SCANNER),
                                 (acceptance, FEED)):
        expect(api.post(None, path, {"day": 30}), 401, "unauthenticated")
        expect(api.post("nope", path, {"day": 30}), 401, "unauthenticated")
        expect(api.post(wrong, path, {"bad": 1}), 403, "forbidden")      # permission before body
        expect(api.post(token, path, {"bad": 1}), 422, "validation_failed")
    # the repeated key comes before stale_time, which comes before the state of the thing asked
    a_body = {"day": 30, "severity": 5}
    expect(api.post(FEED, amendment[0], a_body, key="K-a"), 200)
    expect(api.post(FEED, amendment[0], dict(a_body, day=28), key="K-a"), 409,
           "idempotency_key_reuse")
    expect(api.post(FEED, withdrawal[0], {"day": 30}, key="K-w"), 200)
    expect(api.post(FEED, withdrawal[0], {"day": 28}, key="K-w"), 409, "idempotency_key_reuse")
    c_body = {"deployment_id": "d1", "advisory_id": "A1", "until": 50, "day": 30}
    expect(api.post(OPS, "/acceptances", c_body, key="K-c"), 201)
    expect(api.post(OPS, "/acceptances", dict(c_body, day=28), key="K-c"), 409,
           "idempotency_key_reuse")
    # stale_time before the state: A2 is withdrawn and not exposed to anyone
    expect(api.post(FEED, withdrawal[0], {"day": 29}), 409, "stale_time")
    expect(api.post(FEED, withdrawal[0], {"day": 30}), 409, "withdrawn")
    expect(api.post(FEED, "/advisories/A2/amendments", {"day": 29, "severity": 1}), 409,
           "stale_time")
    expect(api.post(FEED, "/advisories/A2/amendments", {"day": 30, "severity": 1}), 409,
           "withdrawn")
    expect(api.post(OPS, "/acceptances", dict(c_body, advisory_id="A2", day=29)), 409,
           "stale_time")                                       # not_exposed comes after it
    expect(api.post(OPS, "/acceptances", dict(c_body, deployment_id="d9")), 404, "not_found")
    expect(api.post(OPS, "/acceptances", dict(c_body, advisory_id="A2")), 409, "not_exposed")
    # the validation of the body comes before the state too
    expect(api.post(FEED, "/advisories/A2/amendments", {"day": 30}), 422, "validation_failed")
    expect(api.post(OPS, "/acceptances", dict(c_body, until=1, deployment_id="d9")), 422,
           "validation_failed")


def test_the_path_id_is_checked_before_the_body(api):
    exposed(api)
    for path in ("/advisories/nope/amendments", "/advisories/nope/withdrawal",
                 "/advisories/nope/exploited"):
        expect(api.post(FEED, path, {"bad": 1}), 404, "not_found")
        expect(api.post(FEED, path, {"day": 1, "severity": 5}), 404, "not_found")
    expect(amend(api, day=1), 422, "validation_failed")                  # nothing to amend
    for fields in ({"severity": 101}, {"severity": -1}, {"severity": "5"}, {"severity": 5.5},
                   {"ranges": []}, {"ranges": "x"}, {"ranges": [{"introduced": "1.0.0"}]},
                   {"ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
                   {"ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}]}, {"extra": 1},
                   {"ranges": None}, {"severity": None}):
        expect(amend(api, day=1, **fields), 422, "validation_failed")
    expect(api.post(FEED, "/advisories/A1/withdrawal", {"day": 1, "extra": 1}), 422)
    expect(api.post(FEED, "/advisories/A1/withdrawal", {}), 422)
    expect(api.post(FEED, "/advisories/A1/withdrawal", raw="{"), 422)
    expect(api.get(OPS, "/advisories/A1"), 200)
    assert api.get(OPS, "/advisories/A1").body["advisory"]["amended_day"] is None


def test_a_refused_request_leaves_nothing_behind(api):
    exposed(api)
    before = (api.exposures(), api.summary(), api.get(OPS, "/advisories/A1").body)
    expect(amend(api, day=1), 422)
    expect(amend(api, "nope", day=1, severity=1), 404)
    expect(accept(api, deployment="d2"), 409)
    expect(flag(api, day=1, since=5), 422)
    assert (api.exposures(), api.summary(), api.get(OPS, "/advisories/A1").body) == before


# ---------------------------------------------------------- export, import and restarts
def quarter(api):
    """Everything stage 4 adds, over a few days, to be exported and read back."""
    exposed(api)
    expect(api.advisory("A2", day=1, severity=45), 201)
    expect(api.scan("d1", 1, {"libz": "1.0.0"}), 200)
    expect(amend(api, day=3, severity=95), 200)
    expect(flag(api, day=4, since=2), 200)
    expect(api.scan("d3", 2, {"libz": "1.2.0"}), 200)
    expect(accept(api, until=40, day=5), 201)
    expect(api.release("libq", "1.0.0", 9), 201)
    expect(api.scan("d2", 6, {"libz": "1.0.0"}), 200)
    expect(withdraw(api, "A2", day=9), 200)
    expect(api.plan(9, 3), 201)


def readings(api, highest=9):
    out = {"now": (api.exposures(), api.summary()),
           "team": api.exposures(T1), "advisories": [api.get(OPS, f"/advisories/{a}").body
                                                    for a in ("A1", "A2")],
           "deployments": [api.get(OPS, f"/deployments/{d}").body for d in ("d1", "d2", "d3")]}
    for as_of in range(0, highest + 1):
        for known in (None, as_of, min(highest, as_of + 3), highest):
            params = {"as_of": as_of, **({} if known is None else {"known": known})}
            out[(as_of, known)] = (api.exposures(**params), api.summary(**params))
        out[("dep", as_of)] = [api.get(OPS, f"/deployments/{d}", params={"as_of": as_of}).body
                               for d in ("d1", "d2", "d3")]
    return out


def test_an_export_of_a_stage_4_quarter_imports_and_reads_the_same(api, server_b):
    quarter(api)
    before = readings(api)
    doc = expect(api.call("GET", "/_test/export"), 200).body
    assert doc["version"] == 4
    other = Api(server_b)
    other.reset(dict(FLEET, ops_token="another-ops"))
    expect(other.call("POST", "/_test/import", body=doc, key=None), 204)
    assert readings(other) == before
    # and it goes on: a late scan, an acceptance and a withdrawal are all still understood
    expect(other.scan("d1", 9, {"libz": "1.2.0"}), 200)
    expect(withdraw(other, "A1", day=10), 200)
    assert other.exposures() == []
    assert api.exposures() != []


def test_a_stage_4_quarter_survives_a_kill(tmp_path):
    srv = Server(data_dir=str(tmp_path))
    srv.start()
    try:
        handle = Api(srv)
        quarter(handle)
        before = readings(handle)
        srv.kill()
        srv.start()
        handle = Api(srv)
        assert readings(handle) == before
        expect(withdraw(handle, "A1", day=10), 200)                     # and it goes on
        assert handle.exposures() == []
    finally:
        srv.stop()


def test_an_edited_stage_4_export_is_refused_and_changes_nothing(api, server_b):
    quarter(api)
    doc = expect(api.call("GET", "/_test/export"), 200).body
    other = Api(server_b)
    other.reset(dict(FLEET, ops_token="another-ops"))
    expect(other.call("POST", "/_test/import", body=doc, key=None), 204)
    before = readings(other)
    edited = copy.deepcopy(doc)
    edited["records"][len(edited["records"]) // 2]["req"] = {"day": 1}
    expect(other.call("POST", "/_test/import", raw=json.dumps(edited), key=None), 422)
    expect(other.call("POST", "/_test/import", raw=json.dumps({**doc, "day": 2}), key=None), 422)
    assert readings(other) == before


# ------------------------------------------------------------ the import of a stage-3 export
@pytest.fixture
def stage_3():
    if not (STAGE_3 / "app" / "server.py").exists():
        pytest.skip("stage-3/ is not beside stage-4/")
    srv = Server()
    srv.start(cwd=STAGE_3)
    handle = Api(srv)
    handle.reset()
    yield handle
    srv.stop()


def test_a_stage_3_export_continues_in_stage_4(api, stage_3):
    log = []

    def say(method, path, token, body, key):
        r = stage_3.call(method, path, token, body, key=key)
        log.append((method, path, token, body, key, r.same()))
        return r

    for v in ("1.0.0", "1.1.0", "1.2.0"):
        say("POST", "/releases", FEED, {"package": "libz", "version": v, "day": 0}, f"r-{v}")
    say("POST", "/advisories", FEED, {"advisory_id": "A1", "package": "libz", "severity": 75,
                                      "likelihood": 100, "ranges": RANGE, "day": 1}, "a1")
    say("POST", "/deployments/d1/scans", SCANNER,
        {"day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")
    say("POST", "/deployments/d3/scans", SCANNER,
        {"day": 20, "packages": [{"package": "libz", "version": "1.1.0"}]}, "s2")
    say("POST", "/advisories/A1/exploited", FEED, {"day": 21}, "e1")
    say("POST", "/plans", OPS, {"day": 22, "slots": 1}, "p1")
    doc = expect(stage_3.call("GET", "/_test/export"), 200).body
    assert doc["version"] == 3
    old = (stage_3.exposures(), stage_3.summary())
    api.reset(dict(FLEET, ops_token="a-different-ops-token"))
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    for method, path, token, body, key, first in log:
        again = api.call(method, path, token, body, key=key)
        assert again.same() == first, (method, path, again, first)
    now = (strip_plain(api.exposures()), strip_plain(api.summary()))
    assert now[1] == strip_plain(old[1])
    assert now[0] == strip_plain(old[0])
    assert all(e["accepted_until"] is None for e in api.exposures())
    adv = expect(api.get(OPS, "/advisories/A1"), 200).body["advisory"]
    assert adv["amended_day"] is None and adv["withdrawn_day"] is None
    # a scan before the highest day the document records is stale; the stage-3 rule is gone
    expect(api.scan("d2", 21, {"libz": "1.0.0"}), 409, "stale_time")
    expect(api.scan("d2", 22, {"libz": "1.0.0"}), 200)
    # known must also be at least that day; reads of before the export are not readable
    ops = OPS
    expect(api.get(ops, "/summary", params={"as_of": 22, "known": 21}), 422)
    expect(api.get(ops, "/summary", params={"as_of": 22, "known": 22}), 200)
    expect(api.get(ops, "/summary", params={"as_of": 21}), 422)
    # late scans are accepted from then on, and everything new works
    expect(api.scan("d3", 8 + 14, {"libz": "1.1.0"}), 200)
    expect(api.post(FEED, "/advisories/A1/amendments", {"day": 23, "severity": 10}), 200)
    expect(api.post(ops, "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                          "until": 30, "day": 23}), 201)
    assert {e["deployment_id"]: e["accepted_until"] for e in
            api.get(ops, "/exposures").body["exposures"]}["d1"] == 30
