"""Stage 4 on the server: amendments, withdrawals, late exploit flags, accepted risk, late scans,
`known`, export version 4 and imports of the earlier services' exports."""
import copy
import json
import os

import pytest

import test_server_http as http
from test_server_http import Process, free_port
from test_server_support import FEED, OPS, SCANNER, Api, reset_body, seeded

T1, T2 = "team-token-t1", "team-token-t2"
RANGE = {"introduced": "1.0.0", "fixed": "1.1.0"}


@pytest.fixture
def api(tmp_path):
    """libz 1.0.0 to 1.2.0, A1 (75, covering 1.0.0 up to 1.2.0), d1 (team t1) running 1.0.0."""
    return seeded(tmp_path)


def advisory(api, advisory_id="A1"):
    status, out = api.get(f"/advisories/{advisory_id}", OPS)
    assert status == 200
    return out["advisory"]


def rows(api, query="", token=OPS):
    status, out = api.get("/exposures" + query, token)
    assert status == 200, out
    return out["exposures"]


def ids(listing):
    return [(r["deployment_id"], r["advisory_id"]) for r in listing]


def move_to(api, day, token=FEED):
    """Accept a request of that day, so it is the highest accepted day."""
    status, _ = api.post("/releases", {"package": "tick", "version": f"1.{day}.0", "day": day},
                         token)
    assert status == 201


def scan(api, deployment, day, version, token=SCANNER):
    return api.post(f"/deployments/{deployment}/scans", {"day": day, "packages": [
        {"package": "libz", "version": version}]}, token)


def raw(api, method, path, body, token, key):
    """The status and the exact bytes of an answer."""
    return api.service.handle(method, path, {"authorization": f"Bearer {token}",
                                             "idempotency-key": key},
                              json.dumps(body).encode())[:2]


# ---- amendments ---------------------------------------------------------------------------

def test_a_fresh_advisory_shows_no_amendment_and_no_withdrawal(api):
    record = advisory(api)
    assert record["amended_day"] is None and record["withdrawn_day"] is None


def test_an_amendment_sets_the_new_values_and_the_day(api):
    status, out = api.post("/advisories/A1/amendments", {"day": 3, "severity": 90}, FEED)
    assert status == 200
    assert out["advisory"]["severity"] == 90
    assert out["advisory"]["ranges"] == [{"introduced": "1.0.0", "fixed": "1.2.0"}]
    assert (out["advisory"]["amended_day"], out["advisory"]["withdrawn_day"]) == (3, None)
    status, out = api.post("/advisories/A1/amendments", {"day": 4, "ranges": [RANGE]}, FEED)
    assert status == 200 and out["advisory"]["severity"] == 90
    assert out["advisory"]["ranges"] == [RANGE] and out["advisory"]["amended_day"] == 4
    both = {"day": 5, "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 10}
    assert api.post("/advisories/A1/amendments", both, FEED)[0] == 200
    assert advisory(api)["severity"] == 10 and advisory(api)["amended_day"] == 5


def test_an_amendment_moves_what_is_exposed_from_its_day(api):
    assert scan(api, "d2", 1, "1.1.0")[0] == 200
    assert ids(rows(api)) == [("d1", "A1"), ("d2", "A1")]
    assert api.post("/advisories/A1/amendments", {"day": 3, "ranges": [RANGE]}, FEED)[0] == 200
    assert ids(rows(api)) == [("d1", "A1")]
    assert ids(rows(api, "?as_of=2")) == [("d1", "A1"), ("d2", "A1")]
    assert ids(rows(api, "?as_of=3")) == [("d1", "A1")]
    assert rows(api)[0]["opened_day"] == 0
    # an amendment is never news about a day before it: what was known at the end of day 2 or 3
    assert ids(rows(api, "?as_of=2&known=2")) == [("d1", "A1"), ("d2", "A1")]
    assert ids(rows(api, "?as_of=2&known=3")) == [("d1", "A1"), ("d2", "A1")]
    assert ids(rows(api, "?as_of=3&known=3")) == [("d1", "A1")]


def test_a_new_severity_moves_fix_by_on_the_day_read(api):
    before = rows(api)[0]["fix_by"]
    assert api.post("/advisories/A1/amendments", {"day": 3, "severity": 100}, FEED)[0] == 200
    assert rows(api)[0]["fix_by"] < before
    assert rows(api, "?as_of=2")[0]["fix_by"] == before
    assert api.post("/advisories/A1/amendments", {"day": 4, "severity": 0}, FEED)[0] == 200
    assert rows(api)[0]["fix_by"] > before


@pytest.mark.parametrize("body", [
    {}, {"day": 3}, {"severity": 5}, {"day": 3, "ranges": []}, {"day": 3, "ranges": "x"},
    {"day": 3, "ranges": [{"introduced": "1.0.0"}]},
    {"day": 3, "ranges": [{"introduced": "1.1.0", "fixed": "1.0.0"}]},
    {"day": 3, "ranges": [{"introduced": "1.0", "fixed": "1.1.0"}]},
    {"day": 3, "ranges": [{**RANGE, "x": 1}]}, {"day": 3, "ranges": [RANGE] * 11},
    {"day": 3, "severity": 101}, {"day": 3, "severity": -1}, {"day": 3, "severity": "5"},
    {"day": 3, "severity": 5.5}, {"day": 3, "severity": True}, {"day": -1, "severity": 5},
    {"day": "3", "severity": 5}, {"day": 3, "severity": 5, "likelihood": 5},
    {"day": 3, "severity": 5, "package": "libz"}, {"day": 3, "ranges": None},
    {"day": 3, "severity": None}, [], "x", None])
def test_a_bad_amendment_is_422_and_changes_nothing(api, body):
    before = advisory(api)
    status, out = api.post("/advisories/A1/amendments", body, FEED)
    assert (status, out["error"]["code"]) == (422, "validation_failed")
    assert advisory(api) == before


def test_amendment_ranges_are_written_in_the_ecosystem_of_the_advisory(api):
    for version in ("1.0.0", "1.1.0-rc.1", "1.1.0"):
        api.post("/releases", {"ecosystem": "wren", "package": "wlib", "version": version,
                               "day": 0}, FEED)
    api.post("/advisories", {"advisory_id": "W1", "ecosystem": "wren", "package": "wlib",
                             "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                             "severity": 50, "likelihood": 1, "day": 0}, FEED)
    good = {"introduced": "1.0.0", "fixed": "1.1.0-rc.1"}
    assert api.post("/advisories/W1/amendments", {"day": 1, "ranges": [good]}, FEED)[0] == 200
    # the plain ecosystem does not know pre-release spellings like this one
    assert api.post("/advisories/A1/amendments", {"day": 1, "ranges": [good]}, FEED)[0] == 422


def test_the_order_of_checks_of_an_amendment(api):
    body = {"day": 3, "severity": 20}
    path = "/advisories/A1/amendments"
    assert api.call("POST", path, body)[1]["error"]["code"] == "unauthenticated"
    for token in (SCANNER, OPS, T1):
        assert api.post(path, body, token)[1]["error"]["code"] == "forbidden"
    assert api.post("/advisories/NOPE/amendments", {"x": 1}, FEED)[1]["error"]["code"] == "not_found"
    assert api.post("/advisories/NOPE/amendments", body, SCANNER)[1]["error"]["code"] == "forbidden"
    assert api.call("POST", path, {"day": 3}, FEED, key="k")[0] == 422
    assert api.call("POST", path, body, FEED, key=None)[0] == 422
    assert api.call("POST", path, body, FEED, key="")[0] == 422
    first = api.post(path, body, FEED, key="same")
    assert first[0] == 200
    assert api.post(path, body, FEED, key="same") == first                  # a repeated key
    status, out = api.post(path, {"day": 3, "severity": 21}, FEED, key="same")
    assert (status, out["error"]["code"]) == (409, "idempotency_key_reuse")
    status, out = api.post(path, {"day": 2, "severity": 22}, FEED)
    assert (status, out["error"]["code"]) == (409, "stale_time")
    assert api.post("/advisories/A1/withdrawal", {"day": 5}, FEED)[0] == 200
    status, out = api.post(path, {"day": 6, "severity": 5}, FEED)
    assert (status, out["error"]["code"]) == (409, "withdrawn")
    status, out = api.post(path, {"day": 4, "severity": 5}, FEED)
    assert (status, out["error"]["code"]) == (409, "stale_time")          # stale before the state


def test_an_amendment_repeated_with_its_key_is_the_stored_answer(api):
    body = {"day": 3, "severity": 20}
    first = raw(api, "POST", "/advisories/A1/amendments", body, FEED, "k1")
    api.post("/advisories/A1/amendments", {"day": 4, "severity": 30}, FEED)
    assert raw(api, "POST", "/advisories/A1/amendments", body, FEED, "k1") == first
    assert advisory(api)["severity"] == 30


# ---- withdrawals --------------------------------------------------------------------------

def test_a_withdrawal_exposes_nothing_from_its_day(api):
    status, out = api.post("/advisories/A1/withdrawal", {"day": 4}, FEED)
    assert status == 200
    assert (out["advisory"]["withdrawn_day"], out["advisory"]["amended_day"]) == (4, None)
    assert advisory(api)["withdrawn_day"] == 4
    assert rows(api) == []
    assert ids(rows(api, "?as_of=3")) == [("d1", "A1")]
    assert rows(api, "?as_of=4") == []
    assert api.get("/summary", OPS)[1]["open_exposures"] == 0
    assert ids(rows(api, "?as_of=4&known=4")) == []
    move_to(api, 8)
    assert ids(rows(api, "?as_of=4&known=7")) == []
    assert ids(rows(api, "?as_of=3&known=7")) == [("d1", "A1")]


def test_a_second_withdrawal_and_every_use_of_a_withdrawn_advisory_is_409(api):
    assert api.post("/advisories/A1/withdrawal", {"day": 4}, FEED)[0] == 200
    for path, body in (("/advisories/A1/withdrawal", {"day": 5}),
                       ("/advisories/A1/amendments", {"day": 5, "severity": 1}),
                       ("/advisories/A1/exploited", {"day": 5}),
                       ("/advisories/A1/exploited", {"day": 5, "since": 3})):
        status, out = api.post(path, body, FEED)
        assert (status, out["error"]["code"]) == (409, "withdrawn"), path
    assert advisory(api)["withdrawn_day"] == 4 and advisory(api)["exploited_day"] is None


@pytest.mark.parametrize("body", [{}, {"day": -1}, {"day": "4"}, {"day": 4, "severity": 1},
                                  {"day": 4, "since": 1}, [], None, {"day": 4.5}])
def test_a_bad_withdrawal_is_422(api, body):
    status, out = api.post("/advisories/A1/withdrawal", body, FEED)
    assert (status, out["error"]["code"]) == (422, "validation_failed")
    assert advisory(api)["withdrawn_day"] is None


def test_the_order_of_checks_of_a_withdrawal(api):
    path = "/advisories/A1/withdrawal"
    assert api.call("POST", path, {"day": 3})[0] == 401
    assert api.post(path, {"day": 3}, OPS)[0] == 403
    assert api.post("/advisories/NOPE/withdrawal", {"day": 3}, FEED)[0] == 404
    assert api.call("POST", path, {"day": 3}, FEED, key=None)[0] == 422
    move_to(api, 6)
    status, out = api.post(path, {"day": 5}, FEED)
    assert (status, out["error"]["code"]) == (409, "stale_time")
    first = api.post(path, {"day": 6}, FEED, key="w")
    assert first[0] == 200 and api.post(path, {"day": 6}, FEED, key="w") == first


# ---- exploits found late ----------------------------------------------------------------------

def test_a_flag_may_say_since_when(api):
    status, out = api.post("/advisories/A1/exploited", {"day": 5, "since": 2}, FEED)
    assert (status, out["advisory"]["exploited_day"]) == (200, 2)
    assert advisory(api)["exploited_day"] == 2
    assert [r["exploited"] for r in rows(api, "?as_of=1")] == [False]
    assert [r["exploited"] for r in rows(api, "?as_of=2")] == [True]


def test_a_flag_without_since_is_the_day_of_the_flag(api):
    status, out = api.post("/advisories/A1/exploited", {"day": 5}, FEED)
    assert (status, out["advisory"]["exploited_day"]) == (200, 5)


def test_since_may_be_zero_the_day_of_the_flag_or_the_publication_day(api):
    for n in range(2):
        assert api.post("/advisories", {"advisory_id": f"B{n}", "package": "libz", "ranges": [
            {"introduced": None, "fixed": "1.2.0"}], "severity": 1, "likelihood": 1, "day": 0},
            FEED)[0] == 201
    for n, since in enumerate((0, 5)):
        assert api.post(f"/advisories/B{n}/exploited", {"day": 5, "since": since},
                        FEED)[1]["advisory"]["exploited_day"] == since


@pytest.mark.parametrize("since", [-1, 6, "2", 2.0, 2.5, True, None, [], {}, 10 ** 20])
def test_a_bad_since_is_422(api, since):
    status, out = api.post("/advisories/A1/exploited", {"day": 5, "since": since}, FEED)
    assert (status, out["error"]["code"]) == (422, "validation_failed")
    assert advisory(api)["exploited_day"] is None


def test_since_before_publication_is_409(api):
    assert api.post("/advisories", {"advisory_id": "L", "package": "libz", "ranges": [
        {"introduced": None, "fixed": "1.2.0"}], "severity": 1, "likelihood": 1, "day": 4},
        FEED)[0] == 201
    status, out = api.post("/advisories/L/exploited", {"day": 6, "since": 3}, FEED)
    assert (status, out["error"]["code"]) == (409, "before_publication")
    assert api.post("/advisories/L/exploited", {"day": 6, "since": 4}, FEED)[0] == 200
    status, out = api.post("/advisories/L/exploited", {"day": 7, "since": 5}, FEED)
    assert status == 409 and out["error"]["code"] == "already_exploited"


def test_the_order_of_checks_of_a_late_flag(api):
    path = "/advisories/A1/exploited"
    move_to(api, 6)
    assert api.post(path, {"day": 7, "since": 9}, FEED)[0] == 422             # body first
    assert api.post(path, {"day": 5, "since": 2}, FEED)[1]["error"]["code"] == "stale_time"
    first = api.post(path, {"day": 7, "since": 2}, FEED, key="e")
    assert first[0] == 200 and api.post(path, {"day": 7, "since": 2}, FEED, key="e") == first
    assert api.post(path, {"day": 7, "since": 3}, FEED, key="e")[1]["error"]["code"] \
        == "idempotency_key_reuse"


# ---- accepted risk ------------------------------------------------------------------------

def accept(api, token=OPS, deployment="d1", advisory_id="A1", until=10, day=3, **kw):
    return api.post("/acceptances", {"deployment_id": deployment, "advisory_id": advisory_id,
                                     "until": until, "day": day}, token, **kw)


def test_an_acceptance_weighs_the_exposure_nothing_until_its_day(api):
    status, out = accept(api, T1)
    assert (status, out) == (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1",
                                                  "from": 3, "until": 10}})
    row = rows(api)[0]
    assert row["accepted_until"] == 10 and row["overdue"] is False
    assert api.get("/summary", OPS)[1]["risk"] == 0
    assert api.get("/summary", OPS)[1]["open_exposures"] == 1
    assert api.get("/summary?as_of=2", OPS)[1]["risk"] == 3 * 75
    assert rows(api, "?as_of=2")[0]["accepted_until"] is None
    assert rows(api, "?as_of=3")[0]["accepted_until"] == 10
    move_to(api, 10)
    assert rows(api)[0]["accepted_until"] == 10 and api.get("/summary", OPS)[1]["risk"] == 0
    move_to(api, 11)
    assert rows(api)[0]["accepted_until"] is None
    assert api.get("/summary", OPS)[1]["risk"] == 3 * 75


def test_the_highest_until_covering_the_day_is_shown(api):
    assert accept(api, until=10, day=3)[0] == 201
    assert accept(api, until=20, day=4)[0] == 201
    assert accept(api, until=6, day=5)[0] == 201
    assert rows(api, "?as_of=3")[0]["accepted_until"] == 10
    assert rows(api, "?as_of=4")[0]["accepted_until"] == 20
    assert rows(api)[0]["accepted_until"] == 20
    assert accept(api, until=5, day=5)[1]["acceptance"]["from"] == 5


def test_an_acceptance_with_until_equal_to_day_is_for_that_day(api):
    assert accept(api, until=3, day=3)[0] == 201
    assert rows(api)[0]["accepted_until"] == 3
    move_to(api, 4)
    assert rows(api)[0]["accepted_until"] is None


def test_an_acceptance_is_seen_by_the_owning_team_and_by_nobody_else_s_rows(api):
    assert accept(api)[0] == 201
    assert rows(api, token=T1)[0]["accepted_until"] == 10
    assert rows(api, token=T2) == []


def test_a_team_accepts_for_its_own_deployments_only(api):
    assert scan(api, "d2", 0, "1.0.0")[0] == 200          # d2 belongs to the other team
    status, out = accept(api, T1, deployment="d2")
    assert (status, out["error"]["code"]) == (404, "not_found")
    status, out = accept(api, T2, deployment="d1")
    assert (status, out["error"]["code"]) == (404, "not_found")
    assert accept(api, T2, deployment="d2")[0] == 201
    assert accept(api, OPS, deployment="d1")[0] == 201
    status, out = accept(api, OPS, deployment="nowhere")
    assert (status, out["error"]["code"]) == (404, "not_found")


def test_an_exposure_that_does_not_hold_cannot_be_accepted(api):
    for deployment, advisory_id in (("d2", "A1"), ("d1", "NOPE"), ("d1", "a1")):
        status, out = accept(api, OPS, deployment=deployment, advisory_id=advisory_id)
        assert (status, out["error"]["code"]) == (409, "not_exposed"), (deployment, advisory_id)
    assert scan(api, "d1", 1, "1.2.0")[0] == 200            # fixed: nothing is open any more
    status, out = accept(api, OPS, day=2)
    assert (status, out["error"]["code"]) == (409, "not_exposed")
    assert api.post("/advisories/A1/withdrawal", {"day": 3}, FEED)[0] == 200
    assert accept(api, OPS, day=3)[1]["error"]["code"] == "not_exposed"


@pytest.mark.parametrize("body", [
    {}, {"deployment_id": "d1", "advisory_id": "A1", "until": 10},
    {"deployment_id": "d1", "advisory_id": "A1", "day": 3},
    {"deployment_id": "d1", "until": 10, "day": 3}, {"advisory_id": "A1", "until": 10, "day": 3},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 2, "day": 3},
    {"deployment_id": "d1", "advisory_id": "A1", "until": "10", "day": 3},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 10.5, "day": 3},
    {"deployment_id": "d1", "advisory_id": "A1", "until": None, "day": 3},
    {"deployment_id": "d1", "advisory_id": "A1", "until": True, "day": 3},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": -1},
    {"deployment_id": 1, "advisory_id": "A1", "until": 10, "day": 3},
    {"deployment_id": "d1", "advisory_id": 1, "until": 10, "day": 3},
    {"deployment_id": "d 1", "advisory_id": "A1", "until": 10, "day": 3},
    {"deployment_id": "d1", "advisory_id": "A/1", "until": 10, "day": 3},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 3, "reason": "x"},
    {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 3, "from": 3}, [], "x",
    None])
def test_a_bad_acceptance_is_422(api, body):
    status, out = api.post("/acceptances", body, OPS)
    assert (status, out["error"]["code"]) == (422, "validation_failed")
    assert rows(api)[0]["accepted_until"] is None


def test_the_order_of_checks_of_an_acceptance(api):
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 3}
    assert api.call("POST", "/acceptances", body)[1]["error"]["code"] == "unauthenticated"
    for token in (FEED, SCANNER):
        assert api.post("/acceptances", body, token)[1]["error"]["code"] == "forbidden"
    # the body and the key header before the deployment is looked up
    assert api.post("/acceptances", {**body, "deployment_id": "zz", "until": 1}, OPS)[0] == 422
    assert api.call("POST", "/acceptances", {**body, "deployment_id": "zz"}, OPS,
                    key=None)[0] == 422
    assert api.post("/acceptances", {**body, "deployment_id": "zz"}, OPS)[0] == 404
    assert api.post("/acceptances", body, T2)[0] == 404
    move_to(api, 5)
    status, out = api.post("/acceptances", body, OPS)
    assert (status, out["error"]["code"]) == (409, "stale_time")
    status, out = api.post("/acceptances", {**body, "advisory_id": "NOPE", "day": 2}, OPS)
    assert (status, out["error"]["code"]) == (409, "stale_time")      # stale before the state
    status, out = api.post("/acceptances", {**body, "advisory_id": "NOPE", "day": 5}, OPS)
    assert (status, out["error"]["code"]) == (409, "not_exposed")


def test_an_acceptance_repeated_with_its_key_is_the_stored_answer(api):
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 3}
    first = raw(api, "POST", "/acceptances", body, T1, "acc")
    assert first[0] == 201
    assert raw(api, "POST", "/acceptances", body, T1, "acc") == first
    assert raw(api, "POST", "/acceptances", body, OPS, "acc")[0] == 201     # another caller's key
    status, out = api.post("/acceptances", {**body, "until": 11}, T1, key="acc")
    assert (status, out["error"]["code"]) == (409, "idempotency_key_reuse")
    assert scan(api, "d1", 5, "1.2.0")[0] == 200
    assert raw(api, "POST", "/acceptances", body, T1, "acc") == first     # even though it is
    #                                                                        no longer exposed


def test_a_plan_leaves_an_accepted_exposure_alone(api):
    assert accept(api, day=1)[0] == 201
    status, out = api.post("/plans", {"day": 7, "slots": 5}, OPS)
    assert status == 201 and out["plan"]["upgrades"] == []


# ---- late scans ---------------------------------------------------------------------------------

def test_a_scan_may_be_up_to_fourteen_days_late(api):
    move_to(api, 20)
    status, out = scan(api, "d2", 5, "1.0.0")
    assert (status, out["error"]["code"]) == (409, "stale_time")
    assert scan(api, "d2", 6, "1.0.0")[0] == 200
    move_to(api, 21)
    assert scan(api, "d3", 6, "1.0.0")[1]["error"]["code"] == "stale_time"
    assert scan(api, "d3", 7, "1.0.0")[0] == 200


def test_only_scans_may_be_late(api):
    move_to(api, 20)
    assert api.post("/releases", {"package": "late", "version": "1.0.0", "day": 19},
                    FEED)[1]["error"]["code"] == "stale_time"
    assert api.post("/deployments/d1/changes", {"day": 19, "criticality": 2},
                    OPS)[1]["error"]["code"] == "stale_time"
    assert api.post("/plans", {"day": 19, "slots": 1}, OPS)[1]["error"]["code"] == "stale_time"
    assert api.post("/yanks", {"package": "libz", "version": "1.1.0", "day": 19},
                    FEED)[1]["error"]["code"] == "stale_time"
    assert api.post("/freezes", {"deployment_id": "d1", "from": 19, "until": 19, "day": 19},
                    OPS)[1]["error"]["code"] == "stale_time"
    assert api.post("/tokens", {"role": "feed", "token": "f2", "day": 19}, OPS)[0] == 409


def test_a_late_scan_rewrites_the_days_it_covers(api):
    move_to(api, 20)
    assert scan(api, "d2", 6, "1.0.0")[0] == 200
    row = [r for r in rows(api) if r["deployment_id"] == "d2"][0]
    assert row["opened_day"] == 6
    assert ids(rows(api, "?as_of=5")) == [("d1", "A1")]
    assert ids(rows(api, "?as_of=6")) == [("d1", "A1"), ("d2", "A1")]
    assert api.get("/deployments/d2", OPS)[1]["deployment"]["last_scan_day"] == 6
    assert scan(api, "d2", 10, "1.2.0")[0] == 200        # the fix, also late
    assert ids(rows(api)) == [("d1", "A1")]
    assert ids(rows(api, "?as_of=9")) == [("d1", "A1"), ("d2", "A1")]
    assert ids(rows(api, "?as_of=10")) == [("d1", "A1")]
    assert scan(api, "d2", 8, "1.0.0")[0] == 200         # older than the last scan
    assert ids(rows(api)) == [("d1", "A1")]              # which still says 1.2.0 from day 10
    assert api.get("/deployments/d2", OPS)[1]["deployment"]["last_scan_day"] == 10
    assert api.get("/deployments/d2", OPS)[1]["deployment"]["packages"][0]["version"] == "1.2.0"


# ---- known ----------------------------------------------------------------------------------------

def late_world(api):
    move_to(api, 20)
    assert scan(api, "d2", 6, "1.0.0")[0] == 200
    return api


def test_known_shows_what_the_service_knew_at_the_end_of_a_day(api):
    late_world(api)
    assert ids(rows(api, "?as_of=6")) == [("d1", "A1"), ("d2", "A1")]
    assert ids(rows(api, "?as_of=6&known=19")) == [("d1", "A1")]
    assert ids(rows(api, "?as_of=6&known=20")) == [("d1", "A1"), ("d2", "A1")]
    assert api.get("/summary?as_of=6&known=19", OPS)[1] == {
        "day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 3 * 75}
    assert api.get("/summary?as_of=6&known=20", OPS)[1]["open_exposures"] == 2
    assert api.get("/summary?as_of=6&known=20", OPS)[1] == api.get("/summary?as_of=6", OPS)[1]
    assert api.get("/summary?as_of=20&known=20", OPS) == api.get("/summary", OPS)
    assert api.get("/exposures?as_of=20&known=20", OPS) == api.get("/exposures", OPS)


def test_known_composes_with_the_other_parameters(api):
    late_world(api)
    assert ids(rows(api, "?as_of=6&known=19&deployment_id=d2")) == []
    assert ids(rows(api, "?as_of=6&known=20&deployment_id=d2")) == [("d2", "A1")]
    assert ids(rows(api, "?as_of=6&known=20&limit=1")) == [("d1", "A1")]
    assert ids(rows(api, "?as_of=6&known=20&after=d1/A1")) == [("d2", "A1")]
    assert ids(rows(api, "?known=20&as_of=6&ecosystem=plain")) == [("d1", "A1"), ("d2", "A1")]
    assert rows(api, "?as_of=6&known=20&ecosystem=wren") == []
    assert ids(rows(api, "?as_of=6&known=20", T2)) == [("d2", "A1")]


@pytest.mark.parametrize("query", [
    "known=20", "known=6", "as_of=6&known=5", "as_of=6&known=21", "as_of=6&known=x",
    "as_of=6&known=", "as_of=6&known=-1", "as_of=6&known=06", "as_of=6&known=1.5",
    "as_of=6&known=%2B7", "as_of=6&known=7&known=8", "as_of=20&known=19",
    "as_of=6&known=99999999999999999999", "as_of=x&known=20", "as_of=21&known=20"])
def test_a_bad_known_is_422(api, query):
    late_world(api)
    for path in ("/exposures", "/summary"):
        status, out = api.get(f"{path}?{query}", OPS)
        assert (status, out["error"]["code"]) == (422, "validation_failed"), path


def test_known_is_checked_after_the_other_parameters(api):
    late_world(api)
    for query in ("limit=0&as_of=6&known=20", "after=x&as_of=6&known=20",
                  "ecosystem=nope&as_of=6&known=20", "limit=0&known=20"):
        assert api.get(f"/exposures?{query}", OPS)[0] == 422
    assert api.get("/exposures?deployment_id=nowhere&as_of=6&known=20", OPS)[0] == 404
    assert api.get("/exposures?deployment_id=d2&as_of=6&known=20", T1)[0] == 404


def test_known_means_nothing_to_a_deployment_read(api):
    late_world(api)
    assert api.get("/deployments/d2?as_of=6&known=19", OPS)[0] == 200


# ---- durability ---------------------------------------------------------------------------------

READS = ["/exposures", "/summary", "/exposures?as_of=2", "/exposures?as_of=6&known=19",
         "/summary?as_of=3&known=4", "/exposures?as_of=3", "/advisories/A1", "/advisories/A2",
         "/deployments/d2", "/deployments/d1?as_of=3"]


def revised(api):
    """Every kind of stage-4 request, accepted or refused."""
    assert api.post("/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [
        {"introduced": None, "fixed": "1.2.0"}], "severity": 40, "likelihood": 5, "day": 1},
        FEED, key="a2")[0] == 201
    assert api.post("/advisories/A1/amendments", {"day": 2, "severity": 95}, FEED,
                    key="am")[0] == 200
    assert accept(api, T1, day=3, until=9, key="ac")[0] == 201
    assert accept(api, T1, day=3, advisory_id="NOPE", key="ac2")[0] == 409
    assert api.post("/advisories/A2/exploited", {"day": 4, "since": 2}, FEED, key="ex")[0] == 200
    move_to(api, 20)
    assert scan(api, "d2", 6, "1.0.0")[0] == 200
    assert api.post("/advisories/A2/withdrawal", {"day": 21}, FEED, key="wd")[0] == 200
    assert api.post("/advisories/A2/amendments", {"day": 22, "severity": 1}, FEED,
                    key="wd2")[0] == 409
    assert scan(api, "d3", 1, "1.0.0", SCANNER)[0] == 409


def test_every_stage_4_request_survives_a_kill_and_restart(tmp_path):
    api = seeded(tmp_path)
    revised(api)
    before = [api.get(p, OPS) for p in READS]
    again = {
        "am": raw(api, "POST", "/advisories/A1/amendments", {"day": 2, "severity": 95}, FEED, "am"),
        "ex": raw(api, "POST", "/advisories/A2/exploited", {"day": 4, "since": 2}, FEED, "ex"),
        "ac": raw(api, "POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                                "until": 9, "day": 3}, T1, "ac"),
        "ac2": raw(api, "POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "NOPE",
                                                 "until": 9, "day": 3}, T1, "ac2"),
        "wd2": raw(api, "POST", "/advisories/A2/amendments", {"day": 22, "severity": 1}, FEED,
                   "wd2")}
    assert [a[0] for a in again.values()] == [200, 200, 201, 409, 409]
    api.restart(tmp_path)
    assert [api.get(p, OPS) for p in READS] == before
    assert again["am"] == raw(api, "POST", "/advisories/A1/amendments",
                              {"day": 2, "severity": 95}, FEED, "am")
    assert again["ex"] == raw(api, "POST", "/advisories/A2/exploited",
                              {"day": 4, "since": 2}, FEED, "ex")
    assert again["ac"] == raw(api, "POST", "/acceptances", {
        "deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 3}, T1, "ac")
    assert again["ac2"] == raw(api, "POST", "/acceptances", {
        "deployment_id": "d1", "advisory_id": "NOPE", "until": 9, "day": 3}, T1, "ac2")
    assert again["wd2"] == raw(api, "POST", "/advisories/A2/amendments",
                               {"day": 22, "severity": 1}, FEED, "wd2")


def test_a_real_kill_keeps_amendments_acceptances_and_late_scans(tmp_path):
    proc = Process(tmp_path, free_port())
    proc.start()
    try:
        r = proc.request
        assert r("POST", "/_test/reset", reset_body())[0] == 204
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            r("POST", "/releases", {"package": "libz", "version": v, "day": 0}, FEED, f"r{v}")
        r("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [
            {"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 100,
            "day": 0}, FEED, "adv")
        r("POST", "/deployments/d1/scans", {"day": 0, "packages": [
            {"package": "libz", "version": "1.0.0"}]}, SCANNER, "s0")
        r("POST", "/releases", {"package": "tick", "version": "1.0.0", "day": 20}, FEED, "t")
        got = {
            "late": r("POST", "/deployments/d2/scans", {"day": 8, "packages": [
                {"package": "libz", "version": "1.1.0"}]}, SCANNER, "late"),
            "amend": r("POST", "/advisories/A1/amendments", {"day": 21, "severity": 10}, FEED,
                       "am"),
            "accept": r("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                                 "until": 30, "day": 21}, T1, "ac"),
            "withdraw": r("POST", "/advisories/A1/withdrawal", {"day": 22}, FEED, "wd")}
        assert [v[0] for v in got.values()] == [200, 200, 201, 200]
        paths = ["/exposures", "/exposures?as_of=8", "/exposures?as_of=8&known=19",
                 "/summary?as_of=21", "/advisories/A1", "/deployments/d2"]
        before = [r("GET", p, token=OPS) for p in paths]
        proc.kill()
        proc.start()
        assert [proc.request("GET", p, token=OPS) for p in paths] == before
        assert r("POST", "/deployments/d2/scans", {"day": 8, "packages": [
            {"package": "libz", "version": "1.1.0"}]}, SCANNER, "late") == got["late"]
        assert r("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                          "until": 30, "day": 21}, T1, "ac") == got["accept"]
        assert r("POST", "/advisories/A1/withdrawal", {"day": 23}, FEED, "wd2")[1]["error"][
            "code"] == "withdrawn"
    finally:
        proc.kill()


# ---- export version 4 and imports -------------------------------------------------------------

def test_an_export_is_version_4_and_imports_into_a_fresh_service(tmp_path):
    api = seeded(tmp_path / "a")
    revised(api)
    status, document = api.call("GET", "/_test/export")
    assert status == 200 and document["version"] == 4
    other = Api(tmp_path / "b")
    assert other.call("POST", "/_test/import", document)[0] == 204
    assert [other.get(p, OPS) for p in READS] == [api.get(p, OPS) for p in READS]
    assert other.call("GET", "/_test/export")[1] == document
    assert raw(other, "POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                               "until": 9, "day": 3}, T1, "ac") == \
        raw(api, "POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1",
                                          "until": 9, "day": 3}, T1, "ac")
    # late scans stay possible, and `known` is not limited by a floor of a service that never
    # imported anything
    assert scan(other, "d3", 8, "1.0.0")[0] == 200
    assert other.get("/summary?as_of=0&known=0", OPS)[0] == 200


def test_a_forged_stage_4_export_is_422_and_changes_nothing(tmp_path):
    from app.server import checksum, dumps
    api = seeded(tmp_path / "a")
    revised(api)
    _, document = api.call("GET", "/_test/export")
    target = seeded(tmp_path / "b")
    before = [target.get(p, OPS) for p in READS]

    def signed(records, version=4, **more):
        doc = {**copy.deepcopy(document), **more}
        doc["records"], doc["version"] = records, version
        doc["checksum"] = checksum([dumps(r) for r in records], doc["day"], version)
        return doc

    def at(kind):
        return next(i for i, r in enumerate(document["records"])
                    if r["t"] == "op" and r["path"].endswith(kind))
    records = document["records"]
    pos_am, pos_ac = at("amendments"), at("acceptances")
    wrong_resp = copy.deepcopy(records)
    wrong_resp[pos_am]["resp"]["advisory"]["severity"] = 5
    wrong_accept = copy.deepcopy(records)
    wrong_accept[pos_ac]["resp"]["acceptance"]["until"] = 99
    wrong_day = copy.deepcopy(records)
    wrong_day[pos_am]["req"]["day"] = 1                   # stale for the records before it
    extra_key = copy.deepcopy(records)
    extra_key[pos_am]["x"] = 1
    bad = [signed(records, 5), signed(records, 3), signed(records, 2), signed(records, 1),
           signed(wrong_resp), signed(wrong_accept), signed(wrong_day), signed(extra_key),
           signed(records + [{"t": "floor", "x": 1}]),
           {**document, "checksum": "0" * 64}, {**document, "zzz": 1},
           {**document, "day": document["day"] + 1},
           {k: v for k, v in document.items() if k != "format"}]
    for doc in bad:
        status, out = target.call("POST", "/_test/import", doc)
        assert (status, out["error"]["code"]) == (422, "validation_failed"), str(doc)[:90]
    assert [target.get(p, OPS) for p in READS] == before
    assert target.call("POST", "/_test/import", document)[0] == 204


def test_an_earlier_service_never_wrote_amendments_acceptances_or_since(tmp_path):
    from app.server import checksum, dumps
    api = seeded(tmp_path / "a")
    revised(api)
    _, document = api.call("GET", "/_test/export")
    target = Api(tmp_path / "b")
    for version in (1, 2, 3):
        doc = copy.deepcopy(document)
        doc["version"] = version
        doc["checksum"] = checksum([dumps(r) for r in doc["records"]], doc["day"], version)
        assert target.call("POST", "/_test/import", doc)[0] == 422, version
    # a stage-3 document with only a `since` in a flag is no stage-3 document either
    only = Api(tmp_path / "c")
    only.reset()
    only.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED, key="r")
    only.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [
        {"introduced": None, "fixed": "1.0.0"}], "severity": 1, "likelihood": 1, "day": 0},
        FEED, key="a")
    only.post("/advisories/A1/exploited", {"day": 1, "since": 0}, FEED, key="e")
    _, doc = only.call("GET", "/_test/export")
    doc["version"] = 3
    doc["checksum"] = checksum([dumps(r) for r in doc["records"]], doc["day"], 3)
    assert target.call("POST", "/_test/import", doc)[0] == 422


# ---- an export of the frozen stage-3 service ------------------------------------------------

STAGE3 = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(
    __file__)))), "stage-3")


@pytest.fixture
def old(tmp_path):
    """The frozen stage-3 service as a real process."""
    if not os.path.isdir(os.path.join(STAGE3, "app")):
        pytest.skip("the frozen stage-3 folder is not beside stage-4")
    saved = http.ROOT
    http.ROOT = STAGE3
    try:
        p = Process(tmp_path / "old", free_port())
        p.start()
    finally:
        http.ROOT = saved
    yield p
    p.kill()


def play_stage3(p):
    r = p.request
    assert r("POST", "/_test/reset", reset_body(deployments=4))[0] == 204
    seen = {}

    def go(name, path, body, token, method="POST"):
        seen[name] = r(method, path, body, token, name)
        return seen[name]
    for n, (eco, v) in enumerate((("wren", "1.0.0"), ("wren", "1.1.0"), ("plain", "1.0.0"),
                                  ("plain", "1.2.0"))):
        assert go(f"rel{n}", "/releases", {"ecosystem": eco, "package": "libz", "version": v,
                                           "day": 0}, FEED)[0] == 201
    assert go("relreq", "/releases", {"ecosystem": "wren", "package": "app", "version": "1.0.0",
                                      "day": 0, "requires": [{"package": "libz", "range": {
                                          "introduced": "1.0.0", "fixed": "1.1.0"}}]},
              FEED)[0] == 201
    go("adv1", "/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                               "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                               "severity": 80, "likelihood": 100, "day": 1}, FEED)
    go("adv2", "/advisories", {"advisory_id": "A2", "package": "libz", "ranges": [
        {"introduced": None, "fixed": "1.2.0"}], "severity": 30, "likelihood": 100,
        "day": 1}, FEED)
    for n, (d, eco, v) in enumerate((("d1", "wren", "1.0.0"), ("d2", "plain", "1.0.0"),
                                     ("d3", "wren", "1.0.0"))):
        assert go(f"scan{n}", f"/deployments/{d}/scans", {"day": 2, "packages": [
            {"ecosystem": eco, "package": "libz", "version": v}]}, SCANNER)[0] == 200
    go("exp", "/advisories/A1/exploited", {"day": 3}, FEED)
    plan = go("plan", "/plans", {"day": 7, "slots": 1}, OPS)
    assert plan[0] == 201
    go("token", "/tokens", {"token": "feed-2", "day": 8, "role": "feed"}, OPS)
    go("refused", "/releases", {"package": "libz", "version": "1.0.0", "day": 8}, "feed-2")
    go("change", "/deployments/d1/changes", {"day": 9, "windows": [1, 4]}, OPS)
    go("later", "/releases", {"package": "libz", "version": "1.2.1", "day": 9}, "feed-2")
    assert seen["refused"][0] == 409 and seen["later"][0] == 201
    return seen


def test_a_stage3_export_continues_the_quarter_with_stage_4_rules(old, tmp_path):
    play_stage3(old)
    status, document = old.request("GET", "/_test/export")
    assert status == 200 and document["version"] == 3
    api = Api(tmp_path / "new")
    assert api.call("POST", "/_test/import", document)[0] == 204
    assert api.get("/summary", OPS) == old.request("GET", "/summary", token=OPS)
    new = api.get("/exposures", OPS)[1]["exposures"]
    was = old.request("GET", "/exposures", token=OPS)[1]["exposures"]
    assert [{k: v for k, v in r.items() if k != "accepted_until"} for r in new] == was
    assert [r["accepted_until"] for r in new] == [None] * len(new)
    for who in ("A1", "A2"):
        record = api.get(f"/advisories/{who}", OPS)[1]["advisory"]
        assert (record["amended_day"], record["withdrawn_day"]) == (None, None)
    # the quarter goes on from day 9 with the new requests
    assert api.post("/advisories/A2/amendments", {"day": 9, "severity": 99}, "feed-2")[0] == 200
    assert new, "the played quarter leaves something exposed"
    assert accept(api, OPS, deployment=new[0]["deployment_id"],
                  advisory_id=new[0]["advisory_id"], day=9, until=12)[0] == 201
    assert api.post("/advisories/A1/exploited", {"day": 10, "since": 4}, "feed-2")[0] == 409
    assert api.post("/advisories/A2/exploited", {"day": 10, "since": 4}, "feed-2")[0] == 200
    # the history before the export is not readable and not rewritable
    assert scan(api, "d1", 8, "1.0.0")[1]["error"]["code"] == "stale_time"
    assert scan(api, "d1", 9, "1.0.0")[0] == 200
    move_to(api, 30, "feed-2")
    assert scan(api, "d3", 16, "1.0.0")[0] == 200
    assert scan(api, "d3", 15, "1.0.0")[1]["error"]["code"] == "stale_time"
    for path in ("/summary", "/exposures"):
        assert api.get(f"{path}?as_of=8", OPS)[0] == 422
        assert api.get(f"{path}?as_of=9", OPS)[0] == 200
        assert api.get(f"{path}?as_of=9&known=8", OPS)[0] == 422
        assert api.get(f"{path}?as_of=9&known=9", OPS)[0] == 200
        assert api.get(f"{path}?as_of=9&known=29", OPS)[0] == 200


def test_responses_before_a_stage3_export_repeat_byte_for_byte(old, tmp_path):
    seen = play_stage3(old)
    _, document = old.request("GET", "/_test/export")
    api = Api(tmp_path / "new")
    assert api.call("POST", "/_test/import", document)[0] == 204
    asked = {
        "rel0": ("/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0",
                               "day": 0}, "feed-2"),
        "adv1": ("/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                                 "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                                 "severity": 80, "likelihood": 100, "day": 1}, "feed-2"),
        "relreq": ("/releases", {"ecosystem": "wren", "package": "app", "version": "1.0.0",
                                 "day": 0, "requires": [{"package": "libz", "range": {
                                     "introduced": "1.0.0", "fixed": "1.1.0"}}]}, "feed-2"),
        "scan0": ("/deployments/d1/scans", {"day": 2, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, SCANNER),
        "plan": ("/plans", {"day": 7, "slots": 1}, OPS),
        "token": ("/tokens", {"token": "feed-2", "day": 8, "role": "feed"}, OPS),
        "refused": ("/releases", {"package": "libz", "version": "1.0.0", "day": 8}, "feed-2"),
        "change": ("/deployments/d1/changes", {"day": 9, "windows": [1, 4]}, OPS)}
    for key, (path, body, caller) in asked.items():
        status, data = raw(api, "POST", path, body, caller, key)
        assert (status, json.loads(data)) == seen[key], key
        assert data == json.dumps(seen[key][1], separators=(",", ":")).encode(), key
    # an advisory as the stage-3 service wrote it has none of the stage-4 fields
    assert b"amended_day" not in raw(api, "POST", asked["adv1"][0], asked["adv1"][1], "feed-2",
                                     "adv1")[1]


def test_the_floor_of_a_stage3_import_survives_a_restart_and_a_second_export(old, tmp_path):
    play_stage3(old)
    _, document = old.request("GET", "/_test/export")
    api = Api(tmp_path / "new")
    assert api.call("POST", "/_test/import", document)[0] == 204
    api.post("/releases", {"package": "tick", "version": "1.0.0", "day": 12}, "feed-2")
    before = (api.get("/summary?as_of=12&known=12", OPS), api.get("/summary?as_of=9", OPS))
    assert api.get("/summary?as_of=8", OPS)[0] == 422
    api.restart(tmp_path / "new")
    assert api.get("/summary?as_of=8", OPS)[0] == 422
    assert scan(api, "d4", 8, "1.0.0")[1]["error"]["code"] == "stale_time"
    assert api.get("/summary?as_of=9&known=8", OPS)[0] == 422
    assert (api.get("/summary?as_of=12&known=12", OPS), api.get("/summary?as_of=9", OPS)) == before
    _, again = api.call("GET", "/_test/export")
    assert again["version"] == 4
    other = Api(tmp_path / "again")
    assert other.call("POST", "/_test/import", again)[0] == 204
    assert other.get("/summary?as_of=8", OPS)[0] == 422
    assert scan(other, "d4", 8, "1.0.0")[1]["error"]["code"] == "stale_time"
    assert other.get("/summary?as_of=9", OPS) == before[1]


def test_an_edited_stage3_export_is_422(old, tmp_path):
    from app.server import checksum, dumps
    play_stage3(old)
    _, document = old.request("GET", "/_test/export")
    api = Api(tmp_path / "new")
    api.reset()
    api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 0}, FEED)
    before = api.get("/summary", OPS)

    def signed(records, version=3):
        doc = copy.deepcopy(document)
        doc["records"], doc["version"] = records, version
        doc["checksum"] = checksum([dumps(r) for r in records], doc["day"], version)
        return doc

    def edited(change):
        doc = copy.deepcopy(document)
        change(doc)
        return doc
    records = document["records"]
    adv = next(i for i, r in enumerate(records) if r.get("path") == "/advisories")
    amended = copy.deepcopy(records)
    amended[adv]["resp"]["advisory"]["amended_day"] = None
    since = copy.deepcopy(records)
    exp = next(i for i, r in enumerate(records) if r.get("path", "").endswith("/exploited"))
    since[exp]["req"]["since"] = 1
    stale = copy.deepcopy(records)
    stale[-1]["req"]["day"] = 0
    amend_record = copy.deepcopy(records)
    amend_record.append({**records[exp], "path": "/advisories/A1/withdrawal", "req": {"day": 99},
                         "key": "zz", "status": 200, "resp": {"advisory": {}}})
    bad = [edited(lambda d: d.update(zzz=1)), edited(lambda d: d.update(day=d["day"] + 1)),
           edited(lambda d: d["records"].pop(4)), edited(lambda d: d.update(version=5)),
           edited(lambda d: d.update(checksum="0" * 64)), signed(amended),
           signed(since), signed(stale),
           signed(amend_record), signed(records, 2), signed(records, 1)]
    for doc in bad:
        assert api.call("POST", "/_test/import", doc)[0] == 422, str(doc)[:100]
    assert api.get("/summary", OPS) == before
    assert api.call("POST", "/_test/import", document)[0] == 204
