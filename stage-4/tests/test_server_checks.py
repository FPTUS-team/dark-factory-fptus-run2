"""Callers, the order of checks, validation and routing."""
import pytest

from test_server_support import FEED, OPS, SCANNER, Api, reset_body, seeded

T1, T2 = "team-token-t1", "team-token-t2"


@pytest.fixture
def api(tmp_path):
    return seeded(tmp_path)


def test_health_needs_no_token(tmp_path):
    assert Api(tmp_path).get("/health")[0] == 200


def test_everything_is_unauthenticated_before_a_reset(tmp_path):
    assert Api(tmp_path).get("/summary", OPS)[0] == 401


def test_missing_and_unknown_tokens_are_401(api):
    assert api.get("/summary")[0] == 401
    assert api.get("/summary", "nope")[0] == 401
    status, body = api.call("GET", "/summary", headers={"authorization": "Basic abc"})
    assert (status, body["error"]["code"]) == (401, "unauthenticated")


def test_known_tokens_without_the_right_are_403(api):
    assert api.get("/summary", FEED)[0] == 403
    assert api.get("/summary", T1)[0] == 403
    assert api.post("/releases", {"package": "libz", "version": "1.3.0", "day": 0}, OPS)[0] == 403
    assert api.post("/deployments/d1/scans", {"day": 1, "packages": []}, OPS)[0] == 403
    assert api.post("/plans", {"day": 1, "slots": 1}, FEED)[0] == 403
    assert api.get("/advisories/A1", T1)[0] == 403
    assert api.get("/exposures", SCANNER)[0] == 403


def test_the_caller_is_checked_before_the_path_and_the_body(api):
    assert api.post("/deployments/nope/scans", {"bad": 1}, OPS)[0] == 403
    assert api.get("/advisories/nope", FEED)[0] == 403


def test_another_teams_deployment_is_404_for_a_team(api):
    assert api.get("/deployments/d1", T1)[0] == 200
    assert api.get("/deployments/d1", T2)[0] == 404
    assert api.get("/deployments/d1", OPS)[0] == 200
    assert api.get("/deployments/zzz", OPS)[0] == 404
    assert api.get("/exposures?deployment_id=d1", T2)[0] == 404
    assert api.get("/exposures?deployment_id=zzz", OPS)[0] == 404


def test_a_path_id_is_checked_before_the_body(api):
    assert api.post("/deployments/zzz/scans", {"junk": True}, SCANNER)[0] == 404
    assert api.post("/advisories/zzz/exploited", {"junk": True}, FEED)[0] == 404


def test_teams_see_only_their_own_exposures(api):
    assert len(api.get("/exposures", T1)[1]["exposures"]) == 1
    assert api.get("/exposures", T2)[1]["exposures"] == []
    assert len(api.get("/exposures", OPS)[1]["exposures"]) == 1


@pytest.mark.parametrize("body", [
    {"package": "libz", "version": "1.2", "day": 0},
    {"package": "libz", "version": "01.2.0", "day": 0},
    {"package": "libz", "version": "1.2.0", "day": -1},
    {"package": "libz", "version": "1.2.0", "day": True},
    {"package": "libz", "version": "1.2.0", "day": 1.0},
    {"package": "Libz", "version": "1.2.0", "day": 0},
    {"package": "libz", "version": "1.2.0", "day": 0, "extra": 1},
    {"package": "libz", "version": "1.2.0"},
    {"package": "libz", "version": "1234567890.0.0", "day": 0},
    [], None, "text"])
def test_bad_release_bodies_are_422(api, body):
    status, out = api.post("/releases", body, FEED)
    assert (status, out["error"]["code"]) == (422, "validation_failed")


def test_malformed_json_is_422(api):
    assert api.call("POST", "/releases", token=FEED, raw=b"{nope")[0] == 422
    assert api.call("POST", "/releases", token=FEED, raw=b"\xff\xfe")[0] == 422


def advisory(**changes):
    return {"advisory_id": "A9", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 10,
            "likelihood": 10, "day": 1, **changes}


@pytest.mark.parametrize("changes", [
    {"ranges": []}, {"ranges": [{"introduced": None, "fixed": None}] * 11},
    {"ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]},
    {"ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
    {"ranges": [{"introduced": "1.0.0"}]},
    {"ranges": [{"introduced": "1.0.0", "fixed": None, "x": 1}]},
    {"ranges": [{"introduced": "x", "fixed": None}]},
    {"severity": 101}, {"severity": -1}, {"severity": "5"}, {"likelihood": 1001},
    {"advisory_id": "bad id"}, {"advisory_id": ""}, {"advisory_id": "a" * 65},
    {"package": "-x"}, {"extra": 1}])
def test_bad_advisories_are_422(api, changes):
    assert api.post("/advisories", advisory(**changes), FEED)[0] == 422


def test_open_ended_ranges_are_accepted(api):
    ok = advisory(ranges=[{"introduced": None, "fixed": None},
                          {"introduced": "1.0.0", "fixed": None},
                          {"introduced": None, "fixed": "1.0.0"}])
    assert api.post("/advisories", ok, FEED)[0] == 201


def test_scan_validation(api):
    dup = {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"},
                                  {"package": "libz", "version": "1.1.0"}]}
    assert api.post("/deployments/d1/scans", dup, SCANNER)[0] == 422
    assert api.post("/deployments/d1/scans", {"day": 1}, SCANNER)[0] == 422
    assert api.post("/deployments/d1/scans",
                    {"day": 1, "packages": [{"package": "libz"}]}, SCANNER)[0] == 422
    status, out = api.post("/deployments/d1/scans", {"day": 1, "packages": [
        {"package": "libz", "version": "9.9.9"}]}, SCANNER)
    assert (status, out["error"]["code"]) == (409, "unknown_release")
    assert api.post("/deployments/d1/scans", {"day": 1, "packages": []}, SCANNER)[0] == 200
    assert api.get("/deployments/d1", OPS)[1]["deployment"]["packages"] == []


def test_change_validation(api):
    for body in ({"day": 2}, {"day": 2, "criticality": 0}, {"day": 2, "criticality": 6},
                 {"day": 2, "windows": []}, {"day": 2, "windows": [7]},
                 {"day": 2, "windows": [1, 1]}, {"day": 2, "windows": "1"},
                 {"day": 2, "criticality": 2, "x": 1}):
        assert api.post("/deployments/d1/changes", body, OPS)[0] == 422, body
    status, out = api.post("/deployments/d1/changes",
                           {"day": 2, "criticality": 5, "windows": [1, 4]}, OPS)
    assert status == 200 and out["deployment"]["windows"] == [1, 4]


def test_plan_validation(api):
    for body in ({"day": 1}, {"day": 1, "slots": -1}, {"day": 1, "slots": 1001},
                 {"day": 1, "slots": 1.5}, {"slots": 1}):
        assert api.post("/plans", body, OPS)[0] == 422, body
    assert api.post("/plans", {"day": 1, "slots": 0}, OPS)[0] == 201
    status, out = api.post("/plans", {"day": 1, "slots": 3}, OPS)
    assert (status, out["error"]["code"]) == (409, "already_planned")


def test_token_validation(api):
    for body in ({"token": "x", "day": 0}, {"token": "x", "day": 0, "role": "feed",
                                           "team_id": "t1"},
                 {"token": "x", "day": 0, "role": "ops"}, {"token": "", "day": 0, "role": "feed"},
                 {"token": "x", "day": 0, "role": "feed", "x": 1}):
        assert api.post("/tokens", body, OPS)[0] == 422, body
    assert api.post("/tokens", {"token": "x", "day": 0, "team_id": "zz"}, OPS)[0] == 404
    status, out = api.post("/tokens", {"token": FEED, "day": 0, "role": "scanner"}, OPS)
    assert (status, out["error"]["code"]) == (409, "token_taken")


def test_a_new_token_replaces_the_old(api):
    status, out = api.post("/tokens", {"token": "feed-2", "day": 0, "role": "feed"}, OPS)
    assert (status, out) == (200, {"token": {"role": "feed", "day": 0}})
    assert api.post("/releases", {"package": "q", "version": "1.0.0", "day": 0}, FEED)[0] == 401
    assert api.post("/releases", {"package": "q", "version": "1.0.0", "day": 0},
                    "feed-2")[0] == 201
    status, out = api.post("/tokens", {"token": "t1-b", "day": 0, "team_id": "t1"}, OPS)
    assert (status, out) == (200, {"token": {"team_id": "t1", "day": 0}})
    assert api.get("/deployments/d1", T1)[0] == 401
    assert api.get("/deployments/d1", "t1-b")[0] == 200
    assert api.post("/tokens", {"token": FEED, "day": 0, "role": "feed"}, OPS)[0] == 409


def test_stale_time_changes_nothing(api):
    assert api.post("/releases", {"package": "libz", "version": "1.3.0", "day": 5}, FEED)[0] == 201
    status, out = api.post("/releases", {"package": "libz", "version": "1.4.0", "day": 4}, FEED)
    assert (status, out["error"]["code"]) == (409, "stale_time")
    assert api.post("/releases", {"package": "libz", "version": "1.4.0", "day": 5}, FEED)[0] == 201
    assert api.get("/summary", OPS)[1]["day"] == 5


def test_a_refusal_does_not_raise_the_day(api):
    assert api.post("/releases", {"package": "libz", "version": "1.0.0", "day": 9}, FEED)[0] == 409
    assert api.get("/summary", OPS)[1]["day"] == 0


def test_stale_time_comes_after_the_body_check(api):
    api.post("/releases", {"package": "libz", "version": "1.3.0", "day": 5}, FEED)
    assert api.post("/releases", {"package": "libz", "version": "x", "day": 1}, FEED)[0] == 422


def test_exposure_paging_and_query_checks(api):
    api.post("/deployments/d2/scans",
             {"day": 1, "packages": [{"package": "libz", "version": "1.1.0"}]}, SCANNER)
    got = api.get("/exposures?limit=1", OPS)[1]
    assert got["has_more"] is True and got["exposures"][0]["deployment_id"] == "d1"
    rest = api.get("/exposures?limit=1&after=d1/A1", OPS)[1]
    assert rest["has_more"] is False and rest["exposures"][0]["deployment_id"] == "d2"
    for q in ("limit=0", "limit=501", "limit=x", "limit=", "after=d1", "after=d1/A1/x",
              "after=/A1", "after=d1/"):
        assert api.get(f"/exposures?{q}", OPS)[0] == 422, q


def test_unknown_routes_and_methods(api):
    assert api.get("/nothing", OPS)[0] == 404
    assert api.call("DELETE", "/summary", token=OPS)[0] == 405
    assert api.call("POST", "/health", {}, key=None)[0] == 405


def test_reset_validation_changes_nothing(api):
    bad = reset_body()
    bad["deployments"][0]["team_id"] = "ghost"
    assert api.call("POST", "/_test/reset", bad)[0] == 422
    dup = reset_body()
    dup["ops_token"] = dup["feed_token"]
    assert api.call("POST", "/_test/reset", dup)[0] == 422
    for edit in (lambda b: b["deployments"][0].update(criticality=6),
                 lambda b: b["deployments"][0].update(windows=[]),
                 lambda b: b["deployments"][0].update(windows=[0, 0]),
                 lambda b: b.update(extra=1),
                 lambda b: b["teams"][0].update(token="")):
        body = reset_body()
        edit(body)
        assert api.call("POST", "/_test/reset", body)[0] == 422
    assert len(api.get("/exposures", OPS)[1]["exposures"]) == 1


def test_reset_clears_everything(api):
    api.reset()
    assert api.get("/exposures", OPS)[1]["exposures"] == []
    assert api.get("/summary", OPS)[1]["day"] == 0
    assert api.get("/advisories/A1", OPS)[0] == 404
