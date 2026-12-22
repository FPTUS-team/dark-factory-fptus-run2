"""Stage 2 on the server: ecosystems, yanks, freezes, the dashboard route, stage-1 imports."""
import json
import os
import subprocess
import sys
import time

import pytest

from test_server_http import Process, free_port
from test_server_support import FEED, OPS, SCANNER, Api, reset_body, seeded

T1, T2 = "team-token-t1", "team-token-t2"


@pytest.fixture
def api(tmp_path):
    return seeded(tmp_path)


def rel(ecosystem=None, package="libz", version="1.0.0", day=0):
    body = {"package": package, "version": version, "day": day}
    if ecosystem is not None:
        body["ecosystem"] = ecosystem
    return body


# ---- ecosystems ---------------------------------------------------------------------------

@pytest.mark.parametrize("ecosystem", ["pip", "PLAIN", "", None, 5, True, ["plain"], {}])
def test_an_unknown_ecosystem_is_422(api, ecosystem):
    for path, body, caller in (
            ("/releases", {**rel(), "ecosystem": ecosystem}, FEED),
            ("/advisories", {"advisory_id": "B", "package": "libz", "ecosystem": ecosystem,
                             "ranges": [{"introduced": None, "fixed": None}], "severity": 1,
                             "likelihood": 1, "day": 0}, FEED),
            ("/deployments/d1/scans", {"day": 1, "packages": [
                {"package": "libz", "version": "1.0.0", "ecosystem": ecosystem}]}, SCANNER),
            ("/yanks", {**rel(), "ecosystem": ecosystem}, FEED)):
        status, out = api.post(path, body, caller)
        assert (status, out["error"]["code"]) == (422, "validation_failed"), path


@pytest.mark.parametrize("ecosystem, good, bad", [
    ("plain", "1.10.0", ["1.0", "1.0.0-rc1", "01.0.0", "1.0.0.0", "v1.0.0"]),
    ("wren", "1.4.0-rc.2+exp.7", ["1.4", "1.4.0-", "1.4.0-01", "1.4.0+", "1.4.0-a..b", "1.4.0_x"]),
    ("heron", "1!2.0.post3", ["", "1!", "1.2.3.4.5.6", "2.0rc", "2.0.dev", "2.0-1", "!1.0",
                              "1.0rc1.post1"]),
    ("crane", "2:0.9~rc1-1", ["", "abc", "1.2-", ":1.0", "1..0:2", "1.2 3", "1.2-1-2"]),
])
def test_versions_are_checked_in_their_ecosystem(api, ecosystem, good, bad):
    assert api.post("/releases", rel(ecosystem, version=good), FEED)[0] == 201
    for text in bad:
        status, out = api.post("/releases", rel(ecosystem, version=text), FEED)
        assert (status, out["error"]["code"]) == (422, "validation_failed"), (ecosystem, text)
    long = "1." + "0" * 70 if ecosystem == "heron" else "1.0.0-" + "a" * 70
    assert api.post("/releases", rel(ecosystem, version=long), FEED)[0] == 422


def test_one_name_in_two_ecosystems_is_two_packages(api):
    assert api.post("/releases", rel("wren", version="1.0.0"), FEED)[0] == 201
    assert api.post("/releases", rel("heron", version="1.0"), FEED)[0] == 201
    status, out = api.post("/releases", rel("heron", version="1.0.0"), FEED)
    assert (status, out["error"]["code"]) == (409, "already_released")
    scan = {"day": 1, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                                   {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                                   {"package": "libz", "version": "1.0.0"}]}
    status, out = api.post("/deployments/d1/scans", scan, SCANNER)
    assert status == 200
    assert [(p["ecosystem"], p["package"], p["version"])
            for p in out["deployment"]["packages"]] == [
        ("heron", "libz", "1.0"), ("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0")]
    twice = {"day": 1, "packages": scan["packages"][:1] + [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}
    assert api.post("/deployments/d1/scans", twice, SCANNER)[0] == 422
    twice["packages"][1] = {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}
    assert api.post("/deployments/d1/scans", twice, SCANNER)[0] == 200
    plain_twice = {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"},
                                          {"ecosystem": "plain", "package": "libz",
                                           "version": "1.0.0"}]}
    assert api.post("/deployments/d1/scans", plain_twice, SCANNER)[0] == 422


def test_a_record_names_its_ecosystem(api):
    status, out = api.post("/releases", rel(version="1.9.0"), FEED)
    assert (status, out) == (201, {"release": {"ecosystem": "plain", "package": "libz",
                                               "version": "1.9.0", "day": 0, "requires": []}})
    assert api.get("/advisories/A1", OPS)[1]["advisory"]["ecosystem"] == "plain"
    assert api.get("/exposures", OPS)[1]["exposures"][0]["ecosystem"] == "plain"


def advisory(ecosystem, ranges, advisory_id="B1"):
    return {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": "libz",
            "ranges": ranges, "severity": 50, "likelihood": 10, "day": 0}


def test_range_bounds_follow_the_ecosystems_order(api):
    ok = [("heron", "2.0", "1!0"), ("wren", "1.0.0-rc.1", "1.0.0"), ("crane", "1.0~rc1", "1.0"),
          ("plain", "1.9.0", "1.10.0")]
    for n, (eco, lo, hi) in enumerate(ok):
        got = api.post("/advisories", advisory(eco, [{"introduced": lo, "fixed": hi}], f"G{n}"),
                       FEED)
        assert got[0] == 201, (eco, lo, hi)
    equal = [("heron", "2.0", "2.0.0"), ("wren", "1.0.0+a", "1.0.0+b"), ("crane", "1.0", "1.0-0"),
             ("plain", "1.0.0", "1.0.0")]
    older = [("heron", "1!0", "2.0"), ("wren", "1.0.0", "1.0.0-rc.1"), ("crane", "1.0", "1.0~rc1")]
    for n, (eco, lo, hi) in enumerate(equal + older):
        got = api.post("/advisories", advisory(eco, [{"introduced": lo, "fixed": hi}], f"X{n}"),
                       FEED)
        assert got[0] == 422, (eco, lo, hi)
    assert api.post("/advisories", advisory(
        "wren", [{"introduced": "1.0", "fixed": None}]), FEED)[0] == 422   # not a wren version


def test_exposures_take_an_ecosystem(api):
    api.post("/releases", rel("wren", version="1.0.0"), FEED)
    api.post("/advisories", advisory("wren", [{"introduced": None, "fixed": None}]), FEED)
    api.post("/deployments/d2/scans", {"day": 1, "packages": [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, SCANNER)
    wren = api.get("/exposures?ecosystem=wren", OPS)[1]["exposures"]
    assert [(e["deployment_id"], e["ecosystem"]) for e in wren] == [("d2", "wren")]
    assert len(api.get("/exposures?ecosystem=plain", OPS)[1]["exposures"]) == 1
    assert api.get("/exposures?ecosystem=heron", OPS)[1]["exposures"] == []
    assert len(api.get("/exposures", OPS)[1]["exposures"]) == 2
    for q in ("ecosystem=pip", "ecosystem=", "ecosystem=wren&ecosystem=plain", "ecosystem=Wren"):
        assert api.get(f"/exposures?{q}", OPS)[0] == 422, q


# ---- yanks ----------------------------------------------------------------------------------

def test_a_yank(api):
    api.post("/releases", rel("heron", version="2.0"), FEED)
    status, out = api.post("/yanks", {"ecosystem": "heron", "package": "libz",
                                      "version": "2.0.0", "day": 3}, FEED)
    assert (status, out) == (200, {"yank": {"ecosystem": "heron", "package": "libz",
                                            "version": "2.0", "day": 3}})
    status, out = api.post("/yanks", rel("heron", version="2.0", day=3), FEED)
    assert (status, out["error"]["code"]) == (409, "already_yanked")
    status, out = api.post("/yanks", rel("heron", version="9.0", day=3), FEED)
    assert (status, out["error"]["code"]) == (409, "unknown_release")
    status, out = api.post("/yanks", rel("plain", version="1.1.0", day=4), FEED)
    assert (status, out["yank"]["ecosystem"]) == (200, "plain")
    assert api.get("/summary", OPS)[1]["day"] == 4


def test_yank_checks(api):
    assert api.post("/yanks", rel(version="1.1.0"), OPS)[0] == 403
    assert api.post("/yanks", rel(version="1.1.0"), T1)[0] == 403
    assert api.post("/yanks", rel(version="1.1.0"))[0] == 401
    assert api.post("/yanks", rel(version="1.1.0"), FEED, key=None)[0] == 422
    assert api.post("/yanks", {**rel(version="1.1.0"), "extra": 1}, FEED)[0] == 422
    assert api.post("/yanks", rel(version="x"), FEED)[0] == 422
    assert api.post("/yanks", rel("pip"), FEED)[0] == 422
    api.post("/releases", rel(version="1.3.0", day=6), FEED)
    status, out = api.post("/yanks", rel(version="1.1.0", day=5), FEED)
    assert (status, out["error"]["code"]) == (409, "stale_time")


def test_yank_retries(api, tmp_path):
    first = api.post("/yanks", rel(version="1.1.0"), FEED, key="y1")
    assert first[0] == 200
    assert api.post("/yanks", rel(version="1.1.0"), FEED, key="y1") == first
    again = api.post("/yanks", rel(version="1.1.0"), FEED, key="y2")
    assert (again[0], again[1]["error"]["code"]) == (409, "already_yanked")
    assert api.post("/yanks", rel(version="1.2.0"), FEED, key="y1")[1]["error"]["code"] == \
        "idempotency_key_reuse"
    api.restart(tmp_path)
    assert api.post("/yanks", rel(version="1.1.0"), FEED, key="y1") == first
    assert api.post("/yanks", rel(version="1.1.0"), FEED, key="y2") == again


# ---- freezes --------------------------------------------------------------------------------

def test_a_freeze(api):
    body = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    assert api.post("/freezes", body, T1) == (201, {"freeze": body})
    body2 = {"deployment_id": "d2", "from": 10, "until": 10, "day": 10}
    assert api.post("/freezes", body2, OPS) == (201, {"freeze": body2})
    assert api.get("/summary", OPS)[1]["day"] == 10
    assert api.post("/freezes", body, T1)[0] == 201                      # freezes may repeat


def test_freeze_checks(api):
    ok = {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}
    assert api.post("/freezes", ok, FEED)[0] == 403
    assert api.post("/freezes", ok, SCANNER)[0] == 403
    assert api.post("/freezes", ok)[0] == 401
    for bad in ({**ok, "from": 9}, {**ok, "until": 11}, {**ok, "day": -1}, {**ok, "from": "12"},
                {**ok, "until": 15.0}, {**ok, "from": True}, {**ok, "extra": 1},
                {**ok, "deployment_id": 3}, {k: v for k, v in ok.items() if k != "until"}):
        assert api.post("/freezes", bad, T1)[0] == 422, bad
    assert api.post("/freezes", {**ok, "from": 10, "until": 10}, T1)[0] == 201
    for caller in (T1, OPS):
        status, out = api.post("/freezes", {**ok, "deployment_id": "nope"}, caller)
        assert (status, out["error"]["code"]) == (404, "not_found")
    status, out = api.post("/freezes", {**ok, "deployment_id": "d2"}, T1)
    assert (status, out["error"]["code"]) == (404, "not_found")      # another team's
    assert api.post("/freezes", {**ok, "deployment_id": "d2"}, T2)[0] == 201


def test_freeze_order_of_checks(api):
    ok = {"deployment_id": "d2", "from": 12, "until": 15, "day": 10}
    # body first, then the key header, then the deployment, then retries, then stale_time
    assert api.post("/freezes", {**ok, "from": 1}, T1, key=None)[0] == 422
    assert api.post("/freezes", ok, T1, key=None)[0] == 422
    assert api.post("/freezes", ok, T1)[0] == 404
    first = api.post("/freezes", {**ok, "deployment_id": "d1"}, T1, key="fz")
    assert first[0] == 201
    api.post("/releases", rel(version="1.3.0", day=20), FEED)
    assert api.post("/freezes", {**ok, "deployment_id": "d1"}, T1, key="fz") == first
    status, out = api.post("/freezes", {**ok, "deployment_id": "d1"}, T1)
    assert (status, out["error"]["code"]) == (409, "stale_time")
    assert api.post("/freezes", {**ok, "deployment_id": "d1"}, T1, key="fz2")[0] == 409
    # a freeze for the other team's deployment is 404 even for a repeated key of another body
    assert api.post("/freezes", {**ok, "from": 30, "until": 31, "day": 30}, T1, key="fz")[1][
        "error"]["code"] == "not_found"


def test_freeze_retries_survive_a_restart(api, tmp_path):
    body = {"deployment_id": "d1", "from": 2, "until": 3, "day": 1}
    first = api.post("/freezes", body, T1, key="fz")
    api.restart(tmp_path)
    assert api.post("/freezes", body, T1, key="fz") == first
    assert api.post("/freezes", body, OPS, key="fz")[0] == 201      # another caller, new key


# ---- the dashboard route ---------------------------------------------------------------------

def test_the_dashboard_is_served_without_a_token(tmp_path):
    api = Api(tmp_path)
    status, body, kind = api.service.handle("GET", "/dashboard", {}, b"")
    assert status == 200 and kind.startswith("text/html")
    page = body.decode()
    for testid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
                   "summary-day", "summary-open-exposures", "summary-overdue",
                   "summary-exploited-open", "summary-risk", "exposures-ecosystem", "exposures"):
        assert f'data-testid="{testid}"' in page, testid
    assert "http://" not in page and "https://" not in page     # nothing from another host
    assert api.call("POST", "/dashboard", {}, key=None)[0] == 405


# ---- a stage-1 service's export --------------------------------------------------------------

STAGE1 = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(
    __file__)))), "stage-1")


def stage1(tmp_path):
    if not os.path.isdir(os.path.join(STAGE1, "app")):
        pytest.skip("the frozen stage-1 folder is not beside stage-2")
    p = Process(tmp_path, free_port())
    p.root = STAGE1
    return p


@pytest.fixture
def old(tmp_path):
    """A running stage-1 service (the frozen code) with a quarter played against it."""
    import test_server_http as http
    saved = http.ROOT
    http.ROOT = STAGE1
    try:
        p = stage1(tmp_path / "old")
        p.start()
    finally:
        http.ROOT = saved
    yield p
    p.kill()


def play_stage1(p):
    r = p.request
    assert r("POST", "/_test/reset", reset_body())[0] == 204
    seen = {}
    for n, v in enumerate(("1.0.0", "1.1.0", "1.2.0")):
        seen[f"rel{n}"] = raw = r("POST", "/releases", {"package": "libz", "version": v,
                                                        "day": 0}, FEED, f"rel{n}")
        assert raw[0] == 201
    seen["adv"] = r("POST", "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
        "likelihood": 100, "day": 0}, FEED, "adv")
    seen["scan"] = r("POST", "/deployments/d1/scans", {"day": 1, "packages": [
        {"package": "libz", "version": "1.0.0"}]}, SCANNER, "scan")
    seen["scan2"] = r("POST", "/deployments/d2/scans", {"day": 1, "packages": [
        {"package": "libz", "version": "1.1.0"}]}, SCANNER, "scan2")
    seen["exp"] = r("POST", "/advisories/A1/exploited", {"day": 2}, FEED, "exp")
    seen["plan"] = r("POST", "/plans", {"day": 3, "slots": 2}, OPS, "plan")
    seen["token"] = r("POST", "/tokens", {"token": "feed-2", "day": 3, "role": "feed"}, OPS,
                      "token")
    seen["refused"] = r("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 3},
                        "feed-2", "refused")
    seen["change"] = r("POST", "/deployments/d1/changes", {"day": 4, "criticality": 5}, OPS,
                       "change")
    assert seen["refused"][0] == 409 and seen["plan"][0] == 201
    return seen


def new_service(tmp_path):
    return Api(tmp_path / "new")


def test_a_stage1_export_continues_the_quarter(old, tmp_path):
    seen = play_stage1(old)
    status, document = old.request("GET", "/_test/export")
    assert status == 200 and document["version"] == 1
    api = new_service(tmp_path)
    assert api.call("POST", "/_test/import", document)[0] == 204
    for path in ("/summary", "/deployments/d1", "/deployments/d2", "/advisories/A1"):
        assert api.get(path, OPS)[0] == 200
    summary = api.get("/summary", OPS)[1]
    assert summary == old.request("GET", "/summary", token=OPS)[1]
    assert [e["deployment_id"] for e in api.get("/exposures", OPS)[1]["exposures"]] == \
        [e["deployment_id"] for e in old.request("GET", "/exposures", token=OPS)[1]["exposures"]]
    # the tokens: the replaced feed token is gone, the new one acts
    assert api.post("/releases", rel(version="1.3.0", day=5), FEED)[0] == 401
    assert api.post("/releases", rel(version="1.3.0", day=5), "feed-2")[0] == 201
    # stage-1 packages are plain; its records carry the ecosystem from now on
    dep = api.get("/deployments/d1", OPS)[1]["deployment"]
    assert dep["packages"][0]["ecosystem"] == "plain" and dep["criticality"] == 5
    assert api.get("/exposures", OPS)[1]["exposures"][0]["ecosystem"] == "plain"
    assert api.post("/plans", {"day": 3, "slots": 2}, OPS)[0] == 409       # already planned
    assert api.post("/releases", rel(version="1.3.0", day=2), "feed-2")[0] == 409   # stale
    # stage-2 features work on the continued quarter
    assert api.post("/releases", rel("wren", version="1.0.0", day=5), "feed-2")[0] == 201


def test_responses_before_the_export_repeat_as_stage1_wrote_them(old, tmp_path):
    seen = play_stage1(old)
    _, document = old.request("GET", "/_test/export")
    api = new_service(tmp_path)
    api.call("POST", "/_test/import", document)
    bodies = {
        "rel0": ({"package": "libz", "version": "1.0.0", "day": 0}, "/releases", "feed-2"),
        "adv": ({"advisory_id": "A1", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
                 "likelihood": 100, "day": 0}, "/advisories", "feed-2"),
        "scan": ({"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                 "/deployments/d1/scans", SCANNER),
        "plan": ({"day": 3, "slots": 2}, "/plans", OPS),
        "change": ({"day": 4, "criticality": 5}, "/deployments/d1/changes", OPS),
        "token": ({"token": "feed-2", "day": 3, "role": "feed"}, "/tokens", OPS),
        "refused": ({"package": "libz", "version": "1.0.0", "day": 3}, "/releases", "feed-2")}
    for key, (body, path, caller) in bodies.items():
        # the stage-2 service is asked in the HTTP way, to compare bytes
        status, raw = api.service.handle(
            "POST", path, {"authorization": f"Bearer {caller}", "idempotency-key": key},
            json.dumps(body).encode())[:2]
        assert (status, json.loads(raw)) == seen[key], key
        assert b"ecosystem" not in raw, key
        want = json.dumps(seen[key][1], separators=(",", ":")).encode()
        assert raw == want, key


def test_a_stage1_export_made_durable_survives_a_restart(old, tmp_path):
    play_stage1(old)
    _, document = old.request("GET", "/_test/export")
    api = new_service(tmp_path)
    assert api.call("POST", "/_test/import", document)[0] == 204
    before = (api.get("/summary", OPS), api.get("/exposures", OPS))
    api.restart(tmp_path / "new")
    assert (api.get("/summary", OPS), api.get("/exposures", OPS)) == before
    # and a stage-2 export of that state imports again, with its checksum
    _, again = api.call("GET", "/_test/export")
    assert again["version"] == 4
    other = Api(tmp_path / "again")
    assert other.call("POST", "/_test/import", again)[0] == 204
    assert other.get("/summary", OPS) == before[0]


def test_an_edited_stage1_export_is_422(old, tmp_path):
    import copy
    play_stage1(old)
    _, document = old.request("GET", "/_test/export")
    api = new_service(tmp_path)
    api.reset()
    api.post("/releases", rel(version="1.0.0"), FEED)
    before = api.get("/summary", OPS)

    def edited(change):
        doc = copy.deepcopy(document)
        change(doc)
        return doc

    from app.server import checksum, dumps

    def signed(records, version=1):
        doc = copy.deepcopy(document)
        doc["records"] = records
        doc["version"] = version
        doc["checksum"] = checksum([dumps(r) for r in records], doc["day"], version)
        return doc

    records = document["records"]
    with_ecosystem = copy.deepcopy(records)
    with_ecosystem[1]["req"]["ecosystem"] = "wren"
    yank = {**records[1], "path": "/yanks", "status": 200,
            "req": {"package": "libz", "version": "1.0.0", "day": 0}}
    bad = [edited(lambda d: d.update(zzz=1)), edited(lambda d: d.update(day=d["day"] + 1)),
           edited(lambda d: d["records"].pop(3)), edited(lambda d: d.update(version=3)),
           edited(lambda d: d.update(version=True)), edited(lambda d: d.update(version=1.0)),
           edited(lambda d: d.update(checksum="0" * 64)),
           edited(lambda d: d["records"][2]["req"].update(version="1.9.9")),
           edited(lambda d: d.update(version=2)),            # wrong checksum for version 2
           signed(with_ecosystem), signed(records + [yank]),
           signed([r for r in records if r.get("path") != "/releases" or r["key"] != "rel1"])]
    for doc in bad:
        assert api.call("POST", "/_test/import", doc)[0] == 422, str(doc)[:100]
    assert api.get("/summary", OPS) == before
    assert api.call("POST", "/_test/import", document)[0] == 204
