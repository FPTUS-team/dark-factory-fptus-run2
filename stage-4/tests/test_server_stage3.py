"""Stage 3 on the server: requirements, as_of reads, stage-2 imports, durability of both."""
import copy
import json
import os

import pytest

import test_server_http as http
from test_server_http import Process, free_port
from test_server_support import FEED, OPS, SCANNER, Api, reset_body, seeded

T1, T2 = "team-token-t1", "team-token-t2"


@pytest.fixture
def api(tmp_path):
    return seeded(tmp_path)


def rel(package="app", version="2.0.0", day=0, ecosystem=None, **more):
    body = {"package": package, "version": version, "day": day, **more}
    if ecosystem:
        body["ecosystem"] = ecosystem
    return body


def need(package="libz", introduced="1.0.0", fixed="2.0.0"):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


# ---- requires -----------------------------------------------------------------------------

def test_a_release_carries_its_requirements(api):
    status, out = api.post("/releases", rel(requires=[need()]), FEED)
    assert status == 201
    assert out["release"] == {"ecosystem": "plain", "package": "app", "version": "2.0.0",
                              "day": 0, "requires": [need()]}
    status, out = api.post("/releases", rel(version="2.1.0", requires=[]), FEED)
    assert out["release"]["requires"] == []
    status, out = api.post("/releases", rel(version="2.2.0"), FEED)
    assert out["release"]["requires"] == []
    open_ended = [need("nowhere-yet", None, None), need("libq", "1.0.0", None)]
    status, out = api.post("/releases", rel(version="2.3.0", requires=open_ended), FEED)
    assert (status, out["release"]["requires"]) == (201, open_ended)     # not released: fine


@pytest.mark.parametrize("requires", [
    "libz", None, {}, [need()] * 2, [need("app")], [need(f"p{i}") for i in range(11)],
    [{"package": "libz"}], [{"range": {"introduced": None, "fixed": None}}],
    [{"package": "libz", "range": {"introduced": "1.0.0"}}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None}, "x": 1}],
    [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}],
    [{"package": "libz", "range": "1.0.0"}], [{"package": "Libz", "range": {
        "introduced": None, "fixed": None}}], [{"package": 3, "range": {
            "introduced": None, "fixed": None}}], ["libz"],
    [need(introduced="2.0.0", fixed="2.0.0")], [need(introduced="3.0.0", fixed="2.0.0")],
    [need(introduced="1.0")], [need(fixed="x")]])
def test_bad_requirements_are_422(api, requires):
    status, out = api.post("/releases", rel(requires=requires), FEED)
    assert (status, out["error"]["code"]) == (422, "validation_failed")


def test_ten_requirements_are_allowed_and_bounds_are_in_the_ecosystem(api):
    ten = [need(f"p{i}") for i in range(10)]
    assert api.post("/releases", rel(requires=ten), FEED)[0] == 201
    wren = need("libz", "1.0.0-rc.1", "1.0.0")
    assert api.post("/releases", rel(ecosystem="wren", requires=[wren]), FEED)[0] == 201
    assert api.post("/releases", rel(ecosystem="wren", version="2.1.0",
                                     requires=[need("libz", "1.0.0", "1.0.0-rc.1")]), FEED)[0] == 422
    heron = [{"package": "libz", "range": {"introduced": "1!0", "fixed": None}}]
    assert api.post("/releases", rel(ecosystem="heron", version="2.0", requires=heron),
                    FEED)[0] == 201
    assert api.post("/releases", rel(ecosystem="plain", version="2.9.0",
                                     requires=[need(introduced="1.0")]), FEED)[0] == 422


def test_requires_is_not_a_field_of_other_bodies(api):
    assert api.post("/yanks", {**rel("libz", "1.1.0"), "requires": []}, FEED)[0] == 422
    assert api.post("/advisories", {"advisory_id": "Z", "package": "libz", "requires": [],
                                    "ranges": [{"introduced": None, "fixed": None}],
                                    "severity": 1, "likelihood": 1, "day": 0}, FEED)[0] == 422


def test_requirements_and_via_show_in_the_records(api):
    api.post("/releases", rel("libz", "1.1.0"), FEED)
    api.post("/releases", rel("app", "1.0.0", requires=[need("libz", "1.0.0", "1.2.0")]), FEED)
    assert api.post("/deployments/d1/scans", {"day": 1, "packages": [
        {"package": "libz", "version": "1.0.0"}, {"package": "app", "version": "1.0.0"}]},
        SCANNER)[0] == 200
    rows = api.get("/exposures", OPS)[1]["exposures"]
    assert rows[0]["via"] == ["app"]


# ---- as_of ----------------------------------------------------------------------------------

def played(tmp_path):
    """d1 runs libz 1.0.0 from day 0; the fix is scanned on day 5; criticality changes on 3."""
    api = seeded(tmp_path)
    api.post("/advisories/A1/exploited", {"day": 2}, FEED)
    api.post("/deployments/d1/changes", {"day": 3, "criticality": 5}, OPS)
    api.post("/deployments/d1/scans", {"day": 5, "packages": [
        {"package": "libz", "version": "1.2.0"}]}, SCANNER)
    api.post("/releases", rel("other", "1.0.0", day=9), FEED)
    return api


def test_as_of_reads_the_past(tmp_path):
    api = played(tmp_path)
    now = api.get("/summary", OPS)[1]
    assert now["day"] == 9 and now["open_exposures"] == 0
    before = api.get("/summary?as_of=4", OPS)[1]
    assert before == {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 1,
                      "risk": 5 * 75 * 10}
    day0 = api.get("/summary?as_of=0", OPS)[1]
    assert day0["risk"] == 3 * 75 and day0["exploited_open"] == 0
    rows = api.get("/exposures?as_of=2", OPS)[1]["exposures"]
    assert [(r["deployment_id"], r["exploited"], r["version"]) for r in rows] == \
        [("d1", True, "1.0.0")]
    assert api.get("/exposures?as_of=1", OPS)[1]["exposures"][0]["exploited"] is False
    assert api.get("/exposures?as_of=5", OPS)[1]["exposures"] == []
    d4 = api.get("/deployments/d1?as_of=4", OPS)[1]["deployment"]
    assert (d4["criticality"], d4["last_scan_day"], d4["packages"][0]["version"]) == \
        (5, 0, "1.0.0")
    d2 = api.get("/deployments/d1?as_of=2", T1)[1]["deployment"]
    assert (d2["criticality"], d2["last_scan_day"]) == (3, 0)
    d9 = api.get("/deployments/d1?as_of=9", OPS)[1]["deployment"]
    assert (d9["last_scan_day"], d9["packages"][0]["version"]) == (5, "1.2.0")
    assert api.get("/deployments/d2?as_of=3", OPS)[1]["deployment"]["last_scan_day"] is None
    assert api.get("/exposures?as_of=9", OPS) == api.get("/exposures", OPS)
    assert api.get("/summary?as_of=9", OPS) == api.get("/summary", OPS)


@pytest.mark.parametrize("value", ["-1", "10", "x", "", "1.5", "01", "1e1", "+1", " 1", "1 ",
                                   "99999999999999999999", "٣"])
def test_a_bad_as_of_is_422(tmp_path, value):
    api = played(tmp_path)
    for path in ("/summary", "/exposures", "/deployments/d1"):
        status, out = api.get(f"{path}?as_of={value}", OPS)
        assert (status, out["error"]["code"]) == (422, "validation_failed"), (path, value)
    assert api.get("/exposures?as_of=1&as_of=2", OPS)[0] == 422


def test_as_of_order_of_checks(tmp_path):
    api = played(tmp_path)
    assert api.get("/exposures?deployment_id=nope&as_of=x", OPS)[0] == 404
    assert api.get("/exposures?deployment_id=d2&as_of=x", T1)[0] == 404
    assert api.get("/exposures?limit=0&as_of=x", OPS)[0] == 422
    assert api.get("/exposures?as_of=x&limit=1", OPS)[0] == 422
    assert api.get("/deployments/nope?as_of=x", OPS)[0] == 404
    assert api.get("/summary?as_of=0", T1)[0] == 403
    assert api.get("/summary?as_of=x", T1)[0] == 403
    assert api.get("/summary?as_of=0")[0] == 401
    assert api.get("/deployments/d1?as_of=0", T2)[0] == 404


def test_as_of_composes_with_the_other_parameters(tmp_path):
    api = played(tmp_path)
    api.post("/deployments/d2/scans", {"day": 9, "packages": [
        {"package": "libz", "version": "1.1.0"}]}, SCANNER)
    got = api.get("/exposures?as_of=9&ecosystem=plain&limit=1", OPS)[1]
    assert got["has_more"] is False and [r["deployment_id"] for r in got["exposures"]] == ["d2"]
    assert api.get("/exposures?as_of=4&ecosystem=wren", OPS)[1]["exposures"] == []
    assert api.get("/exposures?as_of=4&deployment_id=d1&limit=5&after=d0/A1", OPS)[1][
        "exposures"][0]["deployment_id"] == "d1"
    assert api.get("/exposures?as_of=4", T2)[1]["exposures"] == []


def test_a_bare_service_has_day_zero_to_read(tmp_path):
    api = Api(tmp_path)
    api.reset()
    assert api.get("/summary?as_of=0", OPS)[1]["day"] == 0
    assert api.get("/summary?as_of=1", OPS)[0] == 422


def test_requires_and_the_past_survive_a_restart(tmp_path):
    api = played(tmp_path)
    api.post("/releases", rel("app", "1.0.0", day=9, requires=[need("libz", "1.0.0", "1.2.0")]),
             FEED, key="r")
    reads = ["/summary?as_of=4", "/exposures?as_of=2", "/deployments/d1?as_of=4",
             "/exposures", "/summary"]
    before = [api.get(p, OPS) for p in reads]
    first = api.post("/releases", rel("app", "1.0.0", day=9, requires=[need("libz", "1.0.0",
                                                                          "1.2.0")]),
                     FEED, key="r")
    api.restart(tmp_path)
    assert [api.get(p, OPS) for p in reads] == before
    assert api.post("/releases", rel("app", "1.0.0", day=9, requires=[need("libz", "1.0.0",
                                                                         "1.2.0")]),
                    FEED, key="r") == first
    assert first[1]["release"]["requires"] == [need("libz", "1.0.0", "1.2.0")]


# ---- an export of the frozen stage-2 service ---------------------------------------------------

STAGE2 = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(
    __file__)))), "stage-2")


@pytest.fixture
def old(tmp_path):
    """The frozen stage-2 service as a real process, with a quarter played against it."""
    if not os.path.isdir(os.path.join(STAGE2, "app")):
        pytest.skip("the frozen stage-2 folder is not beside stage-3")
    saved = http.ROOT
    http.ROOT = STAGE2
    try:
        p = Process(tmp_path / "old", free_port())
        p.start()
    finally:
        http.ROOT = saved
    yield p
    p.kill()


def play_stage2(p):
    r = p.request
    assert r("POST", "/_test/reset", reset_body(deployments=4))[0] == 204
    seen = {}

    def go(name, path, body, token, method="POST"):
        seen[name] = r(method, path, body, token, name)
        return seen[name]
    for n, (eco, v) in enumerate((("wren", "1.0.0"), ("wren", "1.1.0-rc.1"), ("wren", "1.1.0"),
                                  ("heron", "2.0"), ("heron", "2.1"), ("plain", "1.0.0"),
                                  ("plain", "1.2.0"))):
        assert go(f"rel{n}", "/releases", {"ecosystem": eco, "package": "libz", "version": v,
                                           "day": 0}, FEED)[0] == 201
    go("adv1", "/advisories", {"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                               "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                               "severity": 80, "likelihood": 100, "day": 1}, FEED)
    go("adv2", "/advisories", {"advisory_id": "A2", "ecosystem": "heron", "package": "libz",
                               "ranges": [{"introduced": "2.0", "fixed": "2.1"}],
                               "severity": 95, "likelihood": 100, "day": 1}, FEED)
    for n, (d, eco, v) in enumerate((("d1", "wren", "1.0.0"), ("d2", "heron", "2.0.0"),
                                     ("d3", "wren", "1.0.0"), ("d4", "plain", "1.0.0"))):
        assert go(f"scan{n}", f"/deployments/{d}/scans", {"day": 2, "packages": [
            {"ecosystem": eco, "package": "libz", "version": v}]}, SCANNER)[0] == 200
    go("exp", "/advisories/A1/exploited", {"day": 3}, FEED)
    go("freeze", "/freezes", {"deployment_id": "d2", "from": 5, "until": 6, "day": 4}, OPS)
    go("yank", "/yanks", {"ecosystem": "plain", "package": "libz", "version": "1.2.0",
                          "day": 4}, FEED)
    plan = go("plan", "/plans", {"day": 7, "slots": 2}, OPS)
    assert plan[0] == 201 and plan[1]["plan"]["upgrades"]
    go("token", "/tokens", {"token": "feed-2", "day": 8, "role": "feed"}, OPS)
    go("refused", "/releases", {"package": "libz", "version": "1.0.0", "day": 8}, "feed-2")
    go("change", "/deployments/d1/changes", {"day": 9, "windows": [1, 4]}, OPS)
    assert seen["refused"][0] == 409
    return seen


def test_a_stage2_export_continues_the_quarter(old, tmp_path):
    play_stage2(old)
    status, document = old.request("GET", "/_test/export")
    assert status == 200 and document["version"] == 2
    api = Api(tmp_path / "new")
    assert api.call("POST", "/_test/import", document)[0] == 204
    assert api.get("/summary", OPS) == old.request("GET", "/summary", token=OPS)
    for path in ("/exposures", "/deployments/d1", "/deployments/d2", "/advisories/A1"):
        assert api.get(path, OPS)[0] == 200
    new = api.get("/exposures", OPS)[1]["exposures"]
    was = old.request("GET", "/exposures", token=OPS)[1]["exposures"]
    assert [{k: v for k, v in r.items() if k not in ("via", "accepted_until")} for r in new] == was
    assert all(isinstance(r["via"], list) for r in new)
    # its releases require nothing, and the quarter goes on with stage-3 features
    assert api.post("/releases", rel("libz", "1.4.0", day=9, ecosystem="wren"), "feed-2")[0] == 201
    assert api.post("/releases", rel("app", "1.0.0", day=9, ecosystem="wren",
                                     requires=[need("libz", "1.0.0", "2.0.0")]),
                    "feed-2")[1]["release"]["requires"] == [need("libz", "1.0.0", "2.0.0")]
    assert api.post("/plans", {"day": 7, "slots": 2}, OPS)[0] == 409
    assert api.post("/releases", rel("zz", "1.0.0", day=2), "feed-2")[0] == 409      # stale
    # reading the past starts where the export ended
    for path in ("/summary", "/exposures", "/deployments/d1"):
        assert api.get(f"{path}?as_of=8", OPS)[0] == 422
        assert api.get(f"{path}?as_of=0", OPS)[0] == 422
        assert api.get(f"{path}?as_of=9", OPS)[0] == 200
    assert api.get("/summary?as_of=9", OPS)[1]["day"] == 9


def test_responses_before_a_stage2_export_repeat_byte_for_byte(old, tmp_path):
    seen = play_stage2(old)
    _, document = old.request("GET", "/_test/export")
    api = Api(tmp_path / "new")
    api.call("POST", "/_test/import", document)
    asked = {"rel0": ("/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0",
                                    "day": 0}, "feed-2"),
             "adv1": ("/advisories", {"advisory_id": "A1", "ecosystem": "wren",
                                      "package": "libz", "ranges": [
                                          {"introduced": None, "fixed": "1.1.0"}],
                                      "severity": 80, "likelihood": 100, "day": 1}, "feed-2"),
             "scan0": ("/deployments/d1/scans", {"day": 2, "packages": [
                 {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]}, SCANNER),
             "freeze": ("/freezes", {"deployment_id": "d2", "from": 5, "until": 6, "day": 4},
                        OPS),
             "yank": ("/yanks", {"ecosystem": "plain", "package": "libz", "version": "1.2.0",
                                 "day": 4}, "feed-2"),
             "plan": ("/plans", {"day": 7, "slots": 2}, OPS),
             "token": ("/tokens", {"token": "feed-2", "day": 8, "role": "feed"}, OPS),
             "refused": ("/releases", {"package": "libz", "version": "1.0.0", "day": 8},
                         "feed-2"),
             "change": ("/deployments/d1/changes", {"day": 9, "windows": [1, 4]}, OPS)}
    for key, (path, body, caller) in asked.items():
        status, raw = api.service.handle(
            "POST", path, {"authorization": f"Bearer {caller}", "idempotency-key": key},
            json.dumps(body).encode())[:2]
        assert (status, json.loads(raw)) == seen[key], key
        assert raw == json.dumps(seen[key][1], separators=(",", ":")).encode(), key
    assert b"requires" not in api.service.handle(
        "POST", "/releases", {"authorization": f"Bearer feed-2", "idempotency-key": "rel0"},
        json.dumps(asked["rel0"][1]).encode())[1]


def test_the_floor_survives_a_restart_and_a_second_export(old, tmp_path):
    play_stage2(old)
    _, document = old.request("GET", "/_test/export")
    api = Api(tmp_path / "new")
    assert api.call("POST", "/_test/import", document)[0] == 204
    api.post("/releases", rel("libz", "1.4.0", day=10, ecosystem="wren"), "feed-2")
    before = (api.get("/summary?as_of=10", OPS), api.get("/summary?as_of=9", OPS))
    assert api.get("/summary?as_of=8", OPS)[0] == 422
    api.restart(tmp_path / "new")
    assert api.get("/summary?as_of=8", OPS)[0] == 422
    assert (api.get("/summary?as_of=10", OPS), api.get("/summary?as_of=9", OPS)) == before
    _, again = api.call("GET", "/_test/export")
    assert again["version"] == 4
    other = Api(tmp_path / "again")
    assert other.call("POST", "/_test/import", again)[0] == 204
    assert other.get("/summary?as_of=8", OPS)[0] == 422
    assert other.get("/summary?as_of=9", OPS) == before[1]


def test_an_edited_stage2_export_is_422(old, tmp_path):
    play_stage2(old)
    _, document = old.request("GET", "/_test/export")
    api = Api(tmp_path / "new")
    api.reset()
    api.post("/releases", rel("libz", "1.0.0"), FEED)
    before = api.get("/summary", OPS)
    from app.server import checksum, dumps

    def edited(change):
        doc = copy.deepcopy(document)
        change(doc)
        return doc

    def signed(records, version=2):
        doc = copy.deepcopy(document)
        doc["records"], doc["version"] = records, version
        doc["checksum"] = checksum([dumps(r) for r in records], doc["day"], version)
        return doc

    records = document["records"]
    with_requires = copy.deepcopy(records)
    with_requires[1]["req"]["requires"] = []
    floor = {"t": "floor"}
    bad = [edited(lambda d: d.update(zzz=1)), edited(lambda d: d.update(day=d["day"] + 1)),
           edited(lambda d: d["records"].pop(4)), edited(lambda d: d.update(version=3)),
           edited(lambda d: d.update(version=4)), edited(lambda d: d.update(checksum="0" * 64)),
           edited(lambda d: d["records"][3]["req"].update(version="9.9")),
           signed(with_requires), signed(records + [floor]),
           signed(records[:5] + [{**records[5], "resp": {"release": {}}}] + records[6:]),
           signed(records[:2] + [{**records[2], "req": {**records[2]["req"], "day": 0}}]
                  + records[3:5])]
    for doc in bad:
        assert api.call("POST", "/_test/import", doc)[0] == 422, str(doc)[:100]
    assert api.get("/summary", OPS) == before
    assert api.call("POST", "/_test/import", document)[0] == 204
