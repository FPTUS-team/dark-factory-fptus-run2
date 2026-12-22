"""Idempotency keys, restarts and state transfer."""
import json

from test_server_support import FEED, OPS, SCANNER, Api, seeded

REL = {"package": "libz", "version": "1.3.0", "day": 2}


def test_a_key_is_required_and_bounded(tmp_path):
    api = seeded(tmp_path)
    assert api.post("/releases", REL, FEED, key=None)[0] == 422
    assert api.post("/releases", REL, FEED, key="")[0] == 422
    assert api.post("/releases", REL, FEED, key="k" * 201)[0] == 422
    assert api.post("/releases", REL, FEED, key="k" * 200)[0] == 201


def test_a_repeat_returns_the_first_response(tmp_path):
    api = seeded(tmp_path)
    first = api.post("/releases", REL, FEED, key="same")
    again = api.post("/releases", REL, FEED, key="same")
    assert first == again and first[0] == 201


def test_a_repeat_of_a_refusal_returns_it_again(tmp_path):
    api = seeded(tmp_path)
    first = api.post("/releases", {**REL, "version": "1.0.0"}, FEED, key="r")
    assert first[0] == 409
    api.post("/releases", {**REL, "version": "1.0.0"}, FEED, key="other")
    assert api.post("/releases", {**REL, "version": "1.0.0"}, FEED, key="r") == first


def test_the_same_key_with_another_body_or_path_is_409(tmp_path):
    api = seeded(tmp_path)
    api.post("/releases", REL, FEED, key="same")
    status, out = api.post("/releases", {**REL, "version": "1.4.0"}, FEED, key="same")
    assert (status, out["error"]["code"]) == (409, "idempotency_key_reuse")
    status, out = api.post("/advisories/A1/exploited", {"day": 2}, FEED, key="same")
    assert (status, out["error"]["code"]) == (409, "idempotency_key_reuse")


def test_a_retry_is_recognised_before_the_stale_check(tmp_path):
    api = seeded(tmp_path)
    first = api.post("/releases", REL, FEED, key="early")
    api.post("/releases", {**REL, "version": "1.4.0", "day": 9}, FEED)
    assert api.post("/releases", REL, FEED, key="early") == first


def test_keys_belong_to_the_caller_not_its_token(tmp_path):
    api = seeded(tmp_path)
    first = api.post("/releases", REL, FEED, key="mine")
    api.post("/tokens", {"token": "feed-2", "day": 2, "role": "feed"}, OPS)
    assert api.post("/releases", REL, "feed-2", key="mine") == first
    # the scanner is another caller: the same key is a new key there
    assert api.post("/deployments/d2/scans", {"day": 3, "packages": []}, SCANNER,
                    key="mine")[0] == 200


def test_a_repeated_plan_is_not_planned_twice(tmp_path):
    api = seeded(tmp_path)
    first = api.post("/plans", {"day": 3, "slots": 2}, OPS, key="p")
    assert first[0] == 201
    assert api.post("/plans", {"day": 3, "slots": 2}, OPS, key="p") == first
    assert api.post("/plans", {"day": 3, "slots": 2}, OPS, key="q")[0] == 409


def test_state_and_retries_survive_a_restart(tmp_path):
    api = seeded(tmp_path)
    first = api.post("/releases", REL, FEED, key="before")
    flag = api.post("/advisories/A1/exploited", {"day": 3}, FEED, key="flag")
    api.post("/tokens", {"token": "feed-2", "day": 3, "role": "feed"}, OPS)
    before = (api.get("/exposures", OPS), api.get("/summary", OPS))
    api.restart(tmp_path)
    assert (api.get("/exposures", OPS), api.get("/summary", OPS)) == before
    assert api.post("/releases", REL, "feed-2", key="before") == first
    assert api.post("/advisories/A1/exploited", {"day": 3}, "feed-2", key="flag") == flag
    assert api.post("/releases", REL, FEED, key="x")[0] == 401
    assert api.post("/releases", {**REL, "day": 1}, "feed-2")[0] == 409  # stale: day was 3


def test_a_torn_last_line_is_dropped(tmp_path):
    api = seeded(tmp_path)
    before = api.get("/summary", OPS)
    with open(tmp_path / "journal.jsonl", "ab") as fh:
        fh.write(b'{"t":"op","who":["feed",null],"key":"half')
    api.restart(tmp_path)
    assert api.get("/summary", OPS) == before
    assert api.post("/releases", REL, FEED)[0] == 201
    api.restart(tmp_path)
    assert api.get("/summary", OPS)[1]["day"] == 2


def test_export_and_import_restore_the_service(tmp_path):
    api = seeded(tmp_path / "a")
    api.post("/advisories/A1/exploited", {"day": 1}, FEED, key="f")
    plan = api.post("/plans", {"day": 1, "slots": 2}, OPS, key="pl")
    status, document = api.call("GET", "/_test/export")
    assert status == 200
    other = Api(tmp_path / "b")
    assert other.call("POST", "/_test/import", document)[0] == 204
    for path in ("/exposures", "/summary", "/deployments/d1", "/advisories/A1"):
        assert other.get(path, OPS) == api.get(path, OPS)
    assert other.post("/plans", {"day": 1, "slots": 2}, OPS, key="pl") == plan
    assert other.post("/advisories/A1/exploited", {"day": 1}, FEED, key="f")[0] == 200
    other.restart(tmp_path / "b")                      # the import is durable
    assert other.get("/summary", OPS) == api.get("/summary", OPS)


def test_a_bad_import_changes_nothing(tmp_path):
    api = seeded(tmp_path)
    before = api.get("/summary", OPS)
    status, document = api.call("GET", "/_test/export")
    for bad in ({"x": 1}, [], "text", {**document, "format": "other"},
                {**document, "records": "no"},
                {**document, "records": [document["records"][1]]},
                {**document, "records": document["records"] + [{"t": "op"}]},
                {**document, "records": document["records"] + [
                    {"t": "op", "who": ["feed", None], "key": "k", "path": "/releases",
                     "req": {"package": "libz", "version": "1.0.0", "day": 0},
                     "status": 201, "resp": {}}]}):
        assert api.call("POST", "/_test/import", bad)[0] == 422, bad
    assert api.call("POST", "/_test/import", raw=b"{")[0] == 422
    assert api.get("/summary", OPS) == before


def test_export_is_json_with_every_record(tmp_path):
    api = seeded(tmp_path)
    _, document = api.call("GET", "/_test/export")
    assert document["format"] and document["day"] == 0
    assert len(document["records"]) == 6   # reset, 3 releases, 1 advisory, 1 scan
    json.dumps(document)


def _signed(document, records):
    from app.server import checksum, dumps
    lines = [dumps(r) for r in records]
    return {**document, "records": records,
            "checksum": checksum(lines, document["day"])}


def test_an_edited_or_forged_document_is_422_and_changes_nothing(tmp_path):
    import copy
    api = seeded(tmp_path)
    api.post("/advisories/A1/exploited", {"day": 1}, FEED, key="f")
    before = (api.get("/summary", OPS), api.get("/exposures", OPS))
    _, document = api.call("GET", "/_test/export")
    assert len(document["checksum"]) == 64

    def edited(change):
        doc = copy.deepcopy(document)
        change(doc)
        return doc

    def edit_a_record(d):                     # one value changed, checksum left alone
        d["records"][0]["body"]["deployments"][0]["criticality"] = 4

    def remove_a_record(d):
        del d["records"][2]

    def missing(name):
        return edited(lambda d: d.pop(name))

    bad = [edited(lambda d: d.update(zzz=1)), missing("format"), missing("version"),
           missing("day"), missing("records"), missing("checksum"),
           edited(lambda d: d.update(version=4)), edited(lambda d: d.update(version=1)),
           edited(lambda d: d.update(version=2)), edited(lambda d: d.update(version="3")),
           edited(lambda d: d.update(day=d["day"] + 1)),
           edited(lambda d: d.update(day=str(d["day"]))),
           edited(lambda d: d["records"][3].update(extra=1)),
           _signed(edited(lambda d: None), [document["records"][0]] + [
               {**r, "extra": 1} for r in document["records"][1:2]]),
           _signed(edited(lambda d: None), [{**document["records"][0], "extra": 1}]),
           edited(edit_a_record), edited(remove_a_record),
           edited(lambda d: d.update(checksum="0" * 64)),
           edited(lambda d: d.pop("checksum")), edited(lambda d: d.update(day=0)),
           [], "text", None, 5, {}, {"records": []},
           # a consistent checksum over records the service would not have written
           _signed(document, [{**document["records"][0], "body": {
               **document["records"][0]["body"], "feed_token": "feed-token-x"}}] +
               document["records"][1:5] + [{**document["records"][5], "resp": {"x": 1}}]),
           _signed(document, document["records"][:2] + [
               {**document["records"][2], "req": {"package": "libz", "version": "1.1.0",
                                                  "day": -1}}]),
           _signed(document, [
               document["records"][0], document["records"][1],
               {**document["records"][2], "req": {"package": "libz", "version": "1.1.0",
                                                  "day": 5}},
               {**document["records"][3], "req": {"package": "libz", "version": "1.2.0",
                                                  "day": 1}}]),
           _signed(document, [document["records"][0]] + [
               {**r, "req": {**r["req"], "criticality": "x"}} for r in document["records"][1:2]])]
    for doc in bad:
        assert api.call("POST", "/_test/import", doc)[0] == 422, str(doc)[:120]
    assert (api.get("/summary", OPS), api.get("/exposures", OPS)) == before
    api.restart(tmp_path)
    assert (api.get("/summary", OPS), api.get("/exposures", OPS)) == before
    assert api.call("POST", "/_test/import", document)[0] == 204
