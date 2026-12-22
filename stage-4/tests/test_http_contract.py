"""HTTP contract tests derived from the Exposure stage-1 specification.

Each test talks to a real `python -m app` subprocess (a free port from the operating system, fresh DATA_DIR) over HTTP.
They skip cleanly while the server is not in the tree.  Section numbers (§) refer to the spec.
"""
from __future__ import annotations

import copy
import itertools
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

import pytest

httpx = pytest.importorskip("httpx")

STAGE = pathlib.Path(__file__).resolve().parent.parent
HAVE_SERVER = (STAGE / "app" / "server.py").exists() and (STAGE / "app" / "__main__.py").exists()
pytestmark = pytest.mark.skipif(not HAVE_SERVER, reason="app/server.py is not in the tree yet")


FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
T1, T2 = "team-token-t1", "team-token-t2"
FLEET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
         "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
}
AUTO = object()
NOBODY = object()


# --------------------------------------------------------------------------- plumbing
class Reply:
    def __init__(self, response):
        self.status = response.status_code
        self.text = response.text
        try:
            self.body = response.json()
        except ValueError:
            self.body = None

    def __repr__(self):
        return f"<{self.status} {self.text[:300]}>"

    @property
    def code(self):
        try:
            return self.body["error"]["code"]
        except (TypeError, KeyError):
            return None

    def same(self):
        return (self.status, self.body)


def free(port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) != 0


def free_port() -> int:
    """A port the operating system has just given out: bind to 0 and read it back."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Server:
    """One `python -m app` process on a port and a data directory.

    Without a port the server takes a free one from the operating system; a restart on the same
    Server keeps the port it had."""

    def __init__(self, port: int | None = None, data_dir: str | None = None):
        self.port = port or free_port()
        self.started = False
        self.data_dir = data_dir or tempfile.mkdtemp(prefix="exposure-data-")
        self.own_dir = data_dir is None
        self.proc = None
        self.client = None
        self.log = None

    def start(self, timeout: float = 60.0, cwd=None) -> float:
        if not self.started and not free(self.port):
            self.port = free_port()
        assert free(self.port), f"port {self.port} is already in use"
        self.started = True
        env = {**os.environ, "PORT": str(self.port), "DATA_DIR": self.data_dir,
               "PYTHONUNBUFFERED": "1"}
        self.log = open(pathlib.Path(self.data_dir).parent / f"exposure-{self.port}.log", "ab")
        began = time.time()
        self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=cwd or STAGE, env=env,
                                     stdout=self.log, stderr=subprocess.STDOUT)
        self.client = httpx.Client(base_url=f"http://127.0.0.1:{self.port}", timeout=10.0)
        while time.time() - began < timeout:
            if self.proc.poll() is not None:
                raise RuntimeError(f"the service exited with {self.proc.returncode}")
            try:
                if self.client.get("/health").status_code == 200:
                    return time.time() - began
            except httpx.TransportError:
                pass
            time.sleep(0.05)
        raise RuntimeError("the service was not healthy in time")

    def kill(self) -> None:
        """Stop the process with no chance to shut down."""
        if self.proc is not None and self.proc.poll() is None:
            if sys.platform == "win32":
                # a venv's python.exe starts the real interpreter as a child: take both
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                               capture_output=True)
            self.proc.kill()
            self.proc.wait()
        deadline = time.time() + 10
        while not free(self.port) and time.time() < deadline:
            time.sleep(0.05)
        if self.client is not None:
            self.client.close()
            self.client = None

    def stop(self) -> None:
        self.kill()
        if self.log is not None:
            self.log.close()
        if self.own_dir:
            shutil.rmtree(self.data_dir, ignore_errors=True)


class Api:
    """Requests with the right headers; every POST gets a fresh idempotency key unless told."""

    def __init__(self, server: Server):
        self.server = server

    def call(self, method, path, token=None, body=NOBODY, key=AUTO, headers=None, raw=None,
             params=None):
        head = dict(headers or {})
        if token is not None:
            head["Authorization"] = f"Bearer {token}"
        if key is AUTO:
            key = f"k-{uuid.uuid4().hex}" if method == "POST" else None
        if key is not None:
            head["Idempotency-Key"] = key
        content = raw
        if content is None and body is not NOBODY:
            content = json.dumps(body)
        if content is not None:
            head["Content-Type"] = "application/json"
        return Reply(self.server.client.request(method, path, headers=head, content=content,
                                                params=params))

    def get(self, token, path, **kw):
        return self.call("GET", path, token, **kw)

    def post(self, token, path, body=NOBODY, **kw):
        return self.call("POST", path, token, body, **kw)

    # conveniences ---------------------------------------------------------------
    def reset(self, body=None):
        r = self.call("POST", "/_test/reset", body=body or FLEET, key=None)
        assert r.status == 204, r
        return r

    def release(self, package, version, day=0, ecosystem=None, requires=None, **kw):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        if requires is not None:
            body["requires"] = requires
        return self.post(kw.pop("token", FEED), "/releases", body, **kw)

    def advisory(self, advisory_id="A1", package="libz", ranges=None, severity=75,
                 likelihood=100, day=0, ecosystem=None, **kw):
        body = {"advisory_id": advisory_id, "package": package,
                "ranges": ranges if ranges is not None
                else [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": severity, "likelihood": likelihood, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.post(kw.pop("token", FEED), "/advisories", body, **kw)

    def scan(self, deployment, day, packages=None, **kw):
        """`packages` maps a package, or "ecosystem/package", to the version it runs."""
        entries = []
        for name, version in (packages or {}).items():
            entry = {"package": name, "version": version}
            if "/" in name:
                entry["ecosystem"], entry["package"] = name.split("/")
            entries.append(entry)
        return self.post(kw.pop("token", SCANNER), f"/deployments/{deployment}/scans",
                         {"day": day, "packages": entries}, **kw)

    def yank(self, package, version, day=0, ecosystem=None, **kw):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.post(kw.pop("token", FEED), "/yanks", body, **kw)

    def freeze(self, deployment_id, start, until, day=0, **kw):
        return self.post(kw.pop("token", OPS), "/freezes",
                         {"deployment_id": deployment_id, "from": start, "until": until,
                          "day": day}, **kw)

    def change(self, deployment, day, **fields):
        key = fields.pop("key", AUTO)
        return self.post(OPS, f"/deployments/{deployment}/changes", {"day": day, **fields},
                         key=key)

    def plan(self, day, slots, **kw):
        return self.post(kw.pop("token", OPS), "/plans", {"day": day, "slots": slots}, **kw)

    def exposures(self, token=OPS, **params):
        r = self.get(token, "/exposures", params=params or None)
        assert r.status == 200, r
        return r.body["exposures"]

    def summary(self, **params):
        r = self.get(OPS, "/summary", params=params or None)
        assert r.status == 200, r
        return r.body

    def libz(self):
        """libz 1.0.0, 1.1.0, 1.2.0 released on day 0."""
        for v in ("1.0.0", "1.1.0", "1.2.0"):
            assert self.release("libz", v).status == 201


def expect(reply, status, code=None):
    assert reply.status == status, reply
    if status >= 400:
        assert isinstance(reply.body, dict) and set(reply.body) == {"error"}, reply
        assert isinstance(reply.body["error"].get("message"), str), reply
        assert reply.code == (code or reply.code), reply
    if code is not None:
        assert reply.code == code, reply
    return reply


@pytest.fixture(scope="module")
def server():
    srv = Server()
    srv.start()
    yield srv
    srv.stop()


@pytest.fixture
def api(server):
    handle = Api(server)
    handle.reset()
    return handle


@pytest.fixture(scope="module")
def server_b():
    srv = Server()
    srv.start()
    yield srv
    srv.stop()


# ------------------------------------------------------------------------ health, reset
def test_health(server):
    assert server.client.get("/health").status_code == 200


def test_reset_gives_a_clean_state(api):
    api.libz()
    api.advisory()
    api.scan("d1", 5, {"libz": "1.0.0"})
    api.plan(6, 3)
    api.reset()
    assert api.summary() == {"day": 0, "open_exposures": 0, "overdue": 0,
                             "exploited_open": 0, "risk": 0}
    expect(api.get(OPS, "/advisories/A1"), 404)
    d = expect(api.get(OPS, "/deployments/d1"), 200).body["deployment"]
    assert d["packages"] == [] and d["last_scan_day"] is None
    assert api.release("libz", "1.0.0", 0).status == 201      # day is 0 again, nothing released
    assert api.plan(6, 1).status == 201                        # no plan for day 6 any more


RESET_BAD = {
    "missing teams": lambda b: b.pop("teams"),
    "missing feed_token": lambda b: b.pop("feed_token"),
    "extra field": lambda b: b.update(extra=1),
    "empty token": lambda b: b.update(ops_token=""),
    "duplicate team": lambda b: b["teams"].append(dict(b["teams"][0], token="other")),
    "duplicate token": lambda b: b.update(ops_token=T1),
    "unknown team": lambda b: b["deployments"][0].update(team_id="nope"),
    "criticality 0": lambda b: b["deployments"][0].update(criticality=0),
    "criticality 6": lambda b: b["deployments"][0].update(criticality=6),
    "criticality bool": lambda b: b["deployments"][0].update(criticality=True),
    "windows empty": lambda b: b["deployments"][0].update(windows=[]),
    "windows 7": lambda b: b["deployments"][0].update(windows=[7]),
    "windows duplicate": lambda b: b["deployments"][0].update(windows=[1, 1]),
    "duplicate deployment": lambda b: b["deployments"].append(dict(b["deployments"][0])),
    "deployment extra field": lambda b: b["deployments"][0].update(zzz=1),
    "team extra field": lambda b: b["teams"][0].update(zzz=1),
}


@pytest.mark.parametrize("name", list(RESET_BAD))
def test_a_bad_reset_changes_nothing(api, name):
    api.libz()
    api.advisory()
    api.scan("d1", 2, {"libz": "1.0.0"})
    body = copy.deepcopy(FLEET)
    RESET_BAD[name](body)
    expect(api.call("POST", "/_test/reset", body=body, key=None), 422, "validation_failed")
    assert len(api.exposures()) == 1 and api.summary()["day"] == 2
    expect(api.call("POST", "/_test/reset", raw="{", key=None), 422, "validation_failed")


# ------------------------------------------------------------------- authentication (§5)
ENDPOINTS = {   # name: (method, path, body, callers that are allowed)
    "tokens": ("POST", "/tokens", {"team_id": "t1", "token": "x", "day": 0}, {"ops"}),
    "releases": ("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 0}, {"feed"}),
    "advisories": ("POST", "/advisories", None, {"feed"}),
    "exploited": ("POST", "/advisories/A1/exploited", {"day": 0}, {"feed"}),
    "scans": ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, {"scanner"}),
    "deployment": ("GET", "/deployments/d1", None, {"team", "ops"}),
    "changes": ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, {"ops"}),
    "exposures": ("GET", "/exposures", None, {"team", "ops"}),
    "plans": ("POST", "/plans", {"day": 0, "slots": 1}, {"ops"}),
    "yanks": ("POST", "/yanks", {"package": "p", "version": "1.0.0", "day": 0}, {"feed"}),
    "freezes": ("POST", "/freezes", {"deployment_id": "d1", "from": 1, "until": 2, "day": 0},
                {"team", "ops"}),
    "summary": ("GET", "/summary", None, {"ops"}),
    "advisory": ("GET", "/advisories/A1", None, {"ops"}),
}
CALLERS = {"feed": FEED, "scanner": SCANNER, "ops": OPS, "team": T1}


def endpoint_call(api, name, token):
    method, path, body, _ = ENDPOINTS[name]
    if name == "advisories":
        body = {"advisory_id": "A9", "package": "libz", "severity": 1, "likelihood": 1,
                "ranges": [{"introduced": None, "fixed": None}], "day": 0}
    return api.call(method, path, token, NOBODY if body is None else body)


@pytest.mark.parametrize("name", list(ENDPOINTS))
def test_no_or_unknown_token_is_401(api, name):
    for token in (None, "nope", FEED + "x", FEED.upper()):
        expect(endpoint_call(api, name, token), 401, "unauthenticated")
    r = api.call(ENDPOINTS[name][0], ENDPOINTS[name][1], None, NOBODY,
                 headers={"Authorization": "Bearer"})
    expect(r, 401, "unauthenticated")
    r = api.call(ENDPOINTS[name][0], ENDPOINTS[name][1], None, NOBODY,
                 headers={"Authorization": "Basic " + FEED})
    expect(r, 401, "unauthenticated")


@pytest.mark.parametrize("name,caller", [(n, c) for n in ENDPOINTS for c in CALLERS
                                         if c not in ENDPOINTS[n][3]])
def test_a_known_token_that_may_not_is_403(api, name, caller):
    expect(endpoint_call(api, name, CALLERS[caller]), 403, "forbidden")


def test_401_beats_everything(api):
    r = api.call("POST", "/deployments/zz/scans", "nope", raw="{")
    expect(r, 401, "unauthenticated")


def test_403_beats_404_and_422(api):
    expect(api.call("POST", "/deployments/zz/scans", T1, {"bad": 1}), 403)       # not scanner
    expect(api.call("POST", "/advisories/zz/exploited", SCANNER, raw="{"), 403)
    expect(api.call("POST", "/plans", FEED, {"day": "x"}), 403)
    expect(api.call("GET", "/deployments/zz", SCANNER), 403)


def test_404_beats_422_beats_key_and_stale(api):
    expect(api.call("POST", "/deployments/zz/scans", SCANNER, {"day": "x"}), 404, "not_found")
    expect(api.call("POST", "/deployments/zz/changes", OPS, {}), 404)
    expect(api.call("POST", "/advisories/zz/exploited", FEED, {}), 404)
    assert api.release("libz", "1.0.0", 10).status == 201
    # 404 before stale_time, 422 before stale_time
    expect(api.scan("zz", 3), 404)
    expect(api.call("POST", "/deployments/d1/scans", SCANNER, {"day": 3}), 422)
    expect(api.call("POST", "/deployments/d1/scans", SCANNER, {"day": 3, "packages": "x"}), 422)


def test_a_team_sees_only_its_own_deployments(api):
    api.libz()
    api.advisory()
    for dep in ("d1", "d2", "d3"):
        api.scan(dep, 1, {"libz": "1.0.0"})
    expect(api.get(T1, "/deployments/d1"), 200)
    expect(api.get(T1, "/deployments/d2"), 404, "not_found")
    expect(api.get(T2, "/deployments/d1"), 404, "not_found")
    expect(api.get(T1, "/deployments/zz"), 404)
    assert [e["deployment_id"] for e in api.exposures(T1)] == ["d1", "d3"]
    assert [e["deployment_id"] for e in api.exposures(T2)] == ["d2"]
    assert [e["deployment_id"] for e in api.exposures(OPS)] == ["d1", "d2", "d3"]
    expect(api.get(T1, "/exposures", params={"deployment_id": "d2"}), 404, "not_found")
    expect(api.get(T1, "/exposures", params={"deployment_id": "zz"}), 404)
    expect(api.get(OPS, "/exposures", params={"deployment_id": "zz"}), 404)
    assert [e["deployment_id"] for e in api.exposures(T1, deployment_id="d3")] == ["d3"]


# ---------------------------------------------------------------------- tokens (§5)
def test_new_feed_token_replaces_the_old(api):
    r = expect(api.post(OPS, "/tokens", {"role": "feed", "token": "feed-2", "day": 12}), 200)
    assert "feed-2" not in r.text and r.body["token"]["day"] == 12
    assert r.body["token"].get("role", "feed") == "feed"
    expect(api.release("libz", "1.0.0", 12, token=FEED), 401)
    expect(api.release("libz", "1.0.0", 12, token="feed-2"), 201)


def test_new_team_and_scanner_tokens(api):
    r = expect(api.post(OPS, "/tokens", {"team_id": "t1", "token": "t1-new", "day": 2}), 200)
    assert r.body == {"token": {"team_id": "t1", "day": 2}}
    expect(api.get(T1, "/deployments/d1"), 401)
    expect(api.get("t1-new", "/deployments/d1"), 200)
    expect(api.get(T2, "/deployments/d2"), 200)                 # the other team is untouched
    expect(api.post(OPS, "/tokens", {"role": "scanner", "token": "sc-2", "day": 2}), 200)
    expect(api.scan("d1", 2, token=SCANNER), 401)
    expect(api.scan("d1", 2, token="sc-2"), 200)


def test_a_token_change_moves_the_highest_day(api):
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": "f2", "day": 20}), 200)
    expect(api.release("libz", "1.0.0", 19, token="f2"), 409, "stale_time")


@pytest.mark.parametrize("body", [
    {"role": "feed", "team_id": "t1", "token": "x", "day": 0},
    {"token": "x", "day": 0},
    {"role": "ops", "token": "x", "day": 0},
    {"role": "team", "token": "x", "day": 0},
    {"role": "feed", "token": "", "day": 0},
    {"role": "feed", "token": 5, "day": 0},
    {"role": "feed", "day": 0},
    {"role": "feed", "token": "x"},
    {"role": "feed", "token": "x", "day": 0, "extra": 1},
    {"team_id": "t1", "token": "x", "day": -1},
    {"team_id": 5, "token": "x", "day": 0},
    {"team_id": "bad id!", "token": "x", "day": 0},
])
def test_bad_token_requests_are_422(api, body):
    expect(api.post(OPS, "/tokens", body), 422, "validation_failed")


def test_token_errors(api):
    expect(api.post(OPS, "/tokens", {"team_id": "nope", "token": "x", "day": 0}), 404,
           "not_found")
    for taken in (FEED, SCANNER, OPS, T1, T2):
        expect(api.post(OPS, "/tokens", {"role": "feed", "token": taken, "day": 0}), 409,
               "token_taken")
        expect(api.post(OPS, "/tokens", {"team_id": "t2", "token": taken, "day": 0}), 409,
               "token_taken")
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": "f2", "day": 0}), 200)
    # the replaced token is "held in the past": still taken, and still unknown
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": FEED, "day": 0}), 409,
           "token_taken")
    expect(api.post(OPS, "/tokens", {"team_id": "t1", "token": "f2", "day": 0}), 409,
           "token_taken")
    expect(api.release("libz", "1.0.0", token=FEED), 401)
    assert api.summary()["day"] == 0


def test_idempotency_keys_survive_a_token_change(api):
    first = expect(api.release("libz", "1.0.0", 1, key="keep-me"), 201)
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": "f2", "day": 1}), 200)
    again = api.release("libz", "1.0.0", 1, key="keep-me", token="f2")
    assert again.same() == first.same()
    expect(api.release("libz", "1.1.0", 1, key="keep-me", token="f2"), 409,
           "idempotency_key_reuse")
    # a key of the old token's caller is not one of ops'
    assert api.post(OPS, "/plans", {"day": 1, "slots": 0}, key="keep-me").status == 201


# ------------------------------------------------------------------ validation (§3, §4)
def bad(base, **changes):
    out = copy.deepcopy(base)
    for k, v in changes.items():
        if v is KeyError:
            out.pop(k)
        else:
            out[k] = v
    return out


REL = {"package": "libz", "version": "1.0.0", "day": 0}
ADV = {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0",
                                                          "fixed": "1.2.0"}],
       "severity": 75, "likelihood": 100, "day": 0}
SCAN = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}
RANGE = {"introduced": "1.0.0", "fixed": "1.2.0"}

BAD_VERSIONS = ["1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", " 1.2.3", "1.2.3 ", "1.2.3\n",
                "1000000000.0.0", "0.1000000000.0", "0.0.1000000000", "-1.0.0", "1.2.x", "",
                "v1.0.0", "1.2.3-rc1", "1..3", 5, None, True, [], {"a": 1}]
BAD_NAMES = ["", "Libz", "-lib", "lib_z", "a" * 65, "li bz", "lib/z", "libz\n", 5, None, [], True]
BAD_IDS = ["", "a b", "a/b", "a" * 65, "é", "A1\n", 5, None, []]
BAD_INTS_DAY = [-1, True, False, 1.5, 3.0, "1", None, [], {}, "x"]

INVALID = {}
for i, v in enumerate(BAD_VERSIONS):
    INVALID[f"release version {i} {v!r}"] = ("/releases", FEED, bad(REL, version=v))
for i, v in enumerate(BAD_NAMES):
    INVALID[f"release package {i} {v!r}"] = ("/releases", FEED, bad(REL, package=v))
for i, v in enumerate(BAD_INTS_DAY):
    INVALID[f"release day {i} {v!r}"] = ("/releases", FEED, bad(REL, day=v))
for name in ("package", "version", "day"):
    INVALID[f"release without {name}"] = ("/releases", FEED, bad(REL, **{name: KeyError}))
INVALID["release extra field"] = ("/releases", FEED, bad(REL, extra=1))
for i, v in enumerate(BAD_IDS):
    INVALID[f"advisory id {i} {v!r}"] = ("/advisories", FEED, bad(ADV, advisory_id=v))
for i, v in enumerate(BAD_NAMES):
    INVALID[f"advisory package {i} {v!r}"] = ("/advisories", FEED, bad(ADV, package=v))
for i, v in enumerate(BAD_INTS_DAY):
    INVALID[f"advisory day {i} {v!r}"] = ("/advisories", FEED, bad(ADV, day=v))
for i, v in enumerate([-1, 101, True, 1.5, 50.0, "5", None, 10 ** 12]):
    INVALID[f"advisory severity {i} {v!r}"] = ("/advisories", FEED, bad(ADV, severity=v))
for i, v in enumerate([-1, 1001, True, 1.5, 5.0, "5", None]):
    INVALID[f"advisory likelihood {i} {v!r}"] = ("/advisories", FEED, bad(ADV, likelihood=v))
for name in ("advisory_id", "package", "ranges", "severity", "likelihood", "day"):
    INVALID[f"advisory without {name}"] = ("/advisories", FEED, bad(ADV, **{name: KeyError}))
INVALID["advisory extra field"] = ("/advisories", FEED, bad(ADV, exploited_day=3))
INVALID["advisory zero ranges"] = ("/advisories", FEED, bad(ADV, ranges=[]))
INVALID["advisory 11 ranges"] = ("/advisories", FEED, bad(ADV, ranges=[RANGE] * 11))
INVALID["advisory ranges not a list"] = ("/advisories", FEED, bad(ADV, ranges=RANGE))
INVALID["advisory range not an object"] = ("/advisories", FEED, bad(ADV, ranges=["1.0.0"]))
INVALID["advisory range extra field"] = ("/advisories", FEED,
                                         bad(ADV, ranges=[dict(RANGE, extra=1)]))
INVALID["advisory range no fixed"] = ("/advisories", FEED, bad(ADV, ranges=[{"introduced": None}]))
INVALID["advisory range no introduced"] = ("/advisories", FEED, bad(ADV, ranges=[{"fixed": None}]))
INVALID["advisory range empty"] = ("/advisories", FEED, bad(ADV, ranges=[{}]))
for i, v in enumerate(BAD_VERSIONS):
    if v is not None:
        INVALID[f"advisory introduced {i} {v!r}"] = ("/advisories", FEED, bad(
            ADV, ranges=[{"introduced": v, "fixed": "2.0.0"}]))
        INVALID[f"advisory fixed {i} {v!r}"] = ("/advisories", FEED, bad(
            ADV, ranges=[{"introduced": "1.0.0", "fixed": v}]))
INVALID["advisory introduced equals fixed"] = ("/advisories", FEED, bad(
    ADV, ranges=[{"introduced": "1.2.0", "fixed": "1.2.0"}]))
INVALID["advisory introduced after fixed"] = ("/advisories", FEED, bad(
    ADV, ranges=[{"introduced": "1.10.0", "fixed": "1.9.0"}]))
INVALID["advisory second range inverted"] = ("/advisories", FEED, bad(
    ADV, ranges=[RANGE, {"introduced": "3.0.0", "fixed": "2.0.0"}]))
INVALID["exploited without day"] = ("/advisories/A1/exploited", FEED, {})
INVALID["exploited extra field"] = ("/advisories/A1/exploited", FEED, {"day": 1, "x": 1})
for i, v in enumerate(BAD_INTS_DAY):
    INVALID[f"exploited day {i} {v!r}"] = ("/advisories/A1/exploited", FEED, {"day": v})
for i, v in enumerate(BAD_INTS_DAY):
    INVALID[f"scan day {i} {v!r}"] = ("/deployments/d1/scans", SCANNER, bad(SCAN, day=v))
for i, v in enumerate(BAD_VERSIONS):
    INVALID[f"scan version {i} {v!r}"] = ("/deployments/d1/scans", SCANNER, bad(
        SCAN, packages=[{"package": "libz", "version": v}]))
for i, v in enumerate(BAD_NAMES):
    INVALID[f"scan package {i} {v!r}"] = ("/deployments/d1/scans", SCANNER, bad(
        SCAN, packages=[{"package": v, "version": "1.0.0"}]))
INVALID["scan duplicate package"] = ("/deployments/d1/scans", SCANNER, bad(
    SCAN, packages=[{"package": "libz", "version": "1.0.0"},
                    {"package": "libz", "version": "1.1.0"}]))
INVALID["scan same package twice"] = ("/deployments/d1/scans", SCANNER, bad(
    SCAN, packages=[{"package": "libz", "version": "1.0.0"}] * 2))
INVALID["scan entry extra field"] = ("/deployments/d1/scans", SCANNER, bad(
    SCAN, packages=[{"package": "libz", "version": "1.0.0", "x": 1}]))
INVALID["scan entry without version"] = ("/deployments/d1/scans", SCANNER, bad(
    SCAN, packages=[{"package": "libz"}]))
INVALID["scan entry without package"] = ("/deployments/d1/scans", SCANNER, bad(
    SCAN, packages=[{"version": "1.0.0"}]))
INVALID["scan packages not a list"] = ("/deployments/d1/scans", SCANNER, bad(SCAN, packages={}))
INVALID["scan entry not an object"] = ("/deployments/d1/scans", SCANNER, bad(
    SCAN, packages=["libz"]))
INVALID["scan without packages"] = ("/deployments/d1/scans", SCANNER, bad(SCAN, packages=KeyError))
INVALID["scan without day"] = ("/deployments/d1/scans", SCANNER, bad(SCAN, day=KeyError))
INVALID["scan extra field"] = ("/deployments/d1/scans", SCANNER, bad(SCAN, extra=1))
INVALID["change nothing to change"] = ("/deployments/d1/changes", OPS, {"day": 3})
INVALID["change without day"] = ("/deployments/d1/changes", OPS, {"criticality": 2})
INVALID["change extra field"] = ("/deployments/d1/changes", OPS,
                                 {"day": 3, "criticality": 2, "team_id": "t2"})
for i, v in enumerate([0, 6, -1, True, 2.5, 3.0, "3", None, [3]]):
    INVALID[f"change criticality {i} {v!r}"] = ("/deployments/d1/changes", OPS,
                                                {"day": 3, "criticality": v})
for i, v in enumerate([[], [7], [-1], [1, 1], "1", [True], [1.5], [2.0], [None], ["1"], 3,
                       None, [0, 1, 2, 3, 4, 5, 6, 6]]):
    INVALID[f"change windows {i} {v!r}"] = ("/deployments/d1/changes", OPS,
                                            {"day": 3, "windows": v})
for i, v in enumerate(BAD_INTS_DAY):
    INVALID[f"change day {i} {v!r}"] = ("/deployments/d1/changes", OPS,
                                        {"day": v, "criticality": 2})
for i, v in enumerate([-1, 1001, True, 1.5, 3.0, "3", None, 10 ** 12]):
    INVALID[f"plan slots {i} {v!r}"] = ("/plans", OPS, {"day": 1, "slots": v})
for i, v in enumerate(BAD_INTS_DAY):
    INVALID[f"plan day {i} {v!r}"] = ("/plans", OPS, {"day": v, "slots": 1})
INVALID["plan without slots"] = ("/plans", OPS, {"day": 1})
INVALID["plan without day"] = ("/plans", OPS, {"slots": 1})
INVALID["plan extra field"] = ("/plans", OPS, {"day": 1, "slots": 1, "x": 1})



BAD_ECOSYSTEMS = ["pip", "", "Plain", "WREN", "plain ", "npm", 5, None, True, [], {"a": 1},
                  ["plain"], "plain\n", "crane,wren"]
YANK = {"package": "libz", "version": "1.0.0", "day": 0}
FREEZE = {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}
for i, v in enumerate(BAD_ECOSYSTEMS):
    INVALID[f"release ecosystem {i} {v!r}"] = ("/releases", FEED, bad(REL, ecosystem=v))
    INVALID[f"advisory ecosystem {i} {v!r}"] = ("/advisories", FEED, bad(ADV, ecosystem=v))
    INVALID[f"scan ecosystem {i} {v!r}"] = ("/deployments/d1/scans", SCANNER, bad(
        SCAN, packages=[{"ecosystem": v, "package": "libz", "version": "1.0.0"}]))
    INVALID[f"yank ecosystem {i} {v!r}"] = ("/yanks", FEED, bad(YANK, ecosystem=v))
for i, v in enumerate(BAD_VERSIONS):
    INVALID[f"yank version {i} {v!r}"] = ("/yanks", FEED, bad(YANK, version=v))
for i, v in enumerate(BAD_NAMES):
    INVALID[f"yank package {i} {v!r}"] = ("/yanks", FEED, bad(YANK, package=v))
for i, v in enumerate(BAD_INTS_DAY):
    INVALID[f"yank day {i} {v!r}"] = ("/yanks", FEED, bad(YANK, day=v))
for name in ("package", "version", "day"):
    INVALID[f"yank without {name}"] = ("/yanks", FEED, bad(YANK, **{name: KeyError}))
INVALID["yank extra field"] = ("/yanks", FEED, bad(YANK, extra=1))
for i, v in enumerate(BAD_IDS):
    INVALID[f"freeze deployment {i} {v!r}"] = ("/freezes", OPS, bad(FREEZE, deployment_id=v))
for key in ("from", "until", "day"):
    INVALID[f"freeze without {key}"] = ("/freezes", OPS, bad(FREEZE, **{key: KeyError}))
    for i, v in enumerate([-1, True, 1.5, 3.0, "1", None, [], {}]):
        INVALID[f"freeze {key} {i} {v!r}"] = ("/freezes", OPS, bad(FREEZE, **{key: v}))
INVALID["freeze without deployment_id"] = ("/freezes", OPS, bad(FREEZE, deployment_id=KeyError))
INVALID["freeze extra field"] = ("/freezes", OPS, bad(FREEZE, extra=1))
INVALID["freeze from before day"] = ("/freezes", OPS, {**FREEZE, "from": 4, "day": 5, "until": 9})
INVALID["freeze until before from"] = ("/freezes", OPS, {**FREEZE, "from": 6, "until": 5})
INVALID["freeze team extra"] = ("/freezes", T1, bad(FREEZE, team_id="t1"))
INVALID["freeze by a team: from before day"] = ("/freezes", T1, {**FREEZE, "from": 0, "day": 3})
INVALID["advisory range bounds one version two spellings"] = ("/advisories", FEED, bad(
    ADV, ecosystem="heron", ranges=[{"introduced": "2.0", "fixed": "2.0.0"}]))
INVALID["advisory range inverted in heron"] = ("/advisories", FEED, bad(
    ADV, ecosystem="heron", ranges=[{"introduced": "1!0", "fixed": "9.0"}]))
INVALID["advisory range inverted in wren"] = ("/advisories", FEED, bad(
    ADV, ecosystem="wren", ranges=[{"introduced": "1.0.0", "fixed": "1.0.0-rc.1"}]))
INVALID["advisory range equal in wren (build ignored)"] = ("/advisories", FEED, bad(
    ADV, ecosystem="wren", ranges=[{"introduced": "1.0.0+a", "fixed": "1.0.0+b"}]))
INVALID["advisory range equal in crane"] = ("/advisories", FEED, bad(
    ADV, ecosystem="crane", ranges=[{"introduced": "1.0", "fixed": "0:1.0-0"}]))
INVALID["advisory bound of another ecosystem"] = ("/advisories", FEED, bad(
    ADV, ecosystem="heron", ranges=[{"introduced": "1.0.0-rc.1", "fixed": "2.0"}]))
INVALID["release version of another ecosystem"] = ("/releases", FEED, bad(
    REL, ecosystem="plain", version="1.0.0-rc.1"))


@pytest.mark.parametrize("name", list(INVALID))
def test_invalid_bodies_are_422_and_change_nothing(api, name):
    path, token, body = INVALID[name]
    api.libz()
    assert api.advisory().status == 201
    # a body that is bad everywhere also carries a high day: it must not move the clock
    reply = api.post(token, path, body)
    expect(reply, 422, "validation_failed")
    assert api.summary()["day"] == 0
    assert api.release("libq", "1.0.0", 0).status == 201


@pytest.mark.parametrize("path,token", [("/releases", FEED), ("/advisories", FEED),
                                        ("/advisories/A1/exploited", FEED),
                                        ("/deployments/d1/scans", SCANNER),
                                        ("/deployments/d1/changes", OPS), ("/plans", OPS),
                                        ("/tokens", OPS), ("/yanks", FEED), ("/freezes", OPS),
                                        ("/freezes", T1)])
@pytest.mark.parametrize("raw", ["{", "", "[]", "null", "5", '"x"', "{'a': 1}", "{}"])
def test_malformed_or_empty_bodies_are_422(api, path, token, raw):
    api.libz()
    api.advisory()
    expect(api.call("POST", path, token, raw=raw), 422, "validation_failed")


@pytest.mark.parametrize("package", ["a", "a" * 64, "0lib", "a-b-9", "z"])
def test_valid_package_names(api, package):
    expect(api.release(package, "1.0.0"), 201)


@pytest.mark.parametrize("version", ["0.0.0", "1.2.3", "10.20.30", "999999999.999999999.999999999",
                                     "0.10.0", "100.0.0"])
def test_valid_versions(api, version):
    r = expect(api.release("libz", version), 201)
    assert r.body == {"release": {"ecosystem": "plain", "package": "libz", "version": version,
                                  "day": 0, "requires": []}}


@pytest.mark.parametrize("advisory_id", ["A", "a" * 64, "A.1:x_y-z", "1", "-", "."])
def test_valid_ids(api, advisory_id):
    expect(api.advisory(advisory_id), 201)


@pytest.mark.parametrize("ranges", [
    [{"introduced": None, "fixed": None}],
    [{"introduced": "0.0.0", "fixed": "0.0.1"}],
    [{"introduced": "1.9.0", "fixed": "1.10.0"}],
    [{"introduced": "1.0.0", "fixed": None}],
    [{"introduced": None, "fixed": "1.0.0"}],
    [RANGE, RANGE],
    [{"introduced": "1.0.0", "fixed": "2.0.0"}, {"introduced": "1.5.0", "fixed": "3.0.0"}],
    [RANGE] * 10,
])
def test_valid_ranges(api, ranges):
    r = expect(api.advisory(ranges=ranges), 201)
    assert r.body["advisory"]["ranges"] == ranges


@pytest.mark.parametrize("severity,likelihood", [(0, 0), (100, 1000), (50, 500)])
def test_valid_severity_and_likelihood(api, severity, likelihood):
    expect(api.advisory(severity=severity, likelihood=likelihood), 201)


def test_validation_precedes_state_errors(api):
    expect(api.release("libz", "1.0.0", 0), 201)
    expect(api.post(FEED, "/releases", bad(REL, extra=1)), 422)
    assert api.advisory().status == 201
    expect(api.post(FEED, "/advisories", bad(ADV, severity=101)), 422)     # not already_exists
    expect(api.post(FEED, "/advisories/A1/exploited", {"day": "x"}), 422)


def test_exposure_query_parameters(api):
    for params in ({"limit": 0}, {"limit": 501}, {"limit": -1}, {"limit": "abc"},
                   {"limit": "1.5"}, {"limit": ""}, {"after": "d1"}, {"after": "d1/A1/x"},
                   {"after": "/A1"}, {"after": "d1/"}, {"after": "/"}, {"after": ""},
                   {"after": "d 1/A1"}):
        expect(api.get(OPS, "/exposures", params=params), 422, "validation_failed")
    for params in ({"limit": 1}, {"limit": 500}, {"after": "d1/A1"}, {"after": "zz/zz"}):
        expect(api.get(OPS, "/exposures", params=params), 200)


# ------------------------------------------------------------------- the check order (§4)
def test_stale_time_basics(api):
    expect(api.release("libz", "1.0.0", 30), 201)
    expect(api.release("libz", "1.1.0", 29), 409, "stale_time")
    assert api.summary()["day"] == 30
    expect(api.release("libz", "1.1.0", 30), 201)                 # equal is not stale
    expect(api.advisory(day=29), 409, "stale_time")
    expect(api.post(FEED, "/advisories/A1/exploited", {"day": 29}), 404)   # unknown id first
    expect(api.scan("d1", 15), 409, "stale_time")                  # 15 behind is stale (14 is not)
    expect(api.change("d1", 29, criticality=2), 409, "stale_time")
    expect(api.plan(29, 1), 409, "stale_time")
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": "zz2", "day": 29}), 409, "stale_time")
    # nothing of the refused requests happened
    expect(api.get(OPS, "/advisories/A1"), 404)
    d = api.get(OPS, "/deployments/d1").body["deployment"]
    assert d["last_scan_day"] is None and d["criticality"] == 3
    expect(api.plan(30, 1), 201)
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": "zz2", "day": 30}), 200)


def test_stale_time_beats_state_errors(api):
    api.libz()
    api.advisory(day=0)
    assert api.release("libq", "1.0.0", 30).status == 201
    expect(api.release("libz", "1.0.0", 3), 409, "stale_time")             # not already_released
    expect(api.advisory(day=3), 409, "stale_time")                          # not already_exists
    expect(api.scan("d1", 3, {"libz": "9.9.9"}), 409, "stale_time")         # not unknown_release
    expect(api.post(OPS, "/tokens", {"team_id": "t1", "token": FEED, "day": 3}), 409,
           "stale_time")                                                    # not token_taken
    # an unknown team is a state failure: it comes after stale_time
    expect(api.post(OPS, "/tokens", {"team_id": "nope", "token": "q", "day": 3}), 409,
           "stale_time")
    expect(api.post(OPS, "/tokens", {"team_id": "nope", "token": "q", "day": 31}), 404)
    assert api.post(FEED, "/advisories/A1/exploited", {"day": 32}).status == 200
    expect(api.post(FEED, "/advisories/A1/exploited", {"day": 31}), 409, "stale_time")
    assert api.plan(32, 1).status == 201
    expect(api.plan(32, 1), 409, "already_planned")                         # 32 is not stale


def test_the_highest_day_rises_only_with_success(api):
    api.libz()
    expect(api.release("libz", "1.0.0", 50), 409, "already_released")
    expect(api.scan("d1", 50, {"libz": "9.9.9"}), 409, "unknown_release")
    expect(api.post(FEED, "/releases", bad(REL, day=60, extra=1)), 422)
    expect(api.scan("zz", 70), 404)
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": FEED, "day": 80}), 409)
    assert api.summary()["day"] == 0
    expect(api.release("libq", "1.0.0", 1), 201)
    expect(api.scan("d1", 2, {"libz": "1.0.0"}), 200)
    assert api.summary()["day"] == 2
    expect(api.advisory(advisory_id="B1", day=4), 201)
    assert api.summary()["day"] == 4


def test_the_key_check_comes_before_stale_time(api):
    first = expect(api.release("libz", "1.0.0", 5, key="K1"), 201)
    expect(api.release("libz", "1.1.0", 10), 201)
    again = api.release("libz", "1.0.0", 5, key="K1")
    assert again.same() == first.same()                                     # not stale_time
    expect(api.release("libz", "1.0.0", 5, key="K-new"), 409, "stale_time")
    refused = expect(api.release("libz", "1.0.0", 3, key="K-stale"), 409, "stale_time")
    assert api.release("libz", "1.0.0", 3, key="K-stale").same() == refused.same()
    # a different body on a refused key is still a reuse
    expect(api.release("libz", "1.1.0", 10, key="K-stale"), 409, "idempotency_key_reuse")


def test_the_body_check_comes_before_the_key_check(api):
    expect(api.release("libz", "1.0.0", 0, key="K2"), 201)
    expect(api.post(FEED, "/releases", {"package": "libz"}, key="K2"), 422, "validation_failed")
    expect(api.release("libz", "2.0.0", 0, key="K2"), 409, "idempotency_key_reuse")


# --------------------------------------------------------------------------- retries (§12)
KEYED = ["/releases", "/advisories", "/advisories/A1/exploited", "/deployments/d1/scans",
         "/deployments/d1/changes", "/tokens", "/plans", "/yanks", "/freezes"]


def valid_for(path, i=0):
    return {
        "/releases": ("feed", {"package": "libz", "version": f"3.{i}.0", "day": 0}),
        "/advisories": ("feed", {**ADV, "advisory_id": f"X{i}"}),
        "/advisories/A1/exploited": ("feed", {"day": 1 + i}),
        "/deployments/d1/scans": ("scanner", {"day": 1, "packages": [
            {"package": "libz", "version": ("1.0.0", "1.1.0")[i]}][:1 if i else 0]}),
        "/deployments/d1/changes": ("ops", {"day": 1, "criticality": 4 - i}),
        "/tokens": ("ops", {"team_id": "t2", "token": f"tok-{i}", "day": 1}),
        "/plans": ("ops", {"day": 1, "slots": 2 + i}),
        "/yanks": ("feed", {"package": "libz", "version": ("1.0.0", "1.1.0")[i], "day": 1}),
        "/freezes": ("ops", {"deployment_id": "d1", "from": 2 + i, "until": 5, "day": 1}),
    }[path]


@pytest.mark.parametrize("path", KEYED)
def test_a_missing_or_bad_key_is_422(api, path):
    api.libz()
    api.advisory()
    who, body = valid_for(path)
    token = CALLERS[who]
    expect(api.call("POST", path, token, body, key=None), 422, "validation_failed")
    expect(api.call("POST", path, token, body, key=""), 422, "validation_failed")
    expect(api.call("POST", path, token, body, key="k" * 201), 422, "validation_failed")
    ok = api.call("POST", path, token, body, key="k" * 200)
    assert ok.status in (200, 201), ok


@pytest.mark.parametrize("path", KEYED)
def test_a_repeat_returns_the_first_response(api, path):
    api.libz()
    api.advisory()
    who, body = valid_for(path)
    token = CALLERS[who]
    first = api.call("POST", path, token, body, key="same")
    assert first.status in (200, 201), first
    for _ in range(3):
        again = api.call("POST", path, token, body, key="same")
        assert again.same() == first.same()


ALT = {"feed": ("/releases", {"package": "libq", "version": "1.0.0", "day": 1}),
       "scanner": ("/deployments/d3/scans", {"day": 1, "packages": []}),
       "ops": ("/deployments/d3/changes", {"day": 1, "criticality": 2})}


@pytest.mark.parametrize("path", KEYED)
def test_a_changed_body_or_path_is_a_reuse(api, path):
    api.libz()
    api.advisory()
    who, body = valid_for(path)
    token = CALLERS[who]
    first = api.call("POST", path, token, body, key="r")
    assert first.status in (200, 201), first
    expect(api.call("POST", path, token, valid_for(path, 1)[1], key="r"), 409,
           "idempotency_key_reuse")
    other_path, other_body = ALT[who]
    if other_path == path:
        other_path, other_body = "/advisories", dict(ADV, advisory_id="Z9", day=1)
        assert who == "feed"
    expect(api.call("POST", other_path, token, other_body, key="r"), 409, "idempotency_key_reuse")
    assert api.call("POST", path, token, body, key="r").same() == first.same()


def test_keys_are_per_caller(api):
    a = expect(api.release("libz", "1.0.0", 0, key="shared"), 201)
    b = expect(api.plan(0, 1, key="shared"), 201)               # another caller: no clash
    assert api.release("libz", "1.0.0", 0, key="shared").same() == a.same()
    assert api.plan(0, 1, key="shared").same() == b.same()


def test_a_repeat_has_no_second_effect(api):
    first = expect(api.release("libz", "1.0.0", 0, key="r1"), 201)
    api.release("libz", "1.0.0", 0, key="r1")
    assert api.release("libz", "1.0.0", 0, key="r2").code == "already_released"
    expect(api.release("libz", "1.1.0", 1), 201)
    assert api.advisory(day=1, key="a1").status == 201
    assert api.advisory(day=1, key="a1").status == 201           # not already_exists
    assert api.advisory(day=1, key="a2").code == "already_exists"
    assert api.post(FEED, "/advisories/A1/exploited", {"day": 2}, key="e1").status == 200
    again = api.post(FEED, "/advisories/A1/exploited", {"day": 2}, key="e1")
    assert again.status == 200 and again.body["advisory"]["exploited_day"] == 2
    assert api.post(FEED, "/advisories/A1/exploited", {"day": 3}, key="e2").code == \
        "already_exploited"
    assert api.scan("d1", 3, {"libz": "1.0.0"}, key="s1").status == 200
    api.scan("d1", 4, {"libz": "1.1.0"})
    again = api.scan("d1", 3, {"libz": "1.0.0"}, key="s1")        # an old scan, replayed
    assert again.status == 200 and again.body["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]                   # first response, as it was
    now = api.get(OPS, "/deployments/d1").body["deployment"]
    assert now["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]
    assert api.plan(5, 1, key="p1").status == 201
    assert api.plan(5, 1, key="p1").status == 201                 # not already_planned
    assert api.plan(5, 1, key="p2").code == "already_planned"
    assert api.post(OPS, "/tokens", {"role": "feed", "token": "nf", "day": 5},
                    key="t1").status == 200
    assert api.post(OPS, "/tokens", {"role": "feed", "token": "nf", "day": 5},
                    key="t1").status == 200                       # not token_taken
    assert api.post(OPS, "/tokens", {"role": "feed", "token": "nf", "day": 5},
                    key="t2").code == "token_taken"
    assert first.body["release"]["version"] == "1.0.0"


def test_a_replayed_change_does_not_undo_a_later_change(api):
    assert api.change("d1", 1, criticality=5, key="c1").status == 200
    assert api.change("d1", 2, criticality=2).status == 200
    assert api.change("d1", 1, criticality=5, key="c1").status == 200
    assert api.get(OPS, "/deployments/d1").body["deployment"]["criticality"] == 2


def test_keys_up_to_200_characters_work_everywhere(api):
    key = "x" * 200
    first = expect(api.release("libz", "1.0.0", 0, key=key), 201)
    assert api.release("libz", "1.0.0", 0, key=key).same() == first.same()
    key = "k:1/2=3 4"
    expect(api.release("libz", "1.1.0", 0, key=key), 201)


# ----------------------------------------------------------------------- responses
def test_release_and_advisory_bodies(api):
    r = expect(api.release("libz", "1.2.0", 0), 201)
    assert r.body == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.2.0",
                                  "day": 0, "requires": []}}
    expect(api.release("libz", "1.2.0", 4), 409, "already_released")
    a = expect(api.advisory(day=3), 201)
    assert a.body == {"advisory": {
        "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
        "likelihood": 100, "published_day": 3, "exploited_day": None,
        "amended_day": None, "withdrawn_day": None}}
    expect(api.advisory(day=4), 409, "already_exists")
    e = expect(api.post(FEED, "/advisories/A1/exploited", {"day": 9}), 200)
    assert e.body["advisory"]["exploited_day"] == 9 and e.body["advisory"]["published_day"] == 3
    expect(api.post(FEED, "/advisories/A1/exploited", {"day": 10}), 409, "already_exploited")
    expect(api.post(FEED, "/advisories/zz/exploited", {"day": 10}), 404)
    g = expect(api.get(OPS, "/advisories/A1"), 200)
    assert g.body == {"advisory": {**a.body["advisory"], "exploited_day": 9}}
    expect(api.get(OPS, "/advisories/zz"), 404)
    expect(api.get(T1, "/advisories/A1"), 403)
    expect(api.get(FEED, "/advisories/A1"), 403)


def test_an_advisory_may_come_before_its_package(api):
    expect(api.advisory(package="ghost"), 201)
    assert api.exposures() == []
    expect(api.release("ghost", "1.0.0", 0), 201)
    assert api.exposures() == []                       # nobody runs it yet
    expect(api.scan("d1", 0, {"ghost": "1.0.0"}), 200)
    (e,) = api.exposures()
    assert (e["package"], e["advisory_id"], e["version"]) == ("ghost", "A1", "1.0.0")


def test_deployment_record_and_scans(api):
    api.libz()
    api.release("libq", "2.0.0")
    api.release("aaa", "0.0.1")
    d = expect(api.get(T1, "/deployments/d1"), 200).body
    assert d == {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                "windows": [0], "packages": [], "last_scan_day": None}}
    r = expect(api.scan("d1", 4, {"libz": "1.0.0", "libq": "2.0.0", "aaa": "0.0.1"}), 200)
    assert r.body["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "aaa", "version": "0.0.1"},
        {"ecosystem": "plain", "package": "libq", "version": "2.0.0"},
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert r.body["deployment"]["last_scan_day"] == 4
    r = expect(api.scan("d1", 5, {"libz": "1.1.0"}), 200)
    assert r.body["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]
    r = expect(api.scan("d1", 6, {}), 200)
    assert r.body["deployment"]["packages"] == [] and r.body["deployment"]["last_scan_day"] == 6
    expect(api.scan("zz", 6), 404)
    expect(api.scan("d1", 7, {"libz": "9.9.9"}), 409, "unknown_release")
    expect(api.scan("d1", 7, {"libz": "1.0.0", "nope": "1.0.0"}), 409, "unknown_release")
    d = api.get(OPS, "/deployments/d1").body["deployment"]
    assert d["packages"] == [] and d["last_scan_day"] == 6           # nothing changed


def test_changes(api):
    r = expect(api.change("d2", 2, criticality=1), 200)
    assert r.body["deployment"] == {"deployment_id": "d2", "team_id": "t2", "criticality": 1,
                                    "windows": [0, 3], "packages": [], "last_scan_day": None}

    r = expect(api.change("d2", 3, windows=[6, 2]), 200)
    assert sorted(r.body["deployment"]["windows"]) == [2, 6]
    assert r.body["deployment"]["criticality"] == 1
    r = expect(api.change("d2", 3, windows=[4], criticality=5), 200)
    assert (r.body["deployment"]["windows"], r.body["deployment"]["criticality"]) == ([4], 5)
    expect(api.change("zz", 3, criticality=1), 404)
    assert api.get(T2, "/deployments/d2").body["deployment"]["criticality"] == 5
    assert api.summary()["day"] == 3


# ------------------------------------------------------------- exposure lifecycle (§9)
def test_the_shipped_example(api):
    api.libz()
    api.advisory(severity=75, likelihood=100)
    api.scan("d1", 0, {"libz": "1.0.0"})
    listed = expect(api.get(OPS, "/exposures"), 200).body
    assert listed == {"exposures": [{
        "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
        "version": "1.0.0", "via": ["libz"],
        "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False,
        "accepted_until": None}],
        "has_more": False}


def test_a_scan_to_another_version_inside_the_range_keeps_the_exposure(api):
    api.libz()
    api.advisory(day=0)
    api.scan("d1", 1, {"libz": "1.0.0"})
    api.scan("d1", 3, {"libz": "1.1.0"})
    (e,) = api.exposures()
    assert (e["opened_day"], e["fix_by"], e["version"]) == (1, 31, "1.1.0")
    api.change("d1", 4, criticality=5, windows=[2])
    (e,) = api.exposures()
    assert (e["opened_day"], e["fix_by"]) == (1, 31)              # a change moves nothing


def test_a_closed_exposure_that_returns_is_new(api):
    api.libz()
    api.advisory(day=0)
    api.scan("d1", 1, {"libz": "1.0.0"})
    api.scan("d1", 3, {"libz": "1.2.0"})
    assert api.exposures() == []
    api.scan("d1", 9, {"libz": "1.0.0"})
    (e,) = api.exposures()
    assert (e["opened_day"], e["fix_by"]) == (9, 39)
    api.scan("d1", 10, {})
    assert api.exposures() == []
    api.scan("d1", 11, {"libz": "1.1.0"})
    (e,) = api.exposures()
    assert (e["opened_day"], e["fix_by"]) == (11, 41)


def test_publication_opens_exposures_on_the_publication_day(api):
    api.libz()
    api.scan("d1", 1, {"libz": "1.0.0"})
    api.scan("d2", 1, {"libz": "1.2.0"})
    api.scan("d3", 1, {"libz": "1.1.0"})
    assert api.advisory(day=6, severity=95, ranges=[{"introduced": None, "fixed": "1.2.0"}]
                        ).status == 201
    got = api.exposures()
    assert [(e["deployment_id"], e["opened_day"], e["fix_by"]) for e in got] == \
        [("d1", 6, 13), ("d3", 6, 13)]


@pytest.mark.parametrize("severity,days", [(100, 7), (90, 7), (89, 30), (70, 30), (69, 90),
                                           (40, 90), (39, 180), (0, 180)])
def test_fix_by_by_severity(api, severity, days):
    api.libz()
    api.scan("d1", 10, {"libz": "1.0.0"})
    api.advisory(severity=severity, day=10)
    assert api.exposures()[0]["fix_by"] == 10 + days


def test_overdue_and_exploited_flags(api):
    api.libz()
    api.advisory(day=0)
    api.scan("d1", 0, {"libz": "1.0.0"})
    expect(api.release("libq", "1.0.0", 30), 201)
    assert api.exposures()[0]["overdue"] is False                  # 30 is not greater than 30
    expect(api.release("libq", "1.1.0", 31), 201)
    assert api.exposures()[0]["overdue"] is True
    assert api.exposures()[0]["exploited"] is False
    expect(api.post(FEED, "/advisories/A1/exploited", {"day": 31}), 200)
    e = api.exposures()[0]
    assert e["exploited"] is True and e["overdue"] is True


def test_listing_order_filters_and_paging(api):
    api.libz()
    for aid, sev in (("A1", 55), ("A10", 60), ("A2", 65), ("A3", 70), ("B", 80)):
        api.advisory(aid, severity=sev)
    for dep in ("d3", "d1", "d2"):
        api.scan(dep, 0, {"libz": "1.0.0"})
    full = [(e["deployment_id"], e["advisory_id"]) for e in api.exposures()]
    assert full == [(d, a) for d in ("d1", "d2", "d3") for a in ("A1", "A10", "A2", "A3", "B")]
    page = expect(api.get(OPS, "/exposures", params={"limit": 4}), 200).body
    assert page["has_more"] is True and len(page["exposures"]) == 4
    seen = []
    after = None
    while True:
        params = {"limit": 4, **({"after": after} if after else {})}
        page = expect(api.get(OPS, "/exposures", params=params), 200).body
        seen += [(e["deployment_id"], e["advisory_id"]) for e in page["exposures"]]
        if not page["has_more"]:
            break
        last = page["exposures"][-1]
        after = f"{last['deployment_id']}/{last['advisory_id']}"
    assert seen == full
    exact = expect(api.get(OPS, "/exposures", params={"limit": 15}), 200).body
    assert len(exact["exposures"]) == 15 and exact["has_more"] is False
    one_short = expect(api.get(OPS, "/exposures", params={"limit": 14}), 200).body
    assert len(one_short["exposures"]) == 14 and one_short["has_more"] is True
    default = expect(api.get(OPS, "/exposures"), 200).body
    assert len(default["exposures"]) == 15
    r = api.get(OPS, "/exposures", params={"after": "d2/A10"}).body["exposures"]
    assert [(e["deployment_id"], e["advisory_id"]) for e in r] == full[7:]
    r = api.get(OPS, "/exposures", params={"after": "d2/Zzz"}).body["exposures"]
    assert [(e["deployment_id"], e["advisory_id"]) for e in r] == full[10:]
    r = api.get(OPS, "/exposures", params={"after": "d0/a"}).body["exposures"]
    assert len(r) == 15
    r = api.get(OPS, "/exposures", params={"after": "d3/B"}).body
    assert r == {"exposures": [], "has_more": False}
    r = api.get(OPS, "/exposures", params={"deployment_id": "d2", "limit": 2}).body
    assert [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]] == full[5:7]
    assert r["has_more"] is True
    r = api.get(T1, "/exposures", params={"after": "d1/B"}).body["exposures"]
    assert [e["deployment_id"] for e in r] == ["d3"] * 5


def test_exposure_rows_carry_exactly_the_documented_fields(api):
    api.libz()
    api.advisory()
    api.scan("d1", 0, {"libz": "1.0.0"})
    (e,) = api.exposures()
    assert set(e) == {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via",
                      "opened_day", "fix_by", "exploited", "overdue", "accepted_until"}


# -------------------------------------------------------------------------- summary (§11)
def test_summary_arithmetic(api):
    api.libz()
    api.release("libq", "2.0.0", 0)
    api.advisory("A1", severity=75, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}])   # +30
    api.advisory("A2", package="libq", severity=95, ranges=[{"introduced": None, "fixed": None}])
    api.scan("d1", 0, {"libz": "1.0.0", "libq": "2.0.0"})        # crit 3: A1 and A2
    api.scan("d2", 0, {"libz": "1.1.0"})                          # crit 5: A1
    api.scan("d3", 0, {"libq": "2.0.0"})                          # crit 1: A2
    assert api.summary() == {"day": 0, "open_exposures": 4, "overdue": 0, "exploited_open": 0,
                             "risk": 3 * 75 + 3 * 95 + 5 * 75 + 1 * 95}
    api.post(FEED, "/advisories/A2/exploited", {"day": 1})
    s = api.summary()
    assert (s["day"], s["exploited_open"], s["overdue"]) == (1, 2, 0)
    assert s["risk"] == 3 * 75 + 3 * 95 * 10 + 5 * 75 + 1 * 95 * 10
    api.change("d2", 2, criticality=2)
    assert api.summary()["risk"] == 3 * 75 + 3 * 95 * 10 + 2 * 75 + 1 * 95 * 10
    # A2 (severity 95) is overdue after day 7; A1 (severity 75) after day 30
    api.release("libq", "2.1.0", 7)
    assert api.summary()["overdue"] == 0
    api.release("libq", "2.2.0", 8)
    s = api.summary()
    assert (s["overdue"], s["day"]) == (2, 8)
    assert s["risk"] == 3 * 75 + 3 * 95 * 10 * 5 + 2 * 75 + 1 * 95 * 10 * 5
    api.release("libq", "2.3.0", 31)
    s = api.summary()
    assert (s["overdue"], s["open_exposures"], s["exploited_open"]) == (4, 4, 2)
    assert s["risk"] == (3 * 75 + 2 * 75) * 5 + (3 * 95 + 1 * 95) * 10 * 5


def test_summary_counts_only_open_exposures(api):
    api.libz()
    api.advisory()
    api.post(FEED, "/advisories/A1/exploited", {"day": 0})
    api.scan("d1", 1, {"libz": "1.0.0"})
    api.scan("d1", 2, {"libz": "1.2.0"})
    assert api.summary() == {"day": 2, "open_exposures": 0, "overdue": 0, "exploited_open": 0,
                             "risk": 0}


def test_a_weight_uses_exploited_day_not_the_flag_time(api):
    api.libz()
    api.advisory()
    api.scan("d1", 0, {"libz": "1.0.0"})
    api.post(FEED, "/advisories/A1/exploited", {"day": 5})
    assert api.summary()["risk"] == 3 * 75 * 10


# ----------------------------------------------------------------------------- plans (§10)
def vkey(v):
    return tuple(int(x) for x in v.split("."))


def in_ranges(v, ranges):
    return any((r["introduced"] is None or vkey(v) >= vkey(r["introduced"])) and
               (r["fixed"] is None or vkey(v) < vkey(r["fixed"])) for r in ranges)


def plan_problems(api, plan, day, slots, running, released):
    """Rules 3 and 4 over HTTP: `running` maps deployment to {package: version}."""
    problems = []
    ups = plan["upgrades"]
    if len(ups) > slots:
        problems.append("more upgrades than slots")
    if len({(u["deployment_id"], u["package"]) for u in ups}) != len(ups):
        problems.append("repeated deployment and package")
    windows = {d["deployment_id"]: d["windows"] for d in FLEET["deployments"]}
    for u in ups:
        if day % 7 not in windows[u["deployment_id"]]:
            problems.append(f"outside the windows: {u}")
        have = running[u["deployment_id"]].get(u["package"])
        if have is None or vkey(u["version"]) <= vkey(have):
            problems.append(f"not a newer version of something it runs: {u}")
        if u["version"] not in released.get(u["package"], ()):
            problems.append(f"not released: {u}")
    if len(ups) < slots:
        done = {(u["deployment_id"], u["package"]) for u in ups}
        for e in api.exposures():
            dep = e["deployment_id"]
            if day % 7 not in windows[dep] or (dep, e["package"]) in done:
                continue
            adv = api.get(OPS, f"/advisories/{e['advisory_id']}").body["advisory"]
            for v in released[e["package"]]:
                if vkey(v) > vkey(e["version"]) and not in_ranges(v, adv["ranges"]):
                    problems.append(f"a free slot while {dep} could close {e['advisory_id']}")
                    break
    return problems


RELEASED = {"libz": ["1.0.0", "1.1.0", "1.2.0", "1.3.0"]}


def plan_world(api):
    for v in RELEASED["libz"]:
        api.release("libz", v, 0)
    api.advisory("A1", severity=75, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}])
    api.advisory("A2", severity=95, ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}])
    api.advisory("A3", severity=50, ranges=[{"introduced": "1.2.0", "fixed": None}])
    running = {"d1": {"libz": "1.0.0"}, "d2": {"libz": "1.1.0"}, "d3": {"libz": "1.0.0"}}
    for dep, pkgs in running.items():
        api.scan(dep, 0, pkgs)
    return running


def test_a_plan_answers_and_obeys_the_rules(api):
    running = plan_world(api)
    assert len(api.exposures()) == 5
    for day, slots in ((0, 1), (1, 5), (3, 2), (6, 0), (7, 3), (8, 1000), (14, 2), (17, 1000)):
        plan = expect(api.plan(day, slots), 201).body["plan"]
        assert set(plan) == {"day", "slots", "upgrades"}
        assert (plan["day"], plan["slots"]) == (day, slots)
        for u in plan["upgrades"]:
            assert set(u) == {"deployment_id", "ecosystem", "package", "version"}
        assert plan_problems(api, plan, day, slots, running, RELEASED) == [], (day, slots, plan)
    # a plan changes nothing a deployment runs, and no exposure
    for dep, pkgs in running.items():
        got = api.get(OPS, f"/deployments/{dep}").body["deployment"]["packages"]
        assert got == [{"ecosystem": "plain", "package": p, "version": v}
                       for p, v in pkgs.items()]
    assert len(api.exposures()) == 5


def test_a_plan_with_many_slots_upgrades_every_deployment_that_can_close_something(api):
    plan_world(api)
    p = expect(api.plan(0, 1000), 201).body["plan"]
    assert {(u["deployment_id"], u["package"]) for u in p["upgrades"]} == \
        {("d1", "libz"), ("d2", "libz"), ("d3", "libz")}
    assert len(p["upgrades"]) == 3
    day1 = expect(api.plan(1, 1000), 201).body["plan"]                 # only d3 is in a window
    assert {u["deployment_id"] for u in day1["upgrades"]} == {"d3"}


def test_no_upgrade_when_nothing_would_close_an_exposure(api):
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        api.release("libz", v, 0)
    api.advisory("A1", ranges=[{"introduced": "1.0.0", "fixed": None}])        # open ended
    api.scan("d3", 0, {"libz": "1.0.0"})
    assert len(api.exposures()) == 1
    assert api.plan(0, 5).body["plan"]["upgrades"] == []


def test_no_upgrade_outside_the_windows_or_without_a_newer_release(api):
    api.libz()
    api.advisory()
    api.scan("d1", 0, {"libz": "1.0.0"})            # windows [0]
    assert api.plan(1, 3).body["plan"]["upgrades"] == []
    api.scan("d1", 2, {"libz": "1.2.0"})
    api.advisory("A2", ranges=[{"introduced": "1.2.0", "fixed": None}], day=2)
    assert api.plan(7, 3).body["plan"]["upgrades"] == []


def test_a_zero_slot_plan_and_one_plan_per_day(api):
    api.libz()
    p = expect(api.plan(0, 0), 201)
    assert p.body == {"plan": {"day": 0, "slots": 0, "upgrades": []}}
    expect(api.plan(0, 5), 409, "already_planned")
    expect(api.plan(1, 5), 201)
    expect(api.plan(1, 5), 409, "already_planned")


def test_versions_in_a_plan_compare_numerically(api):
    for v in ("1.9.0", "1.10.0", "1.2.0"):
        api.release("libz", v, 0)
    api.advisory("A5", ranges=[{"introduced": "1.0.0", "fixed": "1.10.0"}], severity=60)
    api.scan("d3", 0, {"libz": "1.9.0"})                   # 1.9.0 is older than 1.10.0
    (e,) = api.exposures()
    assert e["version"] == "1.9.0"
    plan = expect(api.plan(0, 5), 201).body["plan"]
    assert plan["upgrades"] == [{"deployment_id": "d3", "ecosystem": "plain", "package": "libz",
                                 "version": "1.10.0"}]


# ------------------------------------------------------------------- export, import (§13)
def build_history(api):
    api.libz()
    api.release("libq", "2.0.0", 1)
    api.advisory("A1", severity=75, day=1)
    api.advisory("A2", package="libq", severity=95, day=2,
                 ranges=[{"introduced": None, "fixed": None}])
    api.scan("d1", 2, {"libz": "1.0.0", "libq": "2.0.0"})
    api.scan("d2", 3, {"libz": "1.1.0"})
    api.scan("d2", 4, {"libz": "1.2.0"})
    api.post(FEED, "/advisories/A1/exploited", {"day": 5}, key="exp-key")
    api.change("d3", 5, criticality=4, windows=[2])
    for eco, pkg, v in (("heron", "libh", "2.0"), ("heron", "libh", "2.1"),
                        ("crane", "libc", "1.0-1"), ("wren", "libw", "1.0.0-rc.1")):
        api.release(pkg, v, 5, ecosystem=eco)
    api.advisory("A3", package="libh", ecosystem="heron", severity=92, day=5,
                 ranges=[{"introduced": None, "fixed": "2.1"}])
    api.release("wapi", "1.0.0", 5, ecosystem="wren", requires=[
        {"package": "libw", "range": {"introduced": "1.0.0-rc.1", "fixed": None}}])
    api.release("wapi", "2.0.0", 5, ecosystem="wren")
    api.advisory("A4", package="libw", ecosystem="wren", severity=50, day=5,
                 ranges=[{"introduced": None, "fixed": None}])
    api.scan("d1", 5, {"libz": "1.0.0", "libq": "2.0.0", "heron/libh": "2.0.0",
                       "crane/libc": "0:1.0-01", "wren/libw": "1.0.0-rc.1+x",
                       "wren/wapi": "1.0.0"})
    api.yank("libh", "2.1.0", 5, ecosystem="heron", key="yank-key")
    api.freeze("d2", 20, 25, 5, token=T2, key="freeze-key")
    api.scan("d3", 6, {"wren/libw": "1.0.0-rc.1", "wren/wapi": "2.0.0"})
    api.post(OPS, "/tokens", {"role": "feed", "token": "feed-2", "day": 6}, key="tok-key")
    api.post(OPS, "/tokens", {"team_id": "t1", "token": "t1-2", "day": 6})
    api.plan(7, 3, key="plan-key")
    api.release("libz", "1.0.0", 7, key="refused-key", token="feed-2")   # a refusal, stored
    return api


def observe(api, feed="feed-2", team="t1-2"):
    """Everything readable, plus replays of the stored keys."""
    out = {"summary": api.summary(), "exposures": api.exposures(),
           "advisories": [api.get(OPS, f"/advisories/{a}").body for a in ("A1", "A2")],
           "deployments": [api.get(OPS, f"/deployments/{d}").body for d in ("d1", "d2", "d3")],
           "heron": api.exposures(ecosystem="heron"),
           "advisory_3": api.get(OPS, "/advisories/A3").body,
           "advisory_4": api.get(OPS, "/advisories/A4").body,
           "t1": api.get(team, "/deployments/d1").status,
           "old_t1": api.get(T1, "/deployments/d1").status,
           "old_feed": api.release("libz", "9.0.0", 99, token=FEED).status}
    today = out["summary"]["day"]
    out["past"] = {d: {"summary": api.summary(as_of=d), "exposures": api.exposures(as_of=d),
                       "deployments": [api.get(OPS, f"/deployments/{x}",
                                               params={"as_of": d}).body
                                       for x in ("d1", "d2", "d3")]}
                   for d in range(today + 1)}
    out["past_refused"] = [api.get(OPS, "/summary", params={"as_of": today + 1}).same(),
                           api.get(OPS, "/exposures", params={"as_of": -1}).same()]
    out["replay_exploited"] = api.post(FEED, "/advisories/A1/exploited", {"day": 5},
                                       key="exp-key").same()
    out["replay_token"] = api.post(OPS, "/tokens", {"role": "feed", "token": "feed-2", "day": 6},
                                   key="tok-key").same()
    out["replay_plan"] = api.plan(7, 3, key="plan-key").same()
    out["replay_yank"] = api.yank("libh", "2.1.0", 5, ecosystem="heron", key="yank-key",
                                  token=feed).same()
    out["replay_freeze"] = api.freeze("d2", 20, 25, 5, token=T2, key="freeze-key").same()
    out["yanked_again"] = api.yank("libh", "2.1", 7, ecosystem="heron", token=feed).same()
    out["replay_refused"] = api.release("libz", "1.0.0", 7, key="refused-key",
                                       token=feed).same()
    out["stale"] = api.release("libz", "5.0.0", 0, token=feed).same()
    out["taken"] = api.post(OPS, "/tokens", {"role": "feed", "token": FEED, "day": 7}).same()
    out["planned"] = api.plan(7, 1).same()
    return out


def test_export_import_round_trip_restores_the_service(api):
    build_history(api)
    before = observe(api)
    doc = expect(api.call("GET", "/_test/export"), 200).body
    api.reset()                                         # wipe, then restore from the document
    assert api.summary()["day"] == 0
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    assert observe(api) == before
    assert api.summary()["day"] == 7
    expect(api.release("libz", "1.3.0", 6, token="feed-2"), 409, "stale_time")


def test_an_imported_service_behaves_like_the_exporting_one(api, server_b):
    build_history(api)
    doc = expect(api.call("GET", "/_test/export"), 200).body
    other = Api(server_b)
    other.reset(dict(FLEET, ops_token="something-else"))
    expect(other.call("POST", "/_test/import", body=doc, key=None), 204)
    script = [
        ("POST", "/releases", "feed-2", {"package": "libz", "version": "1.3.0", "day": 8}, "n1"),
        ("POST", "/advisories", "feed-2", dict(ADV, advisory_id="A9", day=8,
                                                 ranges=[{"introduced": None, "fixed": "1.3.0"}],
                                                 severity=92), "n2"),
        ("POST", "/deployments/d1/scans", SCANNER,
         {"day": 9, "packages": [{"package": "libz", "version": "1.1.0"}]}, "n3"),
        ("POST", "/deployments/d3/scans", SCANNER,
         {"day": 9, "packages": [{"package": "libz", "version": "1.0.0"},
                                 {"package": "libq", "version": "2.0.0"}]}, "n4"),
        ("POST", "/advisories/A9/exploited", "feed-2", {"day": 10}, "n5"),
        ("POST", "/releases", "feed-2",
         {"ecosystem": "heron", "package": "libh", "version": "2.2", "day": 10}, "n10"),
        ("POST", "/yanks", "feed-2",
         {"ecosystem": "heron", "package": "libh", "version": "2.2.0", "day": 10}, "n11"),
        ("POST", "/freezes", T2, {"deployment_id": "d2", "from": 14, "until": 16, "day": 10},
         "n12"),
        ("POST", "/deployments/d3/scans", SCANNER,
         {"day": 11, "packages": [{"ecosystem": "heron", "package": "libh", "version": "2.0"},
                                  {"package": "libz", "version": "1.0.0"}]}, "n13"),
        ("POST", "/plans", OPS, {"day": 14, "slots": 2}, "n6"),
        ("POST", "/plans", OPS, {"day": 14, "slots": 2}, "n7"),
        ("POST", "/deployments/d2/changes", OPS, {"day": 15, "criticality": 1}, "n8"),
        ("GET", "/summary", OPS, None, None),
        ("GET", "/exposures", OPS, None, None),
        ("GET", "/exposures", "t1-2", None, None),
        ("GET", "/exposures?as_of=6", OPS, None, None),
        ("GET", "/summary?as_of=9", OPS, None, None),
        ("GET", "/deployments/d1?as_of=5", OPS, None, None),
        ("POST", "/releases", "feed-2", {"package": "libz", "version": "1.3.0", "day": 8}, "n1"),
        ("POST", "/plans", OPS, {"day": 7, "slots": 3}, "plan-key"),
        ("POST", "/plans", OPS, {"day": 16, "slots": 100}, "n9"),
        ("GET", "/summary", OPS, None, None),
    ]
    for method, path, token, body, key in script:
        a = api.call(method, path, token, NOBODY if body is None else body, key=key)
        b = other.call(method, path, token, NOBODY if body is None else body, key=key)
        assert a.same() == b.same(), (method, path, a, b)
    assert observe(api) == observe(other)


@pytest.mark.parametrize("junk", ["null", "[]", "{}", '"x"', "5", "{", "", '{"foo": 1}',
                                  '{"teams": []}'])
def test_junk_imports_are_422_and_change_nothing(api, junk):
    build_history(api)
    before = observe(api)
    expect(api.call("POST", "/_test/import", raw=junk, key=None), 422, "validation_failed")
    assert observe(api) == before


def test_an_edited_export_is_422_and_changes_nothing(api):
    build_history(api)
    doc = expect(api.call("GET", "/_test/export"), 200).body
    if not isinstance(doc, dict):
        pytest.skip("the export is not a JSON object")
    before = observe(api)
    cases = []
    for k in doc:
        cases.append((f"drop {k}", {n: v for n, v in doc.items() if n != k}))
        cases.append((f"{k} as string", {**doc, k: "x"}))
        cases.append((f"{k} as null", {**doc, k: None}))
    cases.append(("extra key", {**doc, "extra": 1}))
    cases.append(("wrapped", {"doc": doc}))
    for name, edited in cases:
        r = api.call("POST", "/_test/import", body=edited, key=None)
        assert r.status == 422 and r.code == "validation_failed", (name, r)
    assert observe(api) == before


def test_export_needs_no_token_and_is_stable(api):
    build_history(api)
    one = api.call("GET", "/_test/export")
    two = api.call("GET", "/_test/export")
    assert one.status == 200 and one.same() == two.same()
