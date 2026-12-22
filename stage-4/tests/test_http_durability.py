"""Durability over HTTP (spec section 2): every answer the service has sent stays true after a
restart that gave the process no chance to shut down (Popen.kill, i.e. kill -9).

The service runs on a free port with its own DATA_DIR that survives the restarts.
"""
from __future__ import annotations

import shutil
import tempfile
import threading
import time

import pytest

from test_http_contract import (ADV, FEED, FLEET, HAVE_SERVER, OPS, SCANNER, T1, T2, Api, Server,
                                expect, free_port)

pytestmark = pytest.mark.skipif(not HAVE_SERVER, reason="app/server.py is not in the tree yet")



class Life:
    """A service that is killed and started again on the same data directory."""

    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="exposure-durable-")
        self.port = free_port()
        self.server = None
        self.api = None
        self.starts = []

    def start(self):
        self.server = Server(self.port, self.dir)
        self.starts.append(self.server.start())
        self.api = Api(self.server)
        return self.api

    def crash(self):
        self.server.kill()

    def restart(self):
        self.crash()
        return self.start()

    def close(self):
        if self.server is not None:
            self.server.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


@pytest.fixture
def life():
    handle = Life()
    handle.start()
    handle.api.reset()
    yield handle
    handle.close()


class Ledger:
    """Every mutating request made and the answer it got, with the tokens now in force."""

    def __init__(self, api):
        self.api = api
        self.entries = []
        self.tokens = {"feed": FEED, "scanner": SCANNER, "ops": OPS}
        self.n = 0

    def send(self, who, method, path, body, status=None):
        self.n += 1
        key = f"ledger-{self.n}"
        token = self.tokens[who]
        reply = self.api.call(method, path, token, body, key=key)
        if status is not None:
            assert reply.status == status, reply
        self.entries.append((who, method, path, body, key, reply.same()))
        return reply

    def replay_all(self, api):
        """Every earlier request again with its own key: the first answer comes back."""
        for who, method, path, body, key, first in self.entries:
            again = api.call(method, path, self.tokens[who], body, key=key)
            assert again.same() == first, (method, path, body, first, again)


ADVISORIES = ("A1", "A2", "A3", "A4", "A11", "A12", "A13", "A14")


def observe_all(api):
    """Everything readable."""
    seen = {"summary": api.summary()}
    rows, after = [], None
    while True:
        params = {"limit": 7, **({"after": after} if after else {})}
        page = expect(api.get(OPS, "/exposures", params=params), 200).body
        rows += page["exposures"]
        if not page["has_more"]:
            break
        after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"
    seen["exposures"] = rows
    seen["deployments"] = [api.get(OPS, f"/deployments/{d}").body for d in ("d1", "d2", "d3")]
    seen["advisories"] = [api.get(OPS, f"/advisories/{a}").status
                          for a in ADVISORIES]
    seen["advisory_bodies"] = [api.get(OPS, f"/advisories/{a}").body
                               for a in ADVISORIES]
    seen["by_ecosystem"] = {eco: expect(api.get(OPS, "/exposures", params={"ecosystem": eco}),
                                        200).body["exposures"]
                            for eco in ("plain", "wren", "heron", "crane")}
    return seen


def phase(ledger, n):
    """A batch of writes of every kind; `n` keeps the ids apart."""
    f = ledger
    f.send("feed", "POST", "/releases", {"package": "libz", "version": f"1.{n}.0", "day": 10 * n},
           201)
    f.send("feed", "POST", "/releases", {"package": "libq", "version": f"2.{n}.0", "day": 10 * n},
           201)
    f.send("feed", "POST", "/releases", {"package": "libz", "version": f"1.{n}.0", "day": 10 * n},
           409)                                            # a refusal is stored too
    f.send("feed", "POST", "/advisories", dict(
        ADV, advisory_id=f"A{n + 1}", package="libz", severity=60 + 10 * n, day=10 * n + 1,
        ranges=[{"introduced": None, "fixed": f"1.{n + 1}.0"}]), 201)
    f.send("scanner", "POST", "/deployments/d1/scans", {"day": 10 * n + 2, "packages": [
        {"package": "libz", "version": "1.0.0" if n == 0 else f"1.{n - 1}.0"}]}, 200)
    f.send("scanner", "POST", "/deployments/d2/scans", {"day": 10 * n + 2, "packages": [
        {"package": "libq", "version": f"2.{n}.0"}, {"package": "libz", "version": "1.0.0"}]},
           200)
    f.send("scanner", "POST", "/deployments/d3/scans", {"day": 10 * n + 3, "packages": [
        {"package": "libz", "version": "1.0.0"}]}, 200)
    f.send("ops", "POST", "/deployments/d3/changes", {"day": 10 * n + 4, "criticality": 1 + n,
                                                      "windows": [n, 6]}, 200)
    f.send("feed", "POST", f"/advisories/A{n + 1}/exploited", {"day": 10 * n + 5}, 200)
    f.send("ops", "POST", "/plans", {"day": 10 * n + 6, "slots": 3 + n}, 201)
    new = f"feed-token-{n}"
    f.send("ops", "POST", "/tokens", {"role": "feed", "token": new, "day": 10 * n + 7}, 200)
    f.tokens["feed"] = new
    # stage 2: another ecosystem, a yank, a freeze, a plan that shares a slot
    old, newer = f"{2 * n + 1}.0", f"{2 * n + 2}.0"
    for v in (old, newer):
        f.send("feed", "POST", "/releases", {"ecosystem": "heron", "package": "libz",
                                             "version": v, "day": 10 * n + 8}, 201)
    f.send("feed", "POST", "/advisories", dict(
        ADV, advisory_id=f"A{n + 11}", ecosystem="heron", package="libz", severity=70 + n,
        day=10 * n + 8, ranges=[{"introduced": None, "fixed": newer}]), 201)
    f.send("scanner", "POST", "/deployments/d1/scans", {"day": 10 * n + 9, "packages": [
        {"package": "libz", "version": "1.0.0"},
        {"ecosystem": "heron", "package": "libz", "version": old}]}, 200)
    f.send("scanner", "POST", "/deployments/d3/scans", {"day": 10 * n + 9, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": old}]}, 200)
    f.send("feed", "POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": newer,
                                      "day": 10 * n + 9}, 200)
    f.send("feed", "POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": newer,
                                      "day": 10 * n + 9}, 409)
    f.send("feed", "POST", "/yanks", {"package": "libz", "version": "9.9.9", "day": 10 * n + 9},
           409)
    f.send("ops", "POST", "/freezes", {"deployment_id": "d2", "from": 10 * n + 10,
                                       "until": 10 * n + 12, "day": 10 * n + 9}, 201)
    f.send("ops", "POST", "/freezes", {"deployment_id": "d1", "from": 10 * n + 9,
                                       "until": 10 * n + 9, "day": 10 * n + 9}, 201)
    f.send("ops", "POST", "/plans", {"day": 10 * n + 9, "slots": 2}, 201)
    f.send("ops", "POST", "/plans", {"day": 10 * n + 6, "slots": 1}, 409)       # stale


def test_everything_survives_a_kill(life):
    ledger = Ledger(life.api)
    for n in range(4):
        phase(ledger, n)
        before = observe_all(life.api)
        api = life.restart()
        assert observe_all(api) == before
        ledger.api = api
        ledger.replay_all(api)
        # the replays changed nothing
        assert observe_all(api) == before
    # tokens: every replaced token stays unknown, the current one works
    api = life.api
    expect(api.release("libz", "9.9.9", 100, token=FEED), 401)
    expect(api.release("libz", "9.9.9", 100, token="feed-token-2"), 401)
    expect(api.release("libz", "9.9.9", 100, token="feed-token-3"), 201)
    # a yank and a freeze are still there
    expect(api.yank("libz", "8.0", 100, ecosystem="heron", token="feed-token-3"), 409,
           "already_yanked")
    expect(api.release("libz", "8.0", 100, ecosystem="heron", token="feed-token-3"), 409,
           "already_released")
    expect(api.freeze("d2", 120, 121, 100), 201)
    # the highest day survived: an older day is stale after a restart
    api = life.restart()
    expect(api.release("libz", "9.9.8", 99, token="feed-token-3"), 409, "stale_time")
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": FEED, "day": 100}), 409,
           "token_taken")
    expect(api.post(OPS, "/tokens", {"role": "feed", "token": "feed-token-1", "day": 100}), 409,
           "token_taken")


def test_a_restart_after_a_reset_keeps_the_reset(life):
    api = life.api
    api.libz()
    api.advisory()
    api.scan("d1", 9, {"libz": "1.0.0"})
    other = {**FLEET, "feed_token": "feed-9", "teams": [{"team_id": "t9", "token": "tt9"}],
             "deployments": [{"deployment_id": "x1", "team_id": "t9", "criticality": 2,
                              "windows": [1]}]}
    api.reset(other)
    api = life.restart()
    expect(api.get("tt9", "/deployments/x1"), 200)
    expect(api.get(OPS, "/deployments/d1"), 404)
    expect(api.get(T1, "/deployments/d1"), 401)
    assert api.summary() == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0,
                             "risk": 0}
    expect(api.release("libz", "1.0.0", 0, token="feed-9"), 201)        # nothing released before


def test_a_restart_right_after_start_up_with_no_writes(life):
    for _ in range(3):
        api = life.restart()
        expect(api.get(T1, "/deployments/d1"), 200)
        expect(api.get(T2, "/deployments/d1"), 404)
    assert api.summary()["day"] == 0


def test_an_import_survives_a_kill(life):
    api = life.api
    ledger = Ledger(api)
    phase(ledger, 0)
    phase(ledger, 1)
    doc = expect(api.call("GET", "/_test/export"), 200).body
    before = observe_all(api)
    api.reset()
    expect(api.call("POST", "/_test/import", body=doc, key=None), 204)
    api = life.restart()
    assert observe_all(api) == before
    ledger.api = api
    ledger.replay_all(api)


def test_every_acknowledged_write_survives_an_immediate_kill(life):
    api = life.api
    acked = []
    for i in range(8):
        r = api.release("libz", f"1.{i}.0", i, key=f"imm-{i}")
        assert r.status == 201
        acked.append((i, r.same()))
        api = life.restart()                            # killed right after the answer
        for j, first in acked:
            again = api.release("libz", f"1.{j}.0", j, key=f"imm-{j}")
            assert again.same() == first
    assert api.summary()["day"] == 7
    for kind in range(3):
        api.advisory(f"B{kind}", day=8 + kind, key=f"adv-{kind}")
        api = life.restart()
        assert api.advisory(f"B{kind}", day=8 + kind, key=f"adv-{kind}").status == 201
        assert api.advisory(f"B{kind}", day=8 + kind, key=f"adv-other-{kind}").code == \
            "already_exists"


def test_writes_in_flight_when_the_process_is_killed(life):
    """Whatever was answered before the kill is true after it; nothing answered is lost."""
    api = life.api
    acked, lock, stop = [], threading.Lock(), threading.Event()

    def worker(w):
        mine = Api(life.server)
        i = 0
        while not stop.is_set():
            i += 1
            version = f"{w + 1}.{i}.0"
            key = f"fl-{w}-{i}"
            try:
                r = mine.release(f"p{w}", version, 0, key=key)
            except Exception:
                return                                   # the process died under it
            if r.status == 201:
                with lock:
                    acked.append((w, i, version, key, r.same()))

    threads = [threading.Thread(target=worker, args=(w,)) for w in range(6)]
    for t in threads:
        t.start()
    time.sleep(1.5)
    life.crash()
    stop.set()
    for t in threads:
        t.join(timeout=30)
    assert len(acked) > 20
    api = life.start()
    for w, i, version, key, first in acked:
        again = api.release(f"p{w}", version, 0, key=key)
        assert again.same() == first, (w, i)
    # and a version that was never answered can still be released or was kept: either way the
    # service is consistent (no duplicates, no half-state)
    assert api.release("p0", "999.0.0", 0).status == 201
