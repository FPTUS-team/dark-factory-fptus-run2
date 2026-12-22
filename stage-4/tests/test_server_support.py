"""A way to drive `Service` without a socket, shared by the server tests (no tests of its own)."""
import itertools
import json
import sys
import types

from app.server import Service

try:  # the planner is another seat's file: stand in for it until it is there
    import app.planner  # noqa: F401
except ImportError:  # pragma: no cover
    stub = types.ModuleType("app.planner")
    stub.plan = lambda fleet, day, slots: []
    sys.modules["app.planner"] = stub

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
_counter = itertools.count(1)


def reset_body(deployments=3, teams=2):
    ids = [f"t{i + 1}" for i in range(teams)]
    crit, wins = (3, 5, 1), ([0], [0, 3], [0, 1, 2, 3, 4, 5, 6])
    return {
        "teams": [{"team_id": t, "token": f"team-token-{t}"} for t in ids],
        "deployments": [{"deployment_id": f"d{i + 1}", "team_id": ids[i % teams],
                         "criticality": crit[i % 3], "windows": list(wins[i % 3])}
                        for i in range(deployments)],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


class Api:
    """`call(...)` returns (status, parsed body)."""

    def __init__(self, folder):
        self.service = Service(str(folder))

    def call(self, method, path, body=None, token=None, key="auto", raw=None, headers=None):
        hdrs = dict(headers or {})
        if token is not None:
            hdrs["authorization"] = f"Bearer {token}"
        if key == "auto" and method == "POST" and not path.startswith("/_test"):
            key = f"k{next(_counter)}"
        if key not in (None, "auto"):
            hdrs["idempotency-key"] = key
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        status, out = self.service.handle(method, path, hdrs, data)[:2]
        return status, (json.loads(out) if out else None)

    def get(self, path, token=None):
        return self.call("GET", path, token=token)

    def post(self, path, body, token=None, **kw):
        return self.call("POST", path, body, token=token, **kw)

    def reset(self, body=None):
        status, _ = self.call("POST", "/_test/reset", body or reset_body())
        assert status == 204

    def restart(self, folder):
        """A new service over the same folder, as after a kill."""
        self.service = Service(str(folder))


def seeded(folder):
    """libz 1.0.0, 1.1.0, 1.2.0 released, A1 published, d1 scanned running 1.0.0."""
    api = Api(folder)
    api.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        assert api.post("/releases", {"package": "libz", "version": v, "day": 0}, FEED)[0] == 201
    adv = {"advisory_id": "A1", "package": "libz",
           "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
           "likelihood": 100, "day": 0}
    assert api.post("/advisories", adv, FEED)[0] == 201
    assert api.post("/deployments/d1/scans",
                    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                    SCANNER)[0] == 200
    return api
