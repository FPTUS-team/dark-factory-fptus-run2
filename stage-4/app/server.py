"""HTTP layer: routing, callers, the order of checks, idempotency, and durability.

`Service.handle` is the whole contract of the HTTP behaviour and takes plain values, so it can
be driven without a socket. `make_server` puts it behind a threaded HTTP/1.1 server. One lock
serialises every request, so the model needs none of its own."""
from __future__ import annotations

import hashlib
import json
import re
import sys
import threading
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import os

from . import validate
from .errors import ApiError
from .journal import Journal

FORMAT = "exposure-state"
FORMAT_VERSION = 4          # what an export writes
IMPORT_VERSIONS = (1, 2, 3, 4)  # 1 to 3 are the earlier services' exports
LATE = 14                   # a scan may be this many days older than the highest accepted day
MAX_BODY = 256 * 1024 * 1024      # state transfer
SMALL_BODY = 1024 * 1024           # every other request
KEY_MAX = 200
ROLES = ("feed", "scanner", "ops", "team")
RECORD_KEYS = {"t", "who", "key", "path", "req", "status", "resp"}


def dumps(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def error_body(code: str, message: str) -> bytes:
    return dumps({"error": {"code": code, "message": message}}).encode()


# ---- routes -------------------------------------------------------------------------------

ROUTES = [
    ("GET", r"/health", "health"),
    ("POST", r"/_test/reset", "reset"),
    ("POST", r"/_test/import", "import"),
    ("GET", r"/_test/export", "export"),
    ("POST", r"/tokens", "tokens"),
    ("POST", r"/releases", "release"),
    ("POST", r"/advisories", "advisory"),
    ("POST", r"/plans", "plan"),
    ("POST", r"/yanks", "yank"),
    ("POST", r"/freezes", "freeze"),
    ("GET", r"/dashboard", "dashboard"),
    ("POST", r"/acceptances", "acceptance"),
    ("POST", r"/advisories/(?P<advisory_id>[^/]+)/exploited", "exploited"),
    ("POST", r"/advisories/(?P<advisory_id>[^/]+)/amendments", "amendment"),
    ("POST", r"/advisories/(?P<advisory_id>[^/]+)/withdrawal", "withdrawal"),
    ("GET", r"/advisories/(?P<advisory_id>[^/]+)", "get_advisory"),
    ("POST", r"/deployments/(?P<deployment_id>[^/]+)/scans", "scan"),
    ("POST", r"/deployments/(?P<deployment_id>[^/]+)/changes", "change"),
    ("GET", r"/deployments/(?P<deployment_id>[^/]+)", "get_deployment"),
    ("GET", r"/exposures", "exposures"),
    ("GET", r"/summary", "summary"),
]
ROUTES = [(m, re.compile(p), n) for m, p, n in ROUTES]

# who may call what (§5)
ALLOWED = {
    "tokens": {"ops"}, "release": {"feed"}, "advisory": {"feed"}, "exploited": {"feed"},
    "scan": {"scanner"}, "change": {"ops"}, "plan": {"ops"}, "yank": {"feed"},
    "freeze": {"team", "ops"}, "acceptance": {"team", "ops"},
    "amendment": {"feed"}, "withdrawal": {"feed"},
    "get_deployment": {"team", "ops"}, "exposures": {"team", "ops"},
    "get_advisory": {"ops"}, "summary": {"ops"},
}

# state-changing operations: validator, success status, call on the fleet
OPS = {
    "tokens": (validate.token, 200,
               lambda f, ids, a, up: f.give_token(a["token"], a["day"], role=a["role"],
                                                  team_id=a["team_id"])),
    "release": (validate.release, 201,
                lambda f, ids, a, up: f.release(a["ecosystem"], a["package"], a["version"],
                                                a["day"], requires=a["requires"])),
    "yank": (validate.yank, 200,
             lambda f, ids, a, up: f.yank(a["ecosystem"], a["package"], a["version"],
                                          a["day"])),
    "freeze": (validate.freeze, 201,
               lambda f, ids, a, up: f.freeze(a["deployment_id"], a["from"], a["until"],
                                              a["day"])),
    "advisory": (validate.advisory, 201, lambda f, ids, a, up: f.publish(a)),
    "exploited": (validate.exploited, 200,
                  lambda f, ids, a, up: _wrap("advisory", f.exploited(
                      ids["advisory_id"], a["day"], since=a["since"]))),
    "amendment": (validate.amendment, 200,
                  lambda f, ids, a, up: _wrap("advisory", f.amend(
                      ids["advisory_id"], a["day"], ranges=a["ranges"],
                      severity=a["severity"]))),
    "withdrawal": (validate.withdrawal, 200,
                   lambda f, ids, a, up: _wrap("advisory", f.withdraw(
                       ids["advisory_id"], a["day"]))),
    "acceptance": (validate.acceptance, 201,
                   lambda f, ids, a, up: _wrap("acceptance", f.accept(
                       a["deployment_id"], a["advisory_id"], a["until"], a["day"]))),
    "scan": (validate.scan, 200,
             lambda f, ids, a, up: f.scan(ids["deployment_id"], a["day"], a["packages"])),
    "change": (validate.change, 200,
               lambda f, ids, a, up: f.change(ids["deployment_id"], a["day"],
                                              criticality=a["criticality"],
                                              windows=a["windows"])),
    "plan": (validate.plan, 201,
             lambda f, ids, a, up: f.plan(a["day"], a["slots"], _upgrades(up))),
}


def _wrap(key, value):
    """`value` as {key: value}, unless the model already answered that way."""
    if isinstance(value, dict) and set(value) == {key}:
        return value
    return {key: value}


def _upgrades(listed):
    """Recorded upgrades of a plan; those a stage-1 service wrote are in `plain`."""
    if listed is None:
        return None
    return [{**u, "ecosystem": u.get("ecosystem", "plain")} if isinstance(u, dict) else u
            for u in listed]


LATER_FIELDS = ("ecosystem", "requires", "via")   # what stage 2 and stage 3 added to answers
STAGE_4_FIELDS = ("amended_day", "withdrawn_day", "accepted_until")   # and stage 4
STAGE_4_PATHS = ("amendment", "withdrawal", "acceptance")


def _without_ecosystem(value, fields=LATER_FIELDS):
    """`value` without the fields later stages added: what an earlier service answered."""
    if isinstance(value, dict):
        return {k: _without_ecosystem(v, fields) for k, v in value.items() if k not in fields}
    if isinstance(value, list):
        return [_without_ecosystem(v, fields) for v in value]
    return value


def _has_key(value, names) -> bool:
    if isinstance(value, dict):
        return any(k in names or _has_key(v, names) for k, v in value.items())
    if isinstance(value, list):
        return any(_has_key(v, names) for v in value)
    return False


def _oldest_day(fleet, name: str, stage: int = FORMAT_VERSION) -> int:
    """The lowest `day` a request may carry: the highest accepted day, and for a scan of this
    service up to `LATE` days less (never before what the history floor hides)."""
    if name == "scan" and stage >= 4:
        return max(fleet.day - LATE, fleet.history_floor)
    return fleet.day


def route(method: str, path: str):
    """(name, ids) of the route, or raises 404 / 405."""
    seen = False
    for want, pattern, name in ROUTES:
        found = pattern.fullmatch(path)
        if found:
            if want == method:
                return name, {k: unquote(v) for k, v in found.groupdict().items()}
            seen = True
    if seen:
        raise ApiError(405, "method_not_allowed", f"{method} is not allowed here")
    raise ApiError(404, "not_found", "no such endpoint")


def checksum(lines: list[str], day, version=FORMAT_VERSION) -> str:
    """sha256 over everything an export carries but the checksum: the format tag, its
    version, its day and the journal records."""
    digest = hashlib.sha256(f"{FORMAT}/{version!r}/{day!r}\n".encode())
    for line in lines:
        digest.update(line.encode())
        digest.update(b"\n")
    return digest.hexdigest()


def _no_duplicates(pairs):
    """A JSON object that repeats a name is refused."""
    found = {}
    for name, value in pairs:
        if name in found:
            raise ValueError("a name is repeated")
        found[name] = value
    return found


def _no_constants(name):
    raise ValueError(name)


def _canonical(body) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


# ---- the service --------------------------------------------------------------------------

class Service:
    def __init__(self, data_dir: str, fleet_factory=None):
        if fleet_factory is None:
            from .model import Fleet as fleet_factory  # noqa: N813
        self.make_fleet = fleet_factory
        self.lock = threading.RLock()
        self.journal = Journal(data_dir)
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "dashboard.html"), "rb") as page:
            self.dashboard = page.read()
        self.fleet = None
        self.lines: list[str] = []
        self.idem: dict = {}
        lines = self.journal.load()
        self.fleet, self.idem = self._replay(lines)
        self.lines = lines

    # -- replaying ---------------------------------------------------------------------------

    def _replay(self, lines: list[str], strict: bool = False, stage: int = FORMAT_VERSION):
        """The fleet and idempotency table a journal's lines describe. `strict` (an import)
        also demands that every record is what this service would have written; `stage` is
        the service whose records they must be (1, 2, 3 or this one, 4)."""
        fleet, idem = None, {}
        inherited = 0       # what a service of this stage wrote after its last import starts here
        if strict and stage == FORMAT_VERSION:
            for number, line in enumerate(lines):
                rec = json.loads(line)
                if isinstance(rec, dict) and rec.get("t") == "floor":
                    inherited = number
        for number, line in enumerate(lines):
            # the records before an import's floor were written by an earlier service
            here = 3 if number < inherited else stage
            rec = json.loads(line)
            if not isinstance(rec, dict):
                raise ValueError("a record is not an object")
            kind = rec.get("t")
            if strict:
                shape = {"reset": {"t", "body"}, "idem": RECORD_KEYS, "floor": {"t"},
                         "op": RECORD_KEYS | ({"upgrades"} if "upgrades" in rec else set())}
                if kind not in shape or set(rec) != shape[kind]:
                    raise ValueError("a record has other fields than this service writes")
            if kind == "reset":
                fleet = self.make_fleet(validate.reset(rec["body"]))
                idem = {}
                continue
            if kind == "floor" and fleet is not None and stage >= 3:
                fleet.history_floor = fleet.day      # what came before is not itself readable
                continue
            if kind not in ("op", "idem") or fleet is None:
                raise ValueError("a record is out of place")
            who, key, path, req = rec["who"], rec["key"], rec["path"], rec["req"]
            status, resp = rec["status"], rec["resp"]
            if (not isinstance(who, list) or len(who) != 2 or who[0] not in ROLES
                    or not isinstance(key, str) or not 1 <= len(key) <= KEY_MAX
                    or not isinstance(path, str) or not validate.is_int(status)
                    or not isinstance(resp, dict)):
                raise ValueError("a record is malformed")
            if kind == "op":
                name, ids = route("POST", path)
                if name not in OPS:
                    raise ValueError("a record names no operation")
                validator, want, call = OPS[name]
                if stage < 3 and ('"requires"' in dumps(req) or '"requires"' in dumps(resp)
                                  or '"via"' in dumps(resp)):
                    raise ValueError("an earlier service writes no such record")
                if stage < 2 and (name in ("yank", "freeze") or '"ecosystem"' in dumps(req)
                                  or '"ecosystem"' in dumps(resp)):
                    raise ValueError("a stage-1 service writes no such record")
                if here < 4 and (name in STAGE_4_PATHS
                                  or (isinstance(req, dict) and "since" in req)
                                  or _has_key(resp, STAGE_4_FIELDS)):
                    raise ValueError("an earlier service writes no such record")
                args = self._args(name, ids, req, fleet)
                if strict and args["day"] < _oldest_day(fleet, name, here):
                    raise ValueError("a record's day is stale")
                result = call(fleet, ids, args, rec.get("upgrades"))
                later = LATER_FIELDS + (STAGE_4_FIELDS if here < 4 else ())
                if strict and dumps(_without_ecosystem(result, later)) != \
                        dumps(_without_ecosystem(resp, later)):
                    raise ValueError("a record's response is not what its request gives")
                if status != want:
                    raise ValueError("a record's status does not fit its operation")
                if name == "plan" and not isinstance(rec.get("upgrades"), list):
                    raise ValueError("a plan record lacks its upgrades")
            if kind == "idem" and (not isinstance(resp.get("error"), dict) or status < 400):
                raise ValueError("a refusal record is malformed")
            idem[(tuple(who), key)] = (path, _canonical(req), status, dumps(resp).encode())
        return fleet, idem

    @staticmethod
    def _args(name, ids, body, fleet):
        """The checked arguments of an operation. An amendment's versions are written in the
        ecosystem of the advisory it amends."""
        validator = OPS[name][0]
        if name == "amendment":
            return validator(body, fleet.advisory(ids["advisory_id"])["advisory"]["ecosystem"])
        return validator(body)

    def _recover(self) -> None:
        """Drop whatever the memory holds beyond the journal."""
        lines = self.journal.load()
        self.fleet, self.idem = self._replay(lines)
        self.lines = lines

    # -- entry point -------------------------------------------------------------------------

    def handle(self, method: str, target: str, headers: dict, raw: bytes):
        """One request. `headers` has lower-case names. Returns (status, body bytes), or
        (status, body bytes, content type) for a page."""
        try:
            with self.lock:
                return self._dispatch(method, target, headers, raw)
        except ApiError as exc:
            return exc.status, error_body(exc.code, exc.message)
        except Exception:  # pylint: disable=broad-except
            traceback.print_exc(file=sys.stderr)
            return 500, error_body("internal_error", "the service failed on this request")

    def _dispatch(self, method, target, headers, raw):
        parts = urlsplit(target)
        name, ids = route(method, parts.path)
        if name == "health":
            return 200, b'{"status":"ok"}'
        if name == "dashboard":
            return 200, self.dashboard, "text/html; charset=utf-8"
        if name in ("reset", "import", "export"):
            return getattr(self, "_" + name)(raw)
        role, team = self._caller(headers)
        if role not in ALLOWED[name]:
            raise ApiError(403, "forbidden", "this caller may not do that")
        fleet = self.fleet
        if "advisory_id" in ids and not fleet.advisory_exists(ids["advisory_id"]):
            raise ApiError(404, "not_found", "unknown advisory")
        if "deployment_id" in ids:
            self._own_deployment(ids["deployment_id"], role, team)
        if method == "GET":
            return 200, dumps(self._read(name, ids, parts.query, role, team)).encode()
        return self._mutation(name, ids, parts.path, headers, raw, (role, team))

    def _caller(self, headers):
        header = headers.get("authorization", "")
        found = re.fullmatch(r"(?i)bearer +(\S.*)", header.strip())
        who = self.fleet.caller(found.group(1)) if found and self.fleet is not None else None
        if who is None:
            raise ApiError(401, "unauthenticated", "a known bearer token is required")
        return who

    def _own_deployment(self, deployment_id, role, team):
        owner = self.fleet.deployment_team(deployment_id)
        if owner is None or (role == "team" and owner != team):
            raise ApiError(404, "not_found", "unknown deployment")

    # -- reads -------------------------------------------------------------------------------

    def _read(self, name, ids, query, role, team):
        fleet = self.fleet
        if name == "get_advisory":
            return fleet.advisory(ids["advisory_id"])
        asked = parse_qs(query, keep_blank_values=True)
        flat = {}
        for key, values in asked.items():
            if len(values) > 1 and key in ("deployment_id", "limit", "after", "ecosystem",
                                           "as_of", "known"):
                validate.fail(f"{key} is given twice")
            flat[key] = values[0]
        if name == "get_deployment":
            return fleet.deployment(ids["deployment_id"], as_of=validate.as_of_query(
                flat, fleet.history_floor, fleet.day))
        if name == "summary":
            as_of = validate.as_of_query(flat, fleet.history_floor, fleet.day)
            return fleet.summary(as_of=as_of, known=validate.known_query(
                flat, as_of, fleet.history_floor, fleet.day))
        deployment_id = flat.get("deployment_id")
        if deployment_id is not None:
            self._own_deployment(deployment_id, role, team)
        args = validate.exposure_query(flat, fleet.history_floor, fleet.day)
        return fleet.exposures(team_id=team if role == "team" else None,
                               deployment_id=deployment_id, ecosystem=args["ecosystem"],
                               limit=args["limit"], after=args["after"],
                               as_of=args["as_of"], known=args["known"])

    # -- mutations ---------------------------------------------------------------------------

    @staticmethod
    def _json(raw):
        """The decoded body. `raw` is None when the body was larger than allowed."""
        if raw is None:
            validate.fail("the body is too large")
        try:
            return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicates,
                              parse_constant=_no_constants)
        except (ValueError, UnicodeDecodeError, RecursionError):
            validate.fail("the body is not valid JSON")

    def _mutation(self, name, ids, path, headers, raw, who):
        body = self._json(raw)
        success, call = OPS[name][1:]
        args = self._args(name, ids, body, self.fleet)
        key = headers.get("idempotency-key")
        if key is None or not 1 <= len(key) <= KEY_MAX:
            validate.fail(f"Idempotency-Key must be 1 to {KEY_MAX} characters")
        if name in ("freeze", "acceptance"):
            self._own_deployment(args["deployment_id"], who[0], who[1])
        scope = (who[0], who[1])
        fingerprint = _canonical(body)
        before = self.idem.get((scope, key))
        if before is not None:
            if before[0] != path or before[1] != fingerprint:
                raise ApiError(409, "idempotency_key_reuse",
                               "this key was used for another request")
            return before[2], before[3]
        fleet = self.fleet
        record = {"t": "idem", "who": list(who), "key": key, "path": path, "req": body}
        if args["day"] < _oldest_day(fleet, name):
            return self._refuse(record, scope, fingerprint, 409, "stale_time",
                                "day is lower than the highest accepted day")
        try:
            response = call(fleet, ids, args, None)
        except ApiError as exc:
            return self._refuse(record, scope, fingerprint, exc.status, exc.code, exc.message)
        except Exception:
            self._recover()
            raise
        record.update(t="op", status=success, resp=response)
        if name == "plan":
            record["upgrades"] = response["plan"]["upgrades"]
        self._commit(record, scope, fingerprint)
        return success, dumps(response).encode()

    def _refuse(self, record, scope, fingerprint, status, code, message):
        body = {"error": {"code": code, "message": message}}
        record.update(status=status, resp=body)
        self._commit(record, scope, fingerprint)
        return status, dumps(body).encode()

    def _commit(self, record, scope, fingerprint) -> None:
        """Make a completed response durable, then remember it for retries."""
        line = dumps(record)
        try:
            self.journal.append(line)
        except Exception:
            self._recover()
            raise
        self.lines.append(line)
        self.idem[(scope, record["key"])] = (record["path"], fingerprint, record["status"],
                                             dumps(record["resp"]).encode())

    # -- state transfer (§4, §13) -------------------------------------------------------------

    def _reset(self, raw):
        body = validate.reset(self._json(raw))
        fleet = self.make_fleet(body)
        line = dumps({"t": "reset", "body": body})
        self.journal.replace([line])
        self.fleet, self.idem, self.lines = fleet, {}, [line]
        return 204, b""

    def _export(self, raw):
        day = self.fleet.day if self.fleet is not None else 0
        head = dumps({"format": FORMAT, "version": FORMAT_VERSION, "day": day})[:-1]
        tail = ',"checksum":"' + checksum(self.lines, day) + '"}'
        return 200, (head + ',"records":[' + ",".join(self.lines) + "]" + tail).encode()

    def _import(self, raw):
        document = self._json(raw)
        if (not isinstance(document, dict)
                or set(document) != {"format", "version", "day", "records", "checksum"}
                or document.get("format") != FORMAT
                or document.get("version") not in IMPORT_VERSIONS
                or type(document.get("version")) is not int
                or not isinstance(document.get("records"), list)):
            validate.fail("this is not an export of this service")
        lines = [dumps(rec) for rec in document["records"]]
        if document.get("checksum") != checksum(lines, document.get("day"), document["version"]):
            validate.fail("the checksum of the records does not match")
        try:
            if document["version"] < 3 and any(
                    isinstance(r, dict) and r.get("t") == "floor" for r in document["records"]):
                raise ValueError("an earlier service writes no such record")
            if document["version"] < FORMAT_VERSION:
                fleet, idem = self._replay(lines, strict=True, stage=document["version"])
                lines = lines + [dumps({"t": "floor"})]     # nothing before this is readable
                fleet.history_floor = fleet.day
            else:
                fleet, idem = self._replay(lines, strict=True)
        except Exception as exc:  # pylint: disable=broad-except
            validate.fail(f"the document cannot be restored: {type(exc).__name__}")
        if document.get("day") != (fleet.day if fleet is not None else 0):
            validate.fail("the day of the document does not match its records")
        self.journal.replace(lines)
        self.fleet, self.idem, self.lines = fleet, idem, lines
        return 204, b""


# ---- sockets ------------------------------------------------------------------------------

def make_server(service: Service, host: str, port: int) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 120

        def log_message(self, *args):  # silence the access log
            pass

        def _body(self):
            """The request body; None when it is larger than this request may carry (the rest
            of it is read and dropped so the connection stays usable)."""
            limit = MAX_BODY if self.path.startswith("/_test/") else SMALL_BODY
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                chunks, total = [], 0
                while True:
                    size = int(self.rfile.readline(1024).split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        while self.rfile.readline(1024).strip():
                            pass
                        return b"".join(chunks) if total <= limit else None
                    total += size
                    data = self.rfile.read(size)
                    if total <= limit:
                        chunks.append(data)
                    self.rfile.readline(8)
            length = self.headers.get("Content-Length")
            if not length:
                return b""
            size = int(length)
            if size < 0:
                raise ValueError("negative length")
            if size <= limit:
                return self.rfile.read(size)
            if size > MAX_BODY:
                self.close_connection = True
            else:
                while size > 0:
                    size -= len(self.rfile.read(min(size, 1 << 20)) or b"\0" * size)
            return None

        def _reply(self, status: int, body: bytes, kind="application/json"):
            head = [f"HTTP/1.1 {status} {HTTPStatus(status).phrase}",
                    f"Content-Type: {kind}",
                    f"Content-Length: {len(body)}"]
            if self.close_connection:
                head.append("Connection: close")
            payload = ("\r\n".join(head) + "\r\n\r\n").encode()
            if self.command != "HEAD" and status != 204:
                payload += body
            self.wfile.write(payload)

        def _serve(self):
            try:
                raw = self._body()
            except (ValueError, OSError):
                self.close_connection = True
                return self._reply(400, error_body("bad_request",
                                                   "the request body is unreadable"))
            headers = {k.lower(): v for k, v in self.headers.items()}
            self._reply(*service.handle(self.command, self.path, headers, raw))

        def send_error(self, code, message=None, explain=None):  # the error envelope, always
            self.close_connection = True
            self.command = getattr(self, "command", None) or "GET"
            self._reply(code, error_body("bad_request", message or HTTPStatus(code).phrase))

        def __getattr__(self, name):  # any method name reaches the router, which answers 404/405
            if name.startswith("do_"):
                return self._serve
            raise AttributeError(name)

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True
        request_queue_size = 512

    return Server((host, port), Handler)
