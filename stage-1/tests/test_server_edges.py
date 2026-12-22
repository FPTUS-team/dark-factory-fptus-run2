"""HTTP edge cases against the real process: races, concurrency, malformed requests."""
import http.client
import json
import socket
import threading
import time

import pytest

from test_server_http import Process, free_port
from test_server_support import FEED, OPS, SCANNER, reset_body

T1 = "team-token-t1"


@pytest.fixture
def proc(tmp_path):
    p = Process(tmp_path, free_port())
    p.start()
    assert p.request("POST", "/_test/reset", reset_body(deployments=6))[0] == 204
    yield p
    p.kill()


def raw_http(port, data: bytes, read=True):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(data)
        out = b""
        if read:
            s.settimeout(3)
            try:
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    out += chunk
                    if b"\r\n\r\n" in out and len(out.split(b"\r\n\r\n", 1)[1]) >= int(
                            out.lower().split(b"content-length: ")[1].split(b"\r\n")[0]):
                        break
            except OSError:
                pass
        return out


def status_and_body(raw: bytes):
    head, _, body = raw.partition(b"\r\n\r\n")
    return int(head.split()[1]), json.loads(body) if body else None


def post_raw(port, path, body: bytes, headers=None, token=FEED, key="kk"):
    h = {"Host": "x", "Content-Length": str(len(body)), **(headers or {})}
    if token:
        h.setdefault("Authorization", f"Bearer {token}")
    if key:
        h.setdefault("Idempotency-Key", key)
    head = f"POST {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items())
    return status_and_body(raw_http(port, head.encode() + b"\r\n" + body))


# ---- 1. the same key, at the same time ------------------------------------------------------

def test_same_key_same_body_in_parallel_has_one_effect(proc):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    out = []
    gate = threading.Barrier(20)

    def go():
        gate.wait()
        out.append(proc.request("POST", "/releases", body, FEED, "same"))

    threads = [threading.Thread(target=go) for _ in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len({json.dumps(o) for o in out}) == 1 and out[0][0] == 201
    assert proc.request("POST", "/releases", body, FEED, "other")[0] == 409


def test_same_key_different_bodies_in_parallel_has_one_effect(proc):
    out = []
    gate = threading.Barrier(20)

    def go(i):
        gate.wait()
        out.append(proc.request("POST", "/releases",
                                {"package": "libz", "version": f"1.{i}.0", "day": 0}, FEED,
                                "same"))

    threads = [threading.Thread(target=go, args=(i,)) for i in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    codes = sorted(o[0] for o in out)
    assert codes == [201] + [409] * 19
    assert [o[1]["error"]["code"] for o in out if o[0] == 409] == ["idempotency_key_reuse"] * 19
    # exactly one version exists: its retry is refused as already released
    won = next(o[1]["release"]["version"] for o in out if o[0] == 201)
    assert proc.request("POST", "/releases", {"package": "libz", "version": won, "day": 0},
                        FEED, "fresh")[0] == 409


# ---- 2. fifty concurrent, mixed -------------------------------------------------------------

def test_fifty_concurrent_mixed_requests_agree_with_a_serial_order(proc):
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        proc.request("POST", "/releases", {"package": "libz", "version": v, "day": 0}, FEED,
                     f"r{v}")
    proc.request("POST", "/advisories", {
        "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75,
        "likelihood": 1, "day": 0}, FEED, "adv")
    results, slow = [], []
    gate = threading.Barrier(50)

    def go(i):
        gate.wait()
        start = time.time()
        d = f"d{i % 6 + 1}"
        if i % 5 == 0:
            r = proc.request("POST", "/plans", {"day": i, "slots": 3}, OPS, f"p{i}")
        elif i % 5 == 1:
            r = proc.request("POST", f"/deployments/{d}/scans", {"day": i, "packages": [
                {"package": "libz", "version": "1.0.0"}]}, SCANNER, f"s{i}")
        elif i % 5 == 2:
            r = proc.request("GET", "/exposures?limit=500", token=OPS)
        elif i % 5 == 3:
            r = proc.request("GET", "/summary", token=OPS)
        else:
            r = proc.request("POST", "/releases", {"package": f"p{i}", "version": "1.0.0",
                                                   "day": i}, FEED, f"x{i}")
        slow.append(time.time() - start)
        results.append((i, r[0]))

    threads = [threading.Thread(target=go, args=(i,)) for i in range(50)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert all(status in (200, 201, 409) for _, status in results), results
    assert max(slow) < 1.0
    accepted = [i for i, s in results if s in (200, 201) and i % 5 in (0, 1, 4)]
    summary = proc.request("GET", "/summary", token=OPS)[1]
    assert summary["day"] == max(accepted)            # the day only ever rose with a success
    refused = [i for i, s in results if s == 409]
    assert all(i < summary["day"] for i in refused)    # only stale days were refused
    for i, s in results:
        if s == 409:
            assert i % 5 in (0, 1, 4)


# ---- 3. malformed requests ------------------------------------------------------------------

REL = json.dumps({"package": "libz", "version": "1.0.0", "day": 0}).encode()


def test_bodies_that_are_not_objects_are_422(proc):
    for body in (b"", b"\xff\xfe\x00", b"[]", b"[1,2]", b"3", b'"x"', b"null", b"true", b"{",
                 b"NaN", b'{"day": NaN}', b'{"package":"libz","package":"libz","version":'
                 b'"1.0.0","day":0}', b"[" * 100000, b"{" * 100000):
        status, out = post_raw(proc.port, "/releases", body)
        assert (status, out["error"]["code"]) == (422, "validation_failed"), body[:30]


def test_duplicate_keys_are_refused_not_merged(proc):
    body = b'{"package":"libz","version":"9.9.9","version":"1.0.0","day":0}'
    assert post_raw(proc.port, "/releases", body)[0] == 422
    assert proc.request("GET", "/summary", token=OPS)[1]["day"] == 0


def test_a_huge_body_is_422_and_the_service_goes_on(proc):
    big = b'{"package":"libz","version":"1.0.0","day":0,"pad":"' + b"x" * (20 * 1024 * 1024) + b'"}'
    status, out = post_raw(proc.port, "/releases", big)
    assert (status, out["error"]["code"]) == (422, "validation_failed")
    assert post_raw(proc.port, "/releases", REL)[0] == 201
    # the token is still checked first
    assert post_raw(proc.port, "/releases", big, token=None)[0] == 401


def test_bearer_header_shapes(proc):
    for auth in ("Bearer", "Bearer ", "Bearer    ", "Basic " + FEED, FEED, "Token " + FEED,
                 "Bearer x y", ""):
        status, out = post_raw(proc.port, "/releases", REL, {"Authorization": auth})
        assert (status, out["error"]["code"]) == (401, "unauthenticated"), auth
    assert post_raw(proc.port, "/releases", REL, {"Authorization": f"Bearer {FEED}"})[0] == 201


def test_idempotency_key_length_at_the_edge(proc):
    ok = post_raw(proc.port, "/releases", REL, key="k" * 200)
    assert ok[0] == 201
    status, out = post_raw(proc.port, "/releases", REL, key="k" * 201)
    assert (status, out["error"]["code"]) == (422, "validation_failed")
    assert post_raw(proc.port, "/releases", REL, key="")[0] == 422
    assert post_raw(proc.port, "/releases", REL, key=None)[0] == 422


def test_chunked_bodies_are_read(proc):
    body = REL
    chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
    head = (f"POST /releases HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n"
            f"Authorization: Bearer {FEED}\r\nIdempotency-Key: ch\r\n\r\n").encode()
    assert status_and_body(raw_http(proc.port, head + chunked))[0] == 201


# ---- 4. methods and paths -------------------------------------------------------------------

def test_unsupported_methods_and_unknown_paths_answer_with_the_envelope(proc):
    for method, path in [("DELETE", "/summary"), ("PUT", "/releases"), ("PATCH", "/plans"),
                         ("GET", "/releases"), ("POST", "/summary"), ("OPTIONS", "/summary"),
                         ("POST", "/health"), ("GET", "/advisories/A1/exploited"),
                         ("DELETE", "/deployments/d1"), ("FOO", "/summary")]:
        status, out = status_and_body(raw_http(
            proc.port, f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n"
                       f"Authorization: Bearer {OPS}\r\n\r\n".encode()))
        assert status == 405 and out["error"]["code"] == "method_not_allowed", (method, path)
    for path in ("/nope", "/", "/_test", "/summary/x", "/deployments", "/deployments/d1/x",
                 "/%00"):
        status, out = status_and_body(raw_http(
            proc.port, f"GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {OPS}"
                       f"\r\n\r\n".encode()))
        assert status == 404 and out["error"]["code"] == "not_found", path


def test_a_broken_request_line_gets_the_envelope(proc):
    status, out = status_and_body(raw_http(proc.port, b"GARBAGE\r\n\r\n"))
    assert status == 400 and "error" in out
    assert proc.request("GET", "/health")[0] == 200


# ---- 5. path ids ----------------------------------------------------------------------------

def test_path_ids_edge_cases(proc):
    assert proc.request("GET", "/deployments/d1", token=OPS)[0] == 200
    assert proc.request("GET", "/deployments/d1/", token=OPS)[0] == 404
    assert proc.request("GET", "/deployments/" + "d" * 65, token=OPS)[0] == 404
    assert proc.request("GET", "/deployments/" + "d" * 64, token=OPS)[0] == 404
    assert proc.request("GET", "/deployments/d%31", token=OPS)[0] == 200     # decoded: d1
    assert proc.request("GET", "/deployments/d%2F1", token=OPS)[0] == 404
    assert proc.request("GET", "/deployments/d%FF", token=OPS)[0] == 404
    assert proc.request("GET", "/deployments/d1%20", token=OPS)[0] == 404
    assert proc.request("GET", "/advisories/A%00", token=OPS)[0] == 404
    assert proc.request("GET", "/deployments/d1", token=T1)[0] == 200
    assert proc.request("GET", "/deployments/d2", token=T1)[0] == 404
    # the caller is judged before the path
    assert proc.request("GET", "/deployments/" + "d" * 65, token=FEED)[0] == 403
    assert proc.request("GET", "/deployments/" + "d" * 65)[0] == 401
