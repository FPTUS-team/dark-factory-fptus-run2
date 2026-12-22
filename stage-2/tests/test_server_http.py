"""The real process: sockets, keep-alive, concurrency and a kill without shutdown."""
import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import time

import pytest

from test_server_support import FEED, OPS, reset_body

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Process:
    def __init__(self, folder, port):
        self.folder, self.port = str(folder), port
        self.proc = None

    def start(self):
        env = {**os.environ, "PORT": str(self.port), "DATA_DIR": self.folder}
        self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=ROOT, env=env,
                                     stderr=subprocess.DEVNULL)
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                if self.request("GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        raise AssertionError("no /health")

    def kill(self):
        self.proc.kill()
        self.proc.wait()

    def request(self, method, path, body=None, token=None, key=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if key:
            headers["Idempotency-Key"] = key
        conn.request(method, path, None if body is None else json.dumps(body), headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, (json.loads(data) if data else None)


@pytest.fixture
def proc(tmp_path):
    p = Process(tmp_path, free_port())
    p.start()
    yield p
    p.kill()


def test_kill_without_shutdown_keeps_every_answer(proc):
    assert proc.request("POST", "/_test/reset", reset_body())[0] == 204
    rel = {"package": "libz", "version": "1.0.0", "day": 0}
    first = proc.request("POST", "/releases", rel, FEED, "k1")
    assert first[0] == 201
    proc.kill()
    proc.start()
    assert proc.request("POST", "/releases", rel, FEED, "k1") == first
    assert proc.request("POST", "/releases", rel, FEED, "k2")[0] == 409


def test_fifty_in_flight_and_keep_alive(proc):
    proc.request("POST", "/_test/reset", reset_body())
    results = []

    def work(i):
        conn = http.client.HTTPConnection("127.0.0.1", proc.port, timeout=5)
        for n in range(20):
            body = json.dumps({"package": f"p{i}", "version": f"1.{n}.0", "day": 0})
            conn.request("POST", "/releases", body,
                         {"Authorization": f"Bearer {FEED}", "Idempotency-Key": f"{i}-{n}"})
            resp = conn.getresponse()
            resp.read()
            results.append(resp.status)
        conn.close()

    threads = [threading.Thread(target=work, args=(i,)) for i in range(50)]
    start = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results == [201] * 1000
    assert time.time() - start < 30
    assert proc.request("GET", "/summary", token=OPS)[1]["day"] == 0
