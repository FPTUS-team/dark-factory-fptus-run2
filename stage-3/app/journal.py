"""The service's durable record: one JSON document per line, appended and flushed to disk before
the response it belongs to is sent. A line torn by a kill is dropped on load."""
from __future__ import annotations

import json
import os


class Journal:
    def __init__(self, folder: str):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)
        self.path = os.path.join(folder, "journal.jsonl")
        self._fh = None

    # -- reading ---------------------------------------------------------------------------

    def load(self) -> list[str]:
        """The intact lines on disk (without newlines). Anything after the first line that is
        not a whole JSON document is removed from the file."""
        try:
            with open(self.path, "rb") as fh:
                data = fh.read()
        except FileNotFoundError:
            return []
        lines, good = [], 0
        pos = 0
        while True:
            end = data.find(b"\n", pos)
            if end < 0:
                break
            raw = data[pos:end]
            try:
                json.loads(raw)
                lines.append(raw.decode("utf-8"))
            except ValueError:
                break
            pos = end + 1
            good = pos
        if good != len(data):
            self._close()
            with open(self.path, "r+b") as fh:
                fh.truncate(good)
                fh.flush()
                os.fsync(fh.fileno())
        return lines

    # -- writing ---------------------------------------------------------------------------

    def _open(self):
        if self._fh is None:
            self._fh = open(self.path, "ab", buffering=0)
        return self._fh

    def _close(self):
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None

    def append(self, line: str) -> None:
        """Write one line and wait until the disk has it."""
        fh = self._open()
        fh.write(line.encode("utf-8") + b"\n")
        os.fsync(fh.fileno())

    def replace(self, lines: list[str]) -> None:
        """Atomically make the journal exactly `lines`."""
        self._close()
        tmp = self.path + ".new"
        with open(tmp, "wb") as fh:
            for line in lines:
                fh.write(line.encode("utf-8") + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)
        self._sync_folder()

    def _sync_folder(self) -> None:
        if os.name != "posix":
            return
        fd = os.open(self.folder, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
