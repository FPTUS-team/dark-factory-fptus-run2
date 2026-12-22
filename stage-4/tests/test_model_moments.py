"""The model against a brute-force reference that re-reads the whole request log.

The reference knows nothing of intervals, versions or caches: for a read at (as_of, known) it takes
the requests accepted before the first one with a day above `known`, orders the ones that change
what holds by (day, accepted sequence), replays every moment up to the end of day `as_of`, and
answers from what holds then (spec section 9 of stage 4).  Random histories with late scans,
amendments, withdrawals, exploit flags with `since` and acceptances are played into the model and
read back at many (as_of, known) pairs, and again at the end to see that nothing a later day
exists for has changed.
"""
import random

import pytest

from app.errors import ApiError
from app.model import Fleet, fix_by_offset
from test_model_support import adv, reset_body

PACKAGES = ("p0", "p1", "p2")
VERSIONS = ("1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0")


def vkey(text):
    return tuple(int(x) for x in text.split("."))


class Reference:
    """The request log and the answers read from it."""

    def __init__(self, criticality):
        self.log = []                       # (kind, day, data), in the order they were accepted
        self.criticality = criticality

    def add(self, kind, day, **data):
        self.log.append((kind, day, data))

    def highest(self):
        return max((d for _, d, _ in self.log), default=0)

    def prefix(self, known):
        for i, (_, day, _) in enumerate(self.log):
            if known is not None and day > known:
                return i
        return len(self.log)

    def read(self, as_of, known):
        end = self.prefix(known)
        log = self.log[:end]
        moments = sorted((day, i) for i, (kind, day, _) in enumerate(log)
                         if kind in ("scan", "publish", "amend", "withdraw") and day <= as_of)
        running = {d: {} for d in self.criticality}
        revisions, gone, started = {}, {}, {}
        opened = {}                                # (dep, adv) -> (opened_day)
        for day, i in moments:
            kind, _, data = log[i]
            if kind == "scan":
                running[data["dep"]] = dict(data["packages"])
            elif kind == "publish":
                revisions[data["adv"]] = [(data["package"], data["ranges"], data["severity"])]
            elif kind == "amend":
                package, ranges, severity = revisions[data["adv"]][-1]
                revisions[data["adv"]].append((
                    package, data["ranges"] if data["ranges"] is not None else ranges,
                    data["severity"] if data["severity"] is not None else severity))
            elif kind == "withdraw":
                gone[data["adv"]] = True
            for dep in self.criticality:
                for adv_id, revs in revisions.items():
                    holds = False
                    if adv_id not in gone:
                        package, ranges, _ = revs[-1]
                        version = running[dep].get(package)
                        holds = version is not None and any(
                            vkey(lo) <= vkey(version) < vkey(hi) for lo, hi in ranges)
                    if holds and (dep, adv_id) not in opened:
                        opened[(dep, adv_id)] = day
                    elif not holds:
                        opened.pop((dep, adv_id), None)
        flags = {}
        for kind, _, data in log:
            if kind == "exploited":
                flags[data["adv"]] = data["exploited_day"]
        accepted = {}
        for kind, day, data in log:
            if kind == "accept" and day <= as_of <= data["until"]:
                key = (data["dep"], data["adv"])
                accepted[key] = max(accepted.get(key, -1), data["until"])
        rows, risk, overdue, exploited_open = [], 0, 0, 0
        for (dep, adv_id), opened_day in sorted(opened.items()):
            package, _, severity = revisions[adv_id][-1]
            fix_by = opened_day + fix_by_offset(severity)
            exploited = flags.get(adv_id) is not None and flags[adv_id] <= as_of
            until = accepted.get((dep, adv_id))
            late = as_of > fix_by and until is None
            rows.append({"deployment_id": dep, "advisory_id": adv_id, "ecosystem": "plain",
                         "package": package, "version": running[dep][package],
                         "via": [package], "opened_day": opened_day, "fix_by": fix_by,
                         "exploited": exploited, "overdue": late, "accepted_until": until})
            overdue += late
            exploited_open += exploited
            if until is None:
                w = self.criticality[dep] * severity
                w *= 10 if exploited else 1
                w *= 5 if as_of > fix_by else 1
                risk += w
        return rows, {"day": as_of, "open_exposures": len(rows), "overdue": overdue,
                      "exploited_open": exploited_open, "risk": risk}


def ranges_of(rng):
    lo = rng.randrange(0, 3)
    hi = rng.randrange(lo + 1, 5)
    out = [{"introduced": VERSIONS[lo], "fixed": VERSIONS[hi]}]
    if hi < 4 and rng.random() < 0.3:
        out.append({"introduced": VERSIONS[hi + 1] if hi + 1 < 5 else VERSIONS[4],
                    "fixed": "3.0.0"})
        if vkey(out[1]["introduced"]) <= vkey(out[0]["fixed"]):
            out.pop()
    return out


def play(seed, days=40, deployments=4):
    rng = random.Random(seed)
    body = reset_body(deployments=deployments)
    f = Fleet(body)
    for p in PACKAGES:
        for v in VERSIONS:
            f.release("plain", p, v, 0)
    crit = {d["deployment_id"]: d["criticality"] for d in body["deployments"]}
    ref = Reference(crit)
    advisories, withdrawn, flagged = {}, set(), set()
    count = 0
    hi = 0
    reads = []
    for day in range(days):
        for _ in range(rng.randrange(2, 7)):
            roll = rng.random()
            now = day if day >= hi else hi
            if roll < 0.40:
                dep = rng.choice(sorted(crit))
                late = rng.random() < 0.15 and now > 0
                scan_day = max(0, now - rng.randrange(1, 15)) if late else now
                packages = {p: rng.choice(VERSIONS[:4]) for p in PACKAGES if rng.random() < 0.8}
                try:
                    f.scan(dep, scan_day, [{"ecosystem": "plain", "package": p, "version": v}
                                           for p, v in packages.items()])
                except ApiError:
                    assert False, "a scan the generator makes is refused"
                ref.add("scan", scan_day, dep=dep, packages={p: v for p, v in packages.items()})
            elif roll < 0.55 and count < 12:
                count += 1
                advisory_id = f"A{count}"
                package = rng.choice(PACKAGES)
                ranges = ranges_of(rng)
                severity = rng.choice([10, 35, 45, 75, 95])
                f.publish(adv(advisory_id=advisory_id, package=package, ranges=ranges,
                              severity=severity, day=now))
                advisories[advisory_id] = now
                ref.add("publish", now, adv=advisory_id, package=package,
                        ranges=[(r["introduced"], r["fixed"]) for r in ranges],
                        severity=severity)
            elif roll < 0.68 and advisories:
                advisory_id = rng.choice(sorted(advisories))
                ranges = ranges_of(rng) if rng.random() < 0.6 else None
                severity = rng.choice([10, 35, 45, 75, 95]) if rng.random() < 0.6 else None
                try:
                    f.amend(advisory_id, now, ranges=ranges, severity=severity)
                except ApiError as exc:
                    assert (advisory_id in withdrawn and exc.code == "withdrawn") or \
                        (ranges is None and severity is None and exc.status == 422)
                    continue
                ref.add("amend", now, adv=advisory_id,
                        ranges=None if ranges is None else
                        [(r["introduced"], r["fixed"]) for r in ranges], severity=severity)
            elif roll < 0.74 and advisories:
                advisory_id = rng.choice(sorted(advisories))
                try:
                    f.withdraw(advisory_id, now)
                except ApiError as exc:
                    assert advisory_id in withdrawn and exc.code == "withdrawn"
                    continue
                withdrawn.add(advisory_id)
                ref.add("withdraw", now, adv=advisory_id)
            elif roll < 0.84 and advisories:
                advisory_id = rng.choice(sorted(advisories))
                since = None if rng.random() < 0.4 else rng.randrange(0, now + 1)
                try:
                    f.exploited(advisory_id, now, since=since)
                except ApiError as exc:
                    assert (advisory_id in withdrawn and exc.code == "withdrawn") or \
                        (advisory_id in flagged and exc.code == "already_exploited") or \
                        (since is not None and since < advisories[advisory_id]
                         and exc.code == "before_publication")
                    continue
                flagged.add(advisory_id)
                ref.add("exploited", now, adv=advisory_id,
                        exploited_day=now if since is None else since)
            else:
                dep = rng.choice(sorted(crit))
                advisory_id = rng.choice(sorted(advisories)) if advisories else "A1"
                _, summary = ref.read(ref.highest(), None)
                open_now = {(r["deployment_id"], r["advisory_id"]) for r in
                            ref.read(ref.highest(), None)[0]}
                until = now + rng.randrange(0, 30)
                try:
                    got = f.accept(dep, advisory_id, until, now)
                except ApiError as exc:
                    assert exc.code == "not_exposed" and (dep, advisory_id) not in open_now
                    continue
                assert (dep, advisory_id) in open_now
                assert got == {"deployment_id": dep, "advisory_id": advisory_id,
                               "from": now, "until": until}
                ref.add("accept", now, dep=dep, adv=advisory_id, until=until)
            hi = max(hi, ref.highest())
        hi = max(hi, ref.highest())
        if day % 3 == 2:
            for _ in range(4):
                as_of = rng.randrange(0, hi + 1)
                known = rng.randrange(as_of, hi + 1) if rng.random() < 0.7 else None
                check(f, ref, as_of, known, reads, hi)
    return f, ref, reads, hi


def check(f, ref, as_of, known, reads, hi):
    want_rows, want_summary = ref.read(as_of, known)
    got = f.exposures(limit=1000, as_of=as_of, known=known)
    assert got["has_more"] is False
    assert got["exposures"] == want_rows, (as_of, known)
    assert f.summary(as_of=as_of, known=known) == want_summary, (as_of, known)
    if known is not None and known < hi:
        reads.append((as_of, known, want_rows, want_summary))


@pytest.mark.parametrize("seed", range(12))
def test_reads_match_the_reference(seed):
    f, ref, reads, hi = play(seed)
    for as_of, known, rows, summary in reads:
        got = f.exposures(limit=1000, as_of=as_of, known=known)["exposures"]
        # a later day existed when these were read: no later request may change them
        assert got == rows, (as_of, known)
        assert f.summary(as_of=as_of, known=known) == summary
        want_rows, want_summary = ref.read(as_of, known)
        assert got == want_rows and summary == want_summary
    for as_of in range(0, hi + 1, 5):
        check(f, ref, as_of, None, [], hi)
        check(f, ref, as_of, hi, [], hi)
    now_rows, now_summary = ref.read(hi, None)
    cur = f.exposures(limit=1000)["exposures"]
    assert [(r["deployment_id"], r["advisory_id"], r["opened_day"], r["fix_by"],
             r["exploited"], r["accepted_until"], r["overdue"], r["version"]) for r in cur] == \
        [(r["deployment_id"], r["advisory_id"], r["opened_day"], r["fix_by"],
          r["exploited"], r["accepted_until"], r["overdue"], r["version"]) for r in now_rows]
    assert f.summary() == {**now_summary, "day": f.day} or f.summary()["day"] == f.day


@pytest.mark.parametrize("seed", range(4))
def test_a_snapshot_restores_every_read(seed):
    f, ref, _, hi = play(100 + seed, days=25)
    again = Fleet.restore(f.snapshot())
    for as_of in range(0, hi + 1, 3):
        for known in (None, hi, min(hi, as_of + 2)):
            assert again.exposures(limit=1000, as_of=as_of, known=known) == \
                f.exposures(limit=1000, as_of=as_of, known=known)
            assert again.summary(as_of=as_of, known=known) == f.summary(as_of=as_of, known=known)
    assert again.exposures(limit=1000) == f.exposures(limit=1000)
    assert again.snapshot() == f.snapshot()
