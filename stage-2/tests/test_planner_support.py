"""A fake fleet implementing the pinned planner view, and the rules a plan must obey."""
import random

from app.planner import fix_days, inside, vkey, weight


class FakeFleet:
    """Just enough of `Fleet` for the planner: given deployments, releases and advisories, it
    derives the open exposures the way §9 does (opened on `opened_day`)."""

    def __init__(self, deployments, releases, advisories, opened=None):
        self._deployments = {d["deployment_id"]: d for d in deployments}
        self._releases = {p: sorted(v, key=vkey) for p, v in releases.items()}
        self._advisories = {a["advisory_id"]: a for a in advisories}
        self._opened = opened or {}
        self._by_package = {}
        for _, a in sorted(self._advisories.items()):
            self._by_package.setdefault(a["package"], []).append(a)

    def planning_deployments(self):
        return [self._deployments[k] for k in sorted(self._deployments)]

    def advisory_record(self, advisory_id):
        return self._advisories[advisory_id]

    def advisories_of(self, package):
        return list(self._by_package.get(package, []))

    def released(self, package):
        return list(self._releases.get(package, []))

    def open_exposures(self):
        rows = []
        for deployment_id, deployment in sorted(self._deployments.items()):
            for package, version in deployment["packages"].items():
                for advisory in self.advisories_of(package):
                    if inside(version, advisory["ranges"]):
                        opened = self._opened.get((deployment_id, advisory["advisory_id"]), 0)
                        due = opened + fix_days(advisory["severity"])
                        rows.append({
                            "deployment_id": deployment_id,
                            "advisory_id": advisory["advisory_id"], "package": package,
                            "version": version, "opened_day": opened, "fix_by": due,
                            "exploited": advisory["exploited_day"] is not None,
                            "overdue": False})
        rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return rows


def deployment(deployment_id, packages, windows=(0, 1, 2, 3, 4, 5, 6), criticality=3):
    return {"deployment_id": deployment_id, "team_id": "t1", "criticality": criticality,
            "windows": list(windows), "packages": dict(packages)}


def advisory(advisory_id, package, ranges, severity=50, likelihood=100, published=0,
             exploited=None):
    return {"advisory_id": advisory_id, "package": package, "ranges": ranges,
            "severity": severity, "likelihood": likelihood, "published_day": published,
            "exploited_day": exploited}


def rng_range(introduced, fixed):
    return {"introduced": introduced, "fixed": fixed}


def check_rules(fleet, day, slots, upgrades):
    """Rules 3 and 4 of §1; returns nothing, asserts."""
    deployments = {d["deployment_id"]: d for d in fleet.planning_deployments()}
    assert len(upgrades) <= slots
    done = set()
    for up in upgrades:
        dep = deployments[up["deployment_id"]]
        assert day % 7 in dep["windows"]
        running = dep["packages"][up["package"]]
        assert up["version"] in fleet.released(up["package"])
        assert vkey(up["version"]) > vkey(running)
        pair = (up["deployment_id"], up["package"])
        assert pair not in done
        done.add(pair)
    if len(upgrades) < slots:                                   # rule 4
        for row in fleet.open_exposures():
            dep = deployments[row["deployment_id"]]
            if (row["deployment_id"], row["package"]) in done or day % 7 not in dep["windows"]:
                continue
            ranges = fleet.advisory_record(row["advisory_id"])["ranges"]
            assert not [v for v in fleet.released(row["package"])
                        if vkey(v) > vkey(row["version"]) and not inside(v, ranges)], row


def random_fleet(seed, deployments=12, packages=5):
    rng = random.Random(seed)
    names = [f"lib{i}" for i in range(packages)]
    releases = {n: [f"1.{m}.{rng.randint(0, 2)}" for m in range(rng.randint(2, 9))] for n in names}
    releases = {n: sorted(set(v), key=vkey) for n, v in releases.items()}
    advisories = []
    for number in range(rng.randint(2, 14)):
        name = rng.choice(names)
        have = releases[name]
        low = rng.randrange(len(have))
        high = rng.randrange(low, len(have) + 1)
        fixed = have[high] if high < len(have) else "9.9.9"
        advisories.append(advisory(
            f"A{number:02}", name, [rng_range(have[low] if rng.random() < 0.8 else None, fixed)],
            severity=rng.randint(0, 100), likelihood=rng.randint(0, 1000),
            published=rng.randint(0, 5),
            exploited=rng.choice([None, None, 3])))
    fleet_deployments = []
    for number in range(deployments):
        chosen = rng.sample(names, rng.randint(0, packages))
        fleet_deployments.append(deployment(
            f"d{number:02}", {n: rng.choice(releases[n]) for n in chosen},
            windows=sorted(rng.sample(range(7), rng.randint(1, 7))),
            criticality=rng.randint(1, 5)))
    return FakeFleet(fleet_deployments, releases, advisories)


__all__ = ["FakeFleet", "advisory", "check_rules", "deployment", "random_fleet", "rng_range",
           "weight"]
