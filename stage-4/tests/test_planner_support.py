"""A fake fleet implementing the pinned planner view, and the rules a plan must obey."""
import random

from app import versions
from app.planner import fix_days


def covers(ecosystem, version, ranges):
    return versions.inside(ecosystem, version, ranges)


class FakeFleet:
    """Just enough of `Fleet` for the planner: given deployments, releases and advisories, it
    derives the open exposures the way §9 does (opened on `opened_day`)."""

    def __init__(self, deployments, releases, advisories, opened=None, yanked=(), frozen=(),
                 requires=None, accepted=None, plans=None):
        self._deployments = {d["deployment_id"]: d for d in deployments}
        self._releases = {k: sorted(v, key=lambda t, e=k[0]: versions.key(e, t))
                          for k, v in releases.items()}
        self._advisories = {a["advisory_id"]: a for a in advisories}
        self._opened = opened or {}
        self._plans = plans or {}                               # day -> {"upgrades": [...]}, as the model keeps
        self._accepted = accepted or {}                         # (deployment_id, advisory_id) -> until
        self._yanked = {(e, p, versions.key(e, v)) for e, p, v in yanked}
        self._frozen = set(frozen)                              # (deployment_id, day)
        # {(ecosystem, package, version): [{"package": name, "range": {"introduced", "fixed"}}]}
        self._requires = {(e, p, versions.key(e, v)): list(r)
                          for (e, p, v), r in (requires or {}).items()}
        self._by_package = {}
        for _, a in sorted(self._advisories.items()):
            self._by_package.setdefault((a["ecosystem"], a["package"]), []).append(a)

    def plans_made(self, since=None):
        return {day: {"upgrades": list(plan["upgrades"])} for day, plan in self._plans.items()
                if since is None or day >= since}

    def planning_deployments(self):
        return [self._deployments[k] for k in sorted(self._deployments)]

    def advisory_record(self, advisory_id):
        return self._advisories[advisory_id]

    def advisories_of(self, ecosystem, package):
        return list(self._by_package.get((ecosystem, package), []))

    def released(self, ecosystem, package):
        return list(self._releases.get((ecosystem, package), []))

    def installable(self, ecosystem, package):
        return [v for v in self.released(ecosystem, package)
                if (ecosystem, package, versions.key(ecosystem, v)) not in self._yanked]

    def requires_of(self, ecosystem, package, version):
        return list(self._requires.get((ecosystem, package, versions.key(ecosystem, version)), []))

    def holds(self, ecosystem, version, range_):
        return version is not None and covers(ecosystem, version, [range_])

    def frozen(self, deployment_id, day):
        return (deployment_id, day) in self._frozen

    def open_exposures(self):
        rows = []
        for deployment_id, deployment in sorted(self._deployments.items()):
            for (ecosystem, package), version in sorted(deployment["packages"].items()):
                for advisory in self.advisories_of(ecosystem, package):
                    if advisory.get("withdrawn_day") is not None:     # it exposes nothing
                        continue
                    if covers(ecosystem, version, advisory["ranges"]):
                        opened = self._opened.get((deployment_id, advisory["advisory_id"]), 0)
                        rows.append({
                            "deployment_id": deployment_id,
                            "advisory_id": advisory["advisory_id"], "ecosystem": ecosystem,
                            "package": package, "version": version, "opened_day": opened,
                            "fix_by": opened + fix_days(advisory["severity"]),
                            "exploited": advisory["exploited_day"] is not None,
                            "overdue": False,
                            "accepted_until": self._accepted.get(
                                (deployment_id, advisory["advisory_id"]))})
        rows.sort(key=lambda r: (r["deployment_id"], r["advisory_id"]))
        return rows


def deployment(deployment_id, packages, windows=(0, 1, 2, 3, 4, 5, 6), criticality=3):
    """`packages` maps a package to its version, or (ecosystem, package) to it."""
    packages = {(k if isinstance(k, tuple) else ("plain", k)): v for k, v in packages.items()}
    return {"deployment_id": deployment_id, "team_id": "t1", "criticality": criticality,
            "windows": list(windows), "packages": packages}


def releases(**kw):
    """releases(a=["1.0.0", ...]) or {("heron", "a"): [...]} for other ecosystems."""
    return {(k if isinstance(k, tuple) else ("plain", k)): v for k, v in kw.items()}


def advisory(advisory_id, package, ranges, severity=50, likelihood=100, published=0,
             exploited=None, ecosystem="plain"):
    return {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": ranges, "severity": severity, "likelihood": likelihood,
            "published_day": published, "exploited_day": exploited}


def rng_range(introduced, fixed):
    return {"introduced": introduced, "fixed": fixed}


def cost(upgrades):
    """Slots a plan's upgrades take (stage 2, "Plans")."""
    shared = {(u["ecosystem"], u["package"], versions.key(u["ecosystem"], u["version"]))
              for u in upgrades if u["ecosystem"] != "plain"}
    return len(shared) + sum(u["ecosystem"] == "plain" for u in upgrades)


def broken(fleet, running, moved):
    """Rule 3's requirement clause (stage 3, "Plans"): after the deployment's `moved` upgrades
    {(ecosystem, package): version} are carried out together, a requirement of an upgraded package
    or on an upgraded package that does not hold; None when all hold."""
    after = {**running, **moved}
    for (eco, pkg), version in sorted(after.items()):
        for need in fleet.requires_of(eco, pkg, version):
            dep = (eco, need["package"])
            if ((eco, pkg) in moved or dep in moved) \
                    and not fleet.holds(eco, after.get(dep), need["range"]):
                return (eco, pkg), dep, need["range"]
    return None


def _closes(fleet, deployment, planned, row, upgrades, slots):
    """Whether some set of the deployment's upgrades, added to `planned` (its upgrades already in
    the plan `upgrades`) within `slots`, closes the exposure `row`: the search of stage 3 rule 4."""
    eco, pkg = row["ecosystem"], row["package"]
    running = deployment["packages"]
    ranges = fleet.advisory_record(row["advisory_id"])["ranges"]

    def newer(at, chosen):
        if at in chosen or at in planned or at not in running:
            return []
        return [v for v in fleet.installable(*at)
                if versions.key(at[0], v) > versions.key(at[0], running[at])]

    def price(chosen):
        return cost(upgrades + [{"ecosystem": a[0], "package": a[1], "version": v}
                                for a, v in chosen.items()])

    def search(chosen, seen):
        key = tuple(sorted(chosen.items()))
        if key in seen or price(chosen) > slots:
            return False
        seen.add(key)
        problem = broken(fleet, running, {**planned, **chosen})
        if problem is None:
            return True
        holder, dep, need = problem
        for version in newer(dep, chosen):
            if fleet.holds(dep[0], version, need) and search({**chosen, dep: version}, seen):
                return True
        return any(search({**chosen, holder: version}, seen) for version in newer(holder, chosen))

    for version in fleet.installable(eco, pkg):
        if versions.key(eco, version) > versions.key(eco, running[(eco, pkg)]) \
                and not covers(eco, version, ranges):
            if search({(eco, pkg): version}, set()):
                return True
    return False


def check_rules(fleet, day, slots, upgrades):
    """Rules 3 and 4 of §1 as stage 3 states them; asserts."""
    deployments = {d["deployment_id"]: d for d in fleet.planning_deployments()}
    assert cost(upgrades) <= slots
    done, by_deployment = set(), {}
    for up in upgrades:
        dep = deployments[up["deployment_id"]]
        eco, pkg = up["ecosystem"], up["package"]
        assert day % 7 in dep["windows"] and not fleet.frozen(up["deployment_id"], day)
        running = dep["packages"][(eco, pkg)]
        assert up["version"] in fleet.installable(eco, pkg)
        assert versions.key(eco, up["version"]) > versions.key(eco, running)
        pair = (up["deployment_id"], eco, pkg)
        assert pair not in done
        done.add(pair)
        by_deployment.setdefault(up["deployment_id"], {})[(eco, pkg)] = up["version"]
    for deployment_id, moved in by_deployment.items():            # rule 3: requirements
        assert broken(fleet, deployments[deployment_id]["packages"], moved) is None, deployment_id
    if cost(upgrades) < slots:                                   # rule 4
        for row in fleet.open_exposures():
            dep = deployments[row["deployment_id"]]
            eco, pkg = row["ecosystem"], row["package"]
            if row.get("accepted_until") is not None:             # stage 4: not counted
                continue
            if (row["deployment_id"], eco, pkg) in done or day % 7 not in dep["windows"] \
                    or fleet.frozen(row["deployment_id"], day):
                continue
            assert not _closes(fleet, dep, by_deployment.get(row["deployment_id"], {}), row,
                               upgrades, slots), row


TEXT = {
    "plain": lambda m, p: f"1.{m}.{p}",
    "wren": lambda m, p: f"1.{m}.{p}" if p < 2 else f"1.{m}.{p}-rc.{m}",
    "heron": lambda m, p: f"1.{m}" if p == 0 else f"1.{m}.{p}",
    "crane": lambda m, p: f"1.{m}-{p + 1}",
}


def random_fleet(seed, deployments=12, packages=6, with_requirements=False):
    rng = random.Random(seed)
    names = [(rng.choice(["plain", "wren", "heron", "crane"]), f"lib{i}") for i in range(packages)]
    rel = {}
    for ecosystem, name in names:
        texts = {}
        for _ in range(rng.randint(2, 9)):
            text = TEXT[ecosystem](rng.randint(0, 6), rng.randint(0, 2))
            texts[versions.key(ecosystem, text)] = text
        rel[(ecosystem, name)] = [texts[k] for k in sorted(texts)]
    advisories = []
    for number in range(rng.randint(2, 14)):
        ecosystem, name = rng.choice(names)
        have = rel[(ecosystem, name)]
        low = rng.randrange(len(have))
        high = rng.randrange(low, len(have) + 1)
        fixed = have[high] if high < len(have) else "9.9.9" if ecosystem in ("plain", "wren") \
            else "9.9" if ecosystem == "heron" else "9.9-1"
        advisories.append(advisory(
            f"A{number:02}", name,
            [rng_range(have[low] if rng.random() < 0.8 else None, fixed)],
            severity=rng.randint(0, 100), likelihood=rng.randint(0, 1000),
            published=rng.randint(0, 5), exploited=rng.choice([None, None, 3]),
            ecosystem=ecosystem))
    requires = {}
    if with_requirements:
        for (ecosystem, name), have in rel.items():
            others = [n for e, n in names if e == ecosystem and n != name]
            for version in have:
                if others and rng.random() < 0.3:
                    needs = []
                    for other in rng.sample(others, rng.randint(1, min(2, len(others)))):
                        spans = rel[(ecosystem, other)]
                        low = rng.randrange(len(spans))
                        high = rng.randrange(low + 1, len(spans) + 1)
                        needs.append({"package": other, "range": rng_range(
                            spans[low] if rng.random() < 0.8 else None,
                            spans[high] if high < len(spans) else None)})
                    requires[(ecosystem, name, version)] = needs
    fleet_deployments = []
    for number in range(deployments):
        chosen = rng.sample(names, rng.randint(0, packages))
        fleet_deployments.append(deployment(
            f"d{number:02}", {k: rng.choice(rel[k]) for k in chosen},
            windows=sorted(rng.sample(range(7), rng.randint(1, 7))),
            criticality=rng.randint(1, 5)))
    yanked = []
    for (ecosystem, name), have in rel.items():
        if len(have) > 2 and rng.random() < 0.3:
            yanked.append((ecosystem, name, rng.choice(have[1:])))
    frozen = {(f"d{rng.randrange(deployments):02}", day) for day in (0, 3) for _ in range(2)}
    return FakeFleet(fleet_deployments, rel, advisories, yanked=yanked, frozen=frozen,
                     requires=requires)
