"""Builders and checkers shared by the model tests (no tests of its own)."""
from app import versions
from app.model import Fleet


def reset_body(deployments=3, teams=2):
    ids = [f"t{i + 1}" for i in range(teams)]
    crit, wins = (3, 5, 1), ([0], [0, 3], [0, 1, 2, 3, 4, 5, 6])
    return {
        "teams": [{"team_id": t, "token": f"tok-{t}"} for t in ids],
        "deployments": [{"deployment_id": f"d{i + 1}", "team_id": ids[i % teams],
                         "criticality": crit[i % 3], "windows": list(wins[i % 3])}
                        for i in range(deployments)],
        "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops"}


def adv(advisory_id="A1", package="libz", ranges=None, severity=75, likelihood=100, day=0,
        ecosystem="plain"):
    return {"advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": ranges or [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": severity, "likelihood": likelihood, "day": day}


def scan_body(**pkgs):
    """Plain packages: scan_body(libz="1.0.0")."""
    return [{"ecosystem": "plain", "package": p, "version": v} for p, v in pkgs.items()]


def scan_of(*triples):
    """Packages of any ecosystem: scan_of(("wren", "libz", "1.0.0"), ...)."""
    return [{"ecosystem": e, "package": p, "version": v} for e, p, v in triples]


def libz_fleet(**kw):
    """plain libz 1.0.0, 1.1.0 and 1.2.0 released on day 0."""
    f = Fleet(reset_body(**kw))
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        f.release("plain", "libz", v, 0)
    return f


def slots_used(upgrades):
    """A plain upgrade takes a slot of its own; upgrades of one other package to one version
    share a slot."""
    shared, plain = set(), 0
    for u in upgrades:
        if u.get("ecosystem", "plain") == "plain":
            plain += 1
        else:
            shared.add((u["ecosystem"], u["package"], versions.key(u["ecosystem"], u["version"])))
    return plain + len(shared)


def broken(fleet, deployment, upgrades, deps=None):
    """The first requirement on or of a package the plan moves on `deployment` that does not
    hold once its upgrades are carried out together, or None."""
    deps = deps or {d["deployment_id"]: d for d in fleet.planning_deployments()}
    running = dict(deps[deployment]["packages"])
    moved = set()
    for u in upgrades:
        if u["deployment_id"] == deployment:
            pkg = (u.get("ecosystem", "plain"), u["package"])
            running[pkg] = u["version"]
            moved.add(pkg)
    for pkg, text in running.items():
        for r in fleet.requires_of(pkg[0], pkg[1], text):
            need = (pkg[0], r["package"])
            if (pkg in moved or need in moved) and \
                    not Fleet.holds(pkg[0], running.get(need), r["range"]):
                return pkg, text, need, r["range"]
    return None


def closing_set(fleet, deps, row, slots, upgrades, done):
    """A set of upgrades of one deployment that rule 3 lets join the plan, moving the exposed
    package out of the advisory's ranges, or None.  Exact: a requirement left broken is mended by
    moving the required package into its range or the requiring one to any newer release."""
    dep = row["deployment_id"]
    running = deps[dep]["packages"]
    key = (row["ecosystem"], row["package"])
    ranges = fleet.advisory_record(row["advisory_id"])["ranges"]

    def newer(pkg):
        if pkg not in running or (dep, pkg) in done:
            return []
        return [t for t in fleet.installable(*pkg)
                if versions.key(pkg[0], running[pkg]) < versions.key(pkg[0], t)]

    seen = set()

    def search(chosen):
        mark = frozenset(chosen.items())
        if mark in seen:
            return None
        seen.add(mark)
        extra = [{"deployment_id": dep, "ecosystem": p[0], "package": p[1], "version": t}
                 for p, t in chosen.items()]
        if slots_used(upgrades + extra) > slots:
            return None
        problem = broken(fleet, dep, upgrades + extra, deps)
        if problem is None:
            return extra
        holder, _, need, wanted = problem
        options = [(need, t) for t in newer(need)
                   if need not in chosen and Fleet.holds(need[0], t, wanted)]
        options += [(holder, t) for t in newer(holder) if holder not in chosen]
        for pkg, t in options:
            found = search({**chosen, pkg: t})
            if found:
                return found
        return None

    for t in newer(key):
        if not versions.inside(key[0], t, ranges):
            found = search({key: t})
            if found:
                return found
    return None


def violations(fleet, day, slots, upgrades, stop_after=None):
    """Rules 3 and 4 of the stage-3 spec, checked against the fleet's current state."""
    bad = []
    deps = {d["deployment_id"]: d for d in fleet.planning_deployments()}
    seen = set()
    if slots_used(upgrades) > slots:
        bad.append("too many slots")
    for u in upgrades:
        eco = u.get("ecosystem", "plain")
        d = deps.get(u["deployment_id"])
        if d is None:
            bad.append(f"unknown deployment {u}")
            continue
        pkg = (eco, u["package"])
        if (u["deployment_id"], pkg) in seen:
            bad.append(f"repeated {u}")
        seen.add((u["deployment_id"], pkg))
        if day % 7 not in d["windows"]:
            bad.append(f"outside window {u}")
        if fleet.frozen(u["deployment_id"], day):
            bad.append(f"frozen {u}")
        running = d["packages"].get(pkg)
        if running is None:
            bad.append(f"not running {u}")
        elif u["version"] not in fleet.installable(*pkg):
            bad.append(f"not released, or yanked {u}")
        elif versions.key(eco, u["version"]) <= versions.key(eco, running):
            bad.append(f"not newer {u}")
    for dep in sorted({u["deployment_id"] for u in upgrades if u["deployment_id"] in deps}):
        problem = broken(fleet, dep, upgrades, deps)
        if problem:
            bad.append(f"{dep}: {problem[0]} {problem[1]} requires {problem[2]} {problem[3]}")
    if slots_used(upgrades) < slots:
        for row in fleet.open_exposures():
            d = deps[row["deployment_id"]]
            pkg = (row["ecosystem"], row["package"])
            if day % 7 not in d["windows"] or fleet.frozen(row["deployment_id"], day) or \
                    (row["deployment_id"], pkg) in seen:
                continue
            found = closing_set(fleet, deps, row, slots, upgrades, seen)
            if found:
                bad.append(f"slot left with a closing set {row['deployment_id']} "
                           f"{row['advisory_id']} "
                           f"{[(u['package'], u['version']) for u in found]}")
                if stop_after is not None and len(bad) >= stop_after:
                    break
    return bad
