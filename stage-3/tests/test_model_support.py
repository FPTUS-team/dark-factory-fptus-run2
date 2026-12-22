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


def violations(fleet, day, slots, upgrades):
    """Rules 3 and 4 of the stage-2 spec, checked against the fleet's current state."""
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
    used = slots_used(upgrades)
    if used < slots:
        have = {(u.get("ecosystem", "plain"), u["package"],
                 versions.key(u.get("ecosystem", "plain"), u["version"])) for u in upgrades}
        for row in fleet.open_exposures():
            d = deps[row["deployment_id"]]
            eco, package = row["ecosystem"], row["package"]
            if day % 7 not in d["windows"] or fleet.frozen(row["deployment_id"], day) or \
                    (row["deployment_id"], (eco, package)) in seen:
                continue
            ranges = fleet.advisory_record(row["advisory_id"])["ranges"]
            for v in fleet.installable(eco, package):
                if versions.key(eco, v) > versions.key(eco, row["version"]) and \
                        not versions.inside(eco, v, ranges):
                    cost = 0 if eco != "plain" and (eco, package, versions.key(eco, v)) in have \
                        else 1
                    if cost <= slots - used:
                        bad.append(f"slot left with a closing upgrade {row['deployment_id']} {v}")
    return bad
