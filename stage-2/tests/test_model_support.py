"""Builders and checkers shared by the model tests (no tests of its own)."""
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


def adv(advisory_id="A1", package="libz", ranges=None, severity=75, likelihood=100, day=0):
    return {"advisory_id": advisory_id, "package": package,
            "ranges": ranges or [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": severity, "likelihood": likelihood, "day": day}


def scan_body(**pkgs):
    return [{"package": p, "version": v} for p, v in pkgs.items()]


def libz_fleet(**kw):
    """libz 1.0.0, 1.1.0 and 1.2.0 released on day 0."""
    f = Fleet(reset_body(**kw))
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        f.release("libz", v, 0)
    return f


def violations(fleet, day, slots, upgrades):
    """Rules 3 and 4 of spec section 1, checked against the fleet's current state."""
    from app import versions
    bad = []
    deps = {d["deployment_id"]: d for d in fleet.planning_deployments()}
    seen = set()
    if len(upgrades) > slots:
        bad.append("too many upgrades")
    for u in upgrades:
        d = deps.get(u["deployment_id"])
        if d is None:
            bad.append(f"unknown deployment {u}")
            continue
        if (u["deployment_id"], u["package"]) in seen:
            bad.append(f"repeated {u}")
        seen.add((u["deployment_id"], u["package"]))
        if day % 7 not in d["windows"]:
            bad.append(f"outside window {u}")
        running = d["packages"].get(u["package"])
        if running is None:
            bad.append(f"not running {u}")
        elif u["version"] not in fleet.released(u["package"]):
            bad.append(f"not released {u}")
        elif versions.key(u["version"]) <= versions.key(running):
            bad.append(f"not newer {u}")
    if len(upgrades) < slots:
        for row in fleet.open_exposures():
            d = deps[row["deployment_id"]]
            if day % 7 not in d["windows"] or (row["deployment_id"], row["package"]) in seen:
                continue
            ranges = fleet.advisory_record(row["advisory_id"])["ranges"]
            for v in fleet.released(row["package"]):
                if versions.key(v) > versions.key(row["version"]) and \
                        not versions.inside(v, ranges):
                    bad.append(f"slot left with a closing upgrade {row['deployment_id']} {v}")
    return bad
