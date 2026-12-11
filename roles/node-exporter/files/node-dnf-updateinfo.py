#!/usr/bin/python

import logging
import os
from pathlib import Path
import sys

import dnf
import hawkey
import prometheus_client as prom


logger = logging.getLogger("node-dnf-updateinfo")

metrics_output_dir = Path("/srv/node-exporter")  # XXX read from env
metrics_output_file = metrics_output_dir / "dnf-updateinfo.prom"

prom_registry = prom.CollectorRegistry()
metric_advisories_available = prom.Gauge(
    "node_advisories_available",
    "Advisories available for installation",
    labelnames=["type", "severity"],
    registry=prom_registry,
)

ADVISORY_TYPES = {
    hawkey.ADVISORY_UNKNOWN: "unknown",
    hawkey.ADVISORY_SECURITY: "security",
    hawkey.ADVISORY_BUGFIX: "bugfix",
    hawkey.ADVISORY_ENHANCEMENT: "enhancement",
    hawkey.ADVISORY_NEWPACKAGE: "newpackage",
}

metric_advisories_available.labels("unknown", "none")
metric_advisories_available.labels("security", "critical")
metric_advisories_available.labels("security", "important")
metric_advisories_available.labels("security", "moderate")
metric_advisories_available.labels("security", "low")
metric_advisories_available.labels("bugfix", "none")
metric_advisories_available.labels("enhancement", "none")
metric_advisories_available.labels("newpackage", "none")


def main(argv):
    logging.basicConfig()

    action = argv.pop(0)
    if action == "reset":
        rc = reset()
    elif action == "trigger":
        rc = trigger()
    else:
        raise ValueError(f"Invalid action: {action!r}")

    return rc


def reset():
    if metrics_output_file.exists():
        os.utime(metrics_output_file, (0, 0))
    return 0


def trigger():
    with dnf.Base() as base:
        base.read_all_repos()

        # rely on dnf-makecache.timer (or another mechanism) to actually update the cache
        if not metrics_outdated(base):
            return 0

        if hasattr(base, "fill_sack_with_repos_from_cache"):
            # will raise if cache not available.
            base.fill_sack_with_repos_from_cache()
        else:
            base.fill_sack()

        q = base.sack.query().installed().latest(1)
        if kernel := base.sack.get_running_kernel():
            q = q.union(base.sack.query().filterm(sourcerpm=kernel.sourcerpm))

        seen_ids = set()
        for advisory_pkg in q.get_advisory_pkgs(hawkey.GT):
            advisory = advisory_pkg.get_advisory(base.sack)
            if advisory.id in seen_ids:
                continue
            seen_ids.add(advisory.id)
            metric_advisories_available.labels(
                ADVISORY_TYPES[advisory.type], advisory.severity.lower()
            ).inc()

        return write()

    return 0


def metrics_outdated(base):
    try:
        metrics_output_mtime = metrics_output_file.stat().st_mtime
    except FileNotFoundError:
        return True

    for repo in base.repos.values():
        if repo_updateinfo := repo.get_metadata_path("updateinfo"):
            if metrics_output_mtime < Path(repo_updateinfo).stat().st_mtime:
                return True
    return False


def write():
    rc = 0

    try:
        write_metrics()
    except Exception:
        logger.exception("Could not write metrics")
        rc = 1

    try:
        write_motd()
    except Exception:
        logger.exception("Could not write motd")
        rc = 1

    return rc


def write_motd():
    items = [
        (metric_advisories_available.labels("security", "critical"), True, "1;5;7"),
        (metric_advisories_available.labels("security", "important"), False, "1"),
        (metric_advisories_available.labels("security", "moderate"), False, ""),
        (metric_advisories_available.labels("security", "low"), False, "2"),
    ]

    total = 0
    boxes = []
    for value, double, sgr in items:
        nupdates = value._value.get()
        if not nupdates:
            continue

        total += nupdates

        snupdates = f"{nupdates:.0f}"
        desc = value._labelvalues[1]
        label = f"{snupdates} {desc[0].upper()}{desc[1:]}"
        if sgr:
            label = f"\033[{sgr}m{label}\033[0m"
        inner_w = len(snupdates) + 1 + len(desc)
        if double:
            top = f"╔═{'═' * inner_w}═╗"
            mid = f"║ {label} ║"
            bot = f"╚═{'═' * inner_w}═╝"
        else:
            top = f"┌─{'─' * inner_w}─┐"
            mid = f"│ {label} │"
            bot = f"└─{'─' * inner_w}─┘"
        boxes.append([top, mid, bot])

    motd = Path("/run/motd.d") / "dnf-updateinfo"
    with motd.open(mode="w") as f:
        if boxes:
            print(f"{total:.0f} security updates are available!", file=f)
            for line_idx in range(3):
                print(" ".join(box[line_idx] for box in boxes), file=f)
            f.write("\n")


def write_metrics():
    prom.write_to_textfile(metrics_output_file, prom_registry)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
