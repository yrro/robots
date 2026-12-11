#!/usr/bin/python

import logging
from pathlib import Path
import subprocess
import sys

import prometheus_client as prom


BASE_UNIT_NAME = "dnf-post-transaction-needs-restarting"

logger = logging.getLogger(__name__)

prom_registry = prom.CollectorRegistry()
metric_restart_required = prom.Gauge(
    "node_restart_required",
    "Whether the system must be restarted according to dnf needs-restarting <https://access.redhat.com/kb/27943>",
    registry=prom_registry,
)

message = ""


def main(argv):
    logging.basicConfig()

    action = argv.pop(0)
    if action == "schedule":
        rc = schedule()
    elif action == "trigger":
        rc = trigger()
    elif action == "reset":
        rc = reset()
    else:
        raise ValueError(f"Invalid action: {action!r}")

    return rc


def schedule():
    # Ignore return code: if we can't stop an existing timer, the subsequent invocation of systemd-run will fail
    subprocess.run(
        ["systemctl", "stop", BASE_UNIT_NAME + ".timer"],
        stderr=subprocess.DEVNULL,
        check=False,
    )

    argv = [__file__, "trigger"]
    # collect: automatically unload the transient service unit on completion or cancellation
    subprocess.run(
        [
            "systemd-run",
            "--quiet",
            "--collect",
            "--property=Type=exec",
            f"--unit={BASE_UNIT_NAME}",
            "--on-active=120sec",
            *argv,
        ],
        check=True,
    )


def trigger():
    proc_dnr = subprocess.run(
        ["dnf", "-C", "needs-restarting", "-r"],
        text=True,
        stdout=subprocess.PIPE,
        check=False,
    )
    metric_restart_required.set(proc_dnr.returncode)

    if proc_dnr.returncode > 0:
        global message
        message = proc_dnr.stdout.lstrip(
            "Updating Subscription Management repositories.\n"
        )

    return write()


def reset():
    metric_restart_required.set(0)
    return write()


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


def write_metrics():
    metrics_output_dir = Path("/srv/node-exporter")  # XXX read from env
    metrics_output_file = metrics_output_dir / (BASE_UNIT_NAME + ".prom")
    prom.write_to_textfile(metrics_output_file, prom_registry)


def write_motd():
    motd = Path("/run/motd.d") / BASE_UNIT_NAME
    with motd.open(mode="w") as f:
        if message:
            f.write(message)
            f.write("\n")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
