"""Rule-based detection on the lab flows, following two module lectures.

Automated IPS lecture: count per source address in a dictionary, block above a
threshold, skip whitelisted addresses. Brute-Force lecture: rate limiting
(allow 5 login attempts in a time window). The lectures count packets and
logins; this counts connections (flows). Block commands are only printed.
"""

import argparse
import json
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

from detect import CAPTURE_CLASS, load_hosts

RULES = {
    # name: (destination port or None for any, connections allowed, window)
    "flood": (None, 20, timedelta(seconds=1)),
    "ssh_login": (22, 5, timedelta(seconds=60)),
}


def read_connections(path):
    """Start time, source and destination port of each flow, oldest first."""
    flows = pd.read_csv(path)
    times = [datetime.strptime(t, "%d/%m/%Y %I:%M:%S %p") for t in flows["Timestamp"]]
    return sorted(zip(times, flows["Src IP"], flows["Dst Port"]))


def apply_rules(connections, whitelist):
    """Return {source address: (rule, time)} for every source to block."""
    recent = {}   # (rule, source) -> start times inside the window
    blocked = {}
    for time, source, port in connections:
        if source in whitelist or source in blocked:
            continue
        for name, (rule_port, allowed, window) in RULES.items():
            if rule_port is not None and port != rule_port:
                continue
            times = recent.get((name, source), [])
            times = [t for t in times if time - t < window] + [time]
            recent[(name, source)] = times
            if len(times) > allowed:
                blocked[source] = (name, time)
                break
    return blocked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lab", help="Output folder of lab/run_lab.sh")
    parser.add_argument("--results", default="results")
    args = parser.parse_args()
    lab = Path(args.lab)
    hosts = load_hosts(lab / "hosts.csv")

    summary = {}
    for capture in CAPTURE_CLASS:
        blocked = apply_rules(read_connections(lab / "flows" / f"{capture}.csv"),
                              whitelist={hosts["victim"]})
        summary[capture] = {
            role: blocked[hosts[role]][0] if hosts[role] in blocked else None
            for role in ("attacker", "client")}
        print(f"{capture:<11} attacker blocked: {summary[capture]['attacker']}, "
              f"normal client blocked: {summary[capture]['client']}")
        for source, (rule, time) in blocked.items():
            print(f"    {time:%H:%M:%S} [{rule}] iptables -A INPUT -s {source} -j DROP")
    Path(args.results, "threshold_ips.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
