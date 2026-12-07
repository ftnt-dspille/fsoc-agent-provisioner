#!/usr/bin/env python3
"""End-to-end check for CI: is the named agent really answering FortiSOC?

    check_agent.py live   <agent-name>   # heartbeat until it answers (exit 1 if not)
    check_agent.py gone   <agent-name>   # the agent record no longer exists
    check_agent.py delete <agent-name>   # safety net: delete leftover records by name
    check_agent.py connectors <agent-name>  # what FortiSOC records as installed on it
    check_agent.py installer <agent-name> <extra,connectors> <out-file>  # re-run installer with more connectors

Reads FSOC_HOST and FSOC_API_KEY from the environment. Uses the provisioner's
own FortiSOC client, so it needs no extra packages.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import provision_agent as pa  # noqa: E402


def agents(fsr, name):
    return [a for a in fsr.list_agents() if a.get("name") == name]


def main() -> int:
    action, name = sys.argv[1], sys.argv[2]
    fsr = pa.FSRClient(os.environ["FSOC_HOST"], api_key=os.environ["FSOC_API_KEY"])
    if action == "gone":
        left = agents(fsr, name)
        print(f"{name}: {'still present' if left else 'gone'}")
        return 1 if left else 0
    if action == "connectors":
        for a in agents(fsr, name):
            rows = fsr._req("POST", f"/api/integration/connector_details/?agent={a['agentId']}&format=json",
                            body={}, expect=(200,))
            rows = rows.get("data", []) if isinstance(rows, dict) else rows
            for r in rows:
                print(f"FortiSOC record: {r.get('name')} {r.get('version')} status={r.get('status')}")
        return 0
    if action == "list":
        # The connectors.json entries for extra connectors, resolved to the
        # versions installed on the main box (no secrets in this file).
        extra, out = sys.argv[3], sys.argv[4]
        wanted = pa.normalize_connectors(fsr, [{"name": n} for n in extra.split(",") if n])
        with open(out, "w") as f:
            f.write(__import__("json").dumps(wanted))
        print("connectors.json:", ", ".join(f"{c['name']}:{c['version']}" for c in wanted))
        return 0
    if action == "installer":
        # A fresh installer for the existing agent with extra connectors added,
        # written 0600 (it holds the agent's private key; never upload it).
        extra, out = sys.argv[3], sys.argv[4]
        agent = agents(fsr, name)[0]
        rows = fsr._req("POST", f"/api/integration/connector_details/?agent={agent['agentId']}&format=json",
                        body={}, expect=(200,))
        rows = rows.get("data", []) if isinstance(rows, dict) else rows
        have = [{"name": r["name"], "version": r["version"]} for r in rows
                if r.get("name") != pa.BRIDGE_CONNECTOR]
        wanted = pa.normalize_connectors(fsr, have + [{"name": n} for n in extra.split(",") if n])
        data = fsr.download_installer(agent["agentId"], connectors=wanted)
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        print("installer for", ", ".join(f"{c['name']}:{c['version']}" for c in wanted))
        return 0
    if action == "delete":
        for a in agents(fsr, name):
            fsr.delete_agent(a["uuid"])
            print(f"deleted leftover agent record {a['uuid']}")
        return 0
    found = agents(fsr, name)
    if not found:
        print(f"{name}: no agent record")
        return 1
    agent = found[0]
    start = time.time()
    # "Online" in the UI only means setup once succeeded. A live agent answers a
    # heartbeat by bumping healthCheckLastSync to now.
    for _ in range(20):
        fsr._req("GET", f"/api/integration/agent-heartbeat/{agent['agentId']}/", expect=(200,))
        time.sleep(6)
        rec = fsr.get_agent(agent["uuid"])
        last = float(rec.get("healthCheckLastSync") or 0)
        health = (rec.get("configurationHealth") or {}).get("itemValue")
        print(f"{name}: health={health} last answered {int(time.time() - last)}s ago")
        if last >= start - 5:
            print(f"{name}: LIVE")
            return 0
    print(f"{name}: never answered a heartbeat")
    return 1


if __name__ == "__main__":
    sys.exit(main())
