#!/usr/bin/env bash
# Lab-agent cleanup: list and optionally delete stale lab-managed agent records
# on a FortiSOAR master. NEVER touches records lacking the "lab-managed:" tag in
# their description.
#
# Usage:
#   cleanup_lab_agents.sh --fsr <host> --user <login> --pass <pw> [--yes] [--keep <uuid>]
#       [--awaiting-max-age 600] [--unreachable-max-age 1800] [--connected-max-age 86400]
#       [--tag-prefix 'lab-managed:'] [--verbose]
#
# Default is dry-run; pass --yes to actually DELETE.
set -euo pipefail

FSR_HOST=""
FSR_USER="csadmin"
FSR_PASS=""
TAG_PREFIX="lab-managed:"
KEEP_UUID=""
AWAITING_MAX_AGE=600          # 10 min
UNREACHABLE_MAX_AGE=1800      # 30 min
CONNECTED_MAX_AGE=86400       # 24 h
DRY_RUN=1
VERBOSE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --fsr)  FSR_HOST=$2; shift 2 ;;
    --user) FSR_USER=$2; shift 2 ;;
    --pass) FSR_PASS=$2; shift 2 ;;
    --tag-prefix) TAG_PREFIX=$2; shift 2 ;;
    --keep) KEEP_UUID=$2; shift 2 ;;
    --awaiting-max-age) AWAITING_MAX_AGE=$2; shift 2 ;;
    --unreachable-max-age) UNREACHABLE_MAX_AGE=$2; shift 2 ;;
    --connected-max-age) CONNECTED_MAX_AGE=$2; shift 2 ;;
    --yes) DRY_RUN=0; shift ;;
    --verbose|-v) VERBOSE=1; shift ;;
    --help|-h) sed -n '2,17p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 1 ;;
  esac
done

[ -z "$FSR_HOST" ] && { echo "missing --fsr" >&2; exit 1; }
[ -z "$FSR_PASS" ] && { echo "missing --pass" >&2; exit 1; }

TOKEN=$(curl -sk -X POST "https://$FSR_HOST/auth/authenticate" \
  -H 'Content-Type: application/json' \
  -d "{\"credentials\":{\"loginid\":\"$FSR_USER\",\"password\":\"$FSR_PASS\"}}" \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
[ -n "$TOKEN" ] || { echo "auth failed" >&2; exit 1; }

LIST_FILE=$(mktemp)
curl -sk -H "Authorization: Bearer $TOKEN" \
  "https://$FSR_HOST/api/3/agents?\$limit=2147483647" > "$LIST_FILE"
trap 'rm -f "$LIST_FILE"' EXIT

LIST_FILE="$LIST_FILE" python3 - <<PYEOF
import json, sys, os, subprocess, time
listing = json.load(open(os.environ["LIST_FILE"]))
members = listing.get("hydra:member", [])
tag = "$TAG_PREFIX"
keep = "$KEEP_UUID"
dry = $DRY_RUN
verbose = $VERBOSE
now = time.time()
limits = {
    "Awaiting Remote Node Connection": $AWAITING_MAX_AGE,
    "Remote Node Unreachable":         $UNREACHABLE_MAX_AGE,
    "Remote Node Connected":           $CONNECTED_MAX_AGE,
}

print(f"=== {len(members)} agents on $FSR_HOST ===")
to_delete = []
for a in members:
    uuid = a["uuid"]
    name = a.get("name") or ""
    desc = a.get("description") or ""
    health = (a.get("configurationHealth") or {}).get("itemValue") or ""
    age = now - (a.get("modifyDate") or a.get("createDate") or now)
    is_lab = desc.startswith(tag)
    skip_reason = None
    if uuid == keep:
        skip_reason = "is --keep"
    elif not is_lab:
        skip_reason = "no lab-managed tag (manual record, untouched)"
    elif a.get("role") == "self":
        skip_reason = "self record"
    else:
        cap = limits.get(health, None)
        if cap is None:
            skip_reason = f"unknown health state {health!r}"
        elif age < cap:
            skip_reason = f"{health} but only {int(age)}s old (< {cap}s cap)"
    marker = "DEL" if skip_reason is None else "keep"
    if verbose or skip_reason is None:
        print(f"  [{marker}] uuid={uuid} name={name:30} health={health:35} age={int(age)}s  desc={desc[:60]!r}  ({skip_reason or 'eligible for delete'})")
    if skip_reason is None:
        to_delete.append((uuid, name, health))

print()
print(f"=== {len(to_delete)} agents eligible for deletion ===")
if dry:
    print("(dry-run -- pass --yes to actually delete)")
    sys.exit(0)
for uuid, name, _ in to_delete:
    r = subprocess.run(
        ["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}",
         "-X", "DELETE", "-H", f"Authorization: Bearer $TOKEN",
         f"https://$FSR_HOST/api/3/agents/{uuid}"],
        capture_output=True, text=True)
    code = r.stdout.strip()
    print(f"  DELETE {uuid} ({name}) -> {code}")
PYEOF
