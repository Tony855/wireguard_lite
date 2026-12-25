#!/usr/bin/env python3
"""Allocate collision-free Linux policy-routing tuples for the sing-box proxy server."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

MARK_MIN, MARK_MAX = 5898240, 5899000
TABLE_MIN, TABLE_MAX = 59000, 59999
PRIORITY_MIN, PRIORITY_MAX = 19000, 19999
MISSING_TABLE = "FIB table does not exist"


class AllocationError(RuntimeError):
    pass


@dataclass(frozen=True)
class Resource:
    mark: int
    table: int
    priority: int


@dataclass
class Snapshot:
    rules: list[dict]
    routes: dict[int, str]


def parse_rt_tables(path: Path) -> dict[int, str]:
    aliases: dict[int, str] = {}
    if not path.exists():
        return aliases
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) >= 2 and fields[0].isdigit():
            aliases[int(fields[0])] = fields[1]
    return aliases


def parse_rules(text: str, aliases: dict[int, str]) -> list[dict]:
    result = []
    for line in text.splitlines():
        match = re.match(r"^\s*(\d+):\s*(.*)$", line)
        if not match:
            continue
        body = match.group(2)
        fwmark = re.search(r"\bfwmark\s+(0x[0-9a-fA-F]+|\d+)(?:/(0x[0-9a-fA-F]+|\d+))?", body)
        lookup = re.search(r"\b(?:lookup|table)\s+([A-Za-z0-9_.-]+)", body)
        mark = int(fwmark.group(1), 0) if fwmark else None
        mask = int(fwmark.group(2), 0) if fwmark and fwmark.group(2) else (0xFFFFFFFF if fwmark else None)
        lookup_token = lookup.group(1) if lookup else None
        lookup_id = int(lookup_token) if lookup_token and lookup_token.isdigit() else None
        if lookup_id is None and lookup_token:
            lookup_id = next((number for number, alias in aliases.items() if alias == lookup_token), None)
        result.append({
            "priority": int(match.group(1)), "mark": mark, "mask": mask,
            "lookup": lookup_id, "lookup_token": lookup_token, "raw": line,
        })
    return result


def run_ip(family: int, *args: str) -> str:
    proc = subprocess.run(
        ["ip", f"-{family}", *args], text=True, capture_output=True, check=False
    )
    if proc.returncode:
        detail = (proc.stderr or proc.stdout).strip()
        if args[:2] == ("route", "show") and MISSING_TABLE in detail:
            return ""
        raise AllocationError(f"cannot inspect IPv{family} {' '.join(args)}: {detail}")
    return proc.stdout


def read_snapshots(families: list[int], aliases: dict[int, str]) -> dict[int, Snapshot]:
    snapshots = {}
    for family in families:
        rules = parse_rules(run_ip(family, "rule", "show"), aliases)
        snapshots[family] = Snapshot(rules=rules, routes={})
    return snapshots


def load_routes(snapshots: dict[int, Snapshot], table: int) -> dict[int, str]:
    for family, snapshot in snapshots.items():
        snapshot.routes[table] = run_ip(family, "route", "show", "table", str(table))
    return {family: snapshot.routes[table] for family, snapshot in snapshots.items()}


def read_owned(path: Path) -> list[Resource]:
    if not path.exists():
        return []
    found: list[Resource] = []
    seen = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        fields = raw.split("|")
        if len(fields) < 4:
            continue
        try:
            item = Resource(int(fields[1]), int(fields[2]), int(fields[3]))
        except ValueError:
            continue
        key = (item.mark, item.table, item.priority)
        if key not in seen:
            seen.add(key)
            found.append(item)
    return found


def mark_conflict(rules: list[dict], mark: int) -> bool:
    for rule in rules:
        if rule["mark"] is not None and (mark & rule["mask"]) == (rule["mark"] & rule["mask"]):
            return True
    return False


def owned_tuple_is_present(rules: list[dict], resource: Resource) -> bool:
    matching = [
        rule for rule in rules
        if rule["priority"] == resource.priority
        or (rule["mark"] is not None and (resource.mark & rule["mask"]) == (rule["mark"] & rule["mask"]))
    ]
    return all(
        rule["priority"] == resource.priority
        and rule["mark"] == resource.mark
        and rule["mask"] == 0xFFFFFFFF
        and rule["lookup"] == resource.table
        for rule in matching
    )


def is_available(
    resource: Resource, snapshots: dict[int, Snapshot], aliases: dict[int, str],
    owned: set[tuple[int, int, int]],
) -> bool:
    key = (resource.mark, resource.table, resource.priority)
    for family, snapshot in snapshots.items():
        if key in owned:
            if not owned_tuple_is_present(snapshot.rules, resource):
                # A previously owned tuple may have no rule during first apply/repair.
                if any(rule["priority"] == resource.priority or
                       (rule["mark"] is not None and
                        (resource.mark & rule["mask"]) == (rule["mark"] & rule["mask"]))
                       for rule in snapshot.rules):
                    return False
            routes = load_routes({family: snapshot}, resource.table)[family]
            if routes and "proto 99" not in routes:
                return False
            continue
        if any(rule["priority"] == resource.priority for rule in snapshot.rules):
            return False
        if mark_conflict(snapshot.rules, resource.mark):
            return False
        if any(rule["lookup"] == resource.table for rule in snapshot.rules):
            return False
        if resource.table in aliases:
            return False
        routes = load_routes({family: snapshot}, resource.table)[family]
        if routes:
            return False
    return True


def allocate(count: int, families: list[int], owned_path: Path, rt_tables_path: Path) -> list[Resource]:
    aliases = parse_rt_tables(rt_tables_path)
    snapshots = read_snapshots(families, aliases)
    old = read_owned(owned_path)
    old_keys = {(item.mark, item.table, item.priority) for item in old}
    result: list[Resource] = []

    for candidate in old:
        if len(result) == count:
            break
        if is_available(candidate, snapshots, aliases, old_keys):
            result.append(candidate)

    mark = MARK_MIN
    table = TABLE_MIN
    priority = PRIORITY_MIN
    while len(result) < count:
        if mark > MARK_MAX or table > TABLE_MAX or priority > PRIORITY_MAX:
            raise AllocationError("network resource pool exhausted; no resources were changed")
        candidate = Resource(mark, table, priority)
        mark += 1
        table += 1
        priority += 1
        if candidate in result:
            continue
        if is_available(candidate, snapshots, aliases, old_keys):
            result.append(candidate)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--families", default="4,6")
    parser.add_argument("--owned-file", type=Path, required=True)
    parser.add_argument("--rt-tables-file", type=Path, default=Path("/etc/iproute2/rt_tables"))
    args = parser.parse_args()
    try:
        families = [int(value) for value in args.families.split(",") if value]
        if not 1 <= args.count <= 101 or not families or any(f not in (4, 6) for f in families):
            raise AllocationError("count must be 1..101 and families must contain IPv4 and/or IPv6")
        resources = allocate(args.count, families, args.owned_file, args.rt_tables_file)
    except (OSError, ValueError, AllocationError) as exc:
        print(f"sing-box proxy resource allocation failed: {exc}", file=sys.stderr)
        return 2
    json.dump({"resources": [asdict(item) for item in resources]}, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
