#!/usr/bin/env python3
import importlib.util
import os
import tempfile
from pathlib import Path
from unittest.mock import patch
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("allocator", ROOT / "scripts/singbox-H-resource-allocator.py")
ALLOCATOR = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = ALLOCATOR
SPEC.loader.exec_module(ALLOCATOR)


def proc(stdout="", stderr="", code=0):
    return subprocess.CompletedProcess([], code, stdout, stderr)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    aliases_file = root / "rt_tables"
    aliases_file.write_text("255 local\n254 main\n253 default\n59000 reserved_proxy\n")
    owned = root / "owned.tsv"
    owned.write_text("")
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        family = int(args[1][1:])
        tail = args[2:]
        if tail == ["rule", "show"]:
            return proc("100: from all fwmark 0x5a0000 lookup main\n19000: from all lookup 100\n")
        if tail[:3] == ["route", "show", "table"]:
            table = int(tail[3])
            if table == 59001:
                return proc(stderr="Error: ipv4: FIB table does not exist.", code=1)
            return proc()
        raise AssertionError(args)

    with patch.object(ALLOCATOR.subprocess, "run", side_effect=fake_run):
        got = ALLOCATOR.allocate(2, [4, 6], owned, aliases_file)
    assert got[0] == ALLOCATOR.Resource(5898241, 59001, 19001), got
    assert got[1] == ALLOCATOR.Resource(5898242, 59002, 19002), got

    # A broad masked mark rule blocks every candidate in its matching range.
    rules = ALLOCATOR.parse_rules("100: from all fwmark 0x590000/0xffff00 lookup 100", {})
    assert ALLOCATOR.mark_conflict(rules, 5898240)

    # A named alias referenced by an unrelated rule is resolved to its numeric table.
    aliases = ALLOCATOR.parse_rt_tables(aliases_file)
    rules = ALLOCATOR.parse_rules("100: from all lookup reserved_proxy", aliases)
    assert rules[0]["lookup"] == 59000

    # Inspection errors must fail closed rather than silently allocate.
    def fail_run(args, **kwargs):
        if args[2:] == ["rule", "show"]:
            return proc(stderr="permission denied", code=2)
        return proc()
    with patch.object(ALLOCATOR.subprocess, "run", side_effect=fail_run):
        try:
            ALLOCATOR.allocate(1, [4], owned, aliases_file)
        except ALLOCATOR.AllocationError:
            pass
        else:
            raise AssertionError("inspection failure did not fail closed")

print("Proxy resource allocator tests passed")
