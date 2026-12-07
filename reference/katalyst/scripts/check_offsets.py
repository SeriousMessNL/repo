#!/usr/bin/env python3
"""Sanity-check the generated offset headers.

A dump that silently loses an entry, or a value that was never a code address
(0, or far outside the module image), breaks the scheduler hook in a way that
looks like a hang: every offset read returns garbage and GetJobByTypeName just
returns 0. This catches that before the DLL is injected.

The header is generated (see docs/EXECUTOR.md) and carries two branches, so
both are checked independently:

  * `client_offsets_a6be.inc` - the verbatim a6be dump. Must stay complete and
    in range; it is what `/p:KatalystTargetA6be=1` compiles.
  * the 4ea8 branch in `client_offsets.hpp` - only the re-derived Luau entries
    are non-zero. Engine globals are emitted as 0 on purpose (fail closed) and
    are counted, not failed.

Run: python scripts/check_offsets.py
"""
from __future__ import annotations

import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
HEADER = ROOT / "Module" / "RBX" / "client_offsets.hpp"
A6BE_INC = ROOT / "Module" / "RBX" / "client_offsets_a6be.inc"

# The Roblox player module is well under 2 GB; addresses above this are not
# RVA of anything in it, which means a bad paste.
MAX_RVA = 0x80000000
MIN_RVA = 0x1000
# A dump that parses fewer than this many addresses is a broken dump, not a
# short one: the a6be file has had 100+ for the whole life of the project.
MIN_A6BE_ENTRIES = 50
# The 4ea8 header currently re-derives this many Luau pointers.
MIN_4EA8_ENTRIES = 14

REBASE_RE = re.compile(r"\b(\w+)\s*=\s*REBASE\(0x([0-9A-Fa-f]+)\)", re.MULTILINE)
ZERO_RE = re.compile(r"//\s*UNRESOLVED for \w+.*\n\s*const uintptr_t\s+(\w+)\s*=\s*0;", re.MULTILINE)


def collect(text: str) -> list[tuple[str, int]]:
    return [(name, int(value, 16)) for name, value in REBASE_RE.findall(text)]


def check_values(entries: list[tuple[str, int]], label: str,
                 problems: list[str]) -> None:
    seen: dict[str, int] = {}
    for name, value in entries:
        if name in seen:
            problems.append(f"{label}: {name} declared twice")
        seen[name] = value
        if value < MIN_RVA:
            problems.append(f"{label}: {name} = 0x{value:X} is below the module base range")
        elif value > MAX_RVA:
            problems.append(f"{label}: {name} = 0x{value:X} is beyond the module range")


def main() -> int:
    if not HEADER.is_file():
        print(f"missing {HEADER}")
        return 2

    text = HEADER.read_text(encoding="utf-8")
    problems: list[str] = []

    if A6BE_INC.is_file():
        a6be = collect(A6BE_INC.read_text(encoding="utf-8"))
        if len(a6be) < MIN_A6BE_ENTRIES:
            problems.append(
                f"client_offsets_a6be.inc: parsed only {len(a6be)} REBASE entries, "
                f"expected at least {MIN_A6BE_ENTRIES}")
        check_values(a6be, "a6be", problems)
        print(f"a6be: {len(a6be)} offsets")
    else:
        problems.append("missing client_offsets_a6be.inc")

    entries = collect(text)
    unresolved = ZERO_RE.findall(text)
    check_values(entries, "4ea8", problems)
    if len(entries) < MIN_4EA8_ENTRIES:
        problems.append(
            f"4ea8: parsed only {len(entries)} REBASE entries, expected at least "
            f"{MIN_4EA8_ENTRIES}")

    print(f"4ea8: {len(entries)} verified, {len(unresolved)} unresolved (fail closed)")

    for problem in problems:
        print(problem)
    print(f"checked {len(entries)} 4ea8 offsets, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
