#!/usr/bin/env python3
"""Print the licence texts of every library built into PortHound for one target."""

import json
import pathlib
import subprocess
import sys

target = sys.argv[1]
meta = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target]
    )
)
used = {n["id"] for n in meta["resolve"]["nodes"]}
missing = []
for p in sorted(meta["packages"], key=lambda p: (p["name"], p["version"])):
    if p["id"] not in used or p["source"] is None:
        continue
    root = pathlib.Path(p["manifest_path"]).parent
    files = sorted(
        f
        for f in root.iterdir()
        if f.is_file() and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE"))
    )
    print("=" * 80)
    print(f"{p['name']} {p['version']}")
    print(f"Licence: {p['license'] or 'see text'}")
    print(f"Source:  {p['repository'] or 'https://crates.io/crates/' + p['name']}")
    if p["authors"]:
        print("Authors: " + ", ".join(p["authors"]))
    if not files:
        missing.append(p["name"])
    for f in files:
        print("-" * 80)
        print(f.read_text(errors="replace").strip())
    print()

print(f"no licence file in the package: {', '.join(missing) or 'none'}", file=sys.stderr)
