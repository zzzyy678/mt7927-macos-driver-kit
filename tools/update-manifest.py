#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Regenerate MANIFEST.sha256 from Git-visible files that exist on disk."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MANIFEST_NAME = "MANIFEST.sha256"


def main() -> None:
    raw_paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT,
    )
    paths = []
    for raw_path in raw_paths.split(b"\0"):
        if not raw_path:
            continue
        path = raw_path.decode()
        absolute_path = ROOT / path
        if path != MANIFEST_NAME and absolute_path.is_file():
            paths.append(path)

    manifest = ROOT / MANIFEST_NAME
    with manifest.open("w", encoding="utf-8", newline="\n") as output:
        for path in sorted(paths):
            with (ROOT / path).open("rb") as source:
                digest = hashlib.sha256(source.read()).hexdigest()
            output.write(f"{digest}  {path}\n")

    print(f"Wrote {MANIFEST_NAME} with {len(paths)} entries")


if __name__ == "__main__":
    main()
