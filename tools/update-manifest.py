#!/usr/bin/env python3
# SPDX-License-Identifier: ISC
"""Write or check the complete source manifest in a Git checkout."""

from __future__ import annotations

import argparse
import hashlib
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
MANIFEST_NAME = "MANIFEST.sha256"


def render_manifest() -> str:
    raw_paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT,
    )
    paths = set()
    for raw_path in raw_paths.split(b"\0"):
        path = raw_path.decode()
        if path and path != MANIFEST_NAME and (ROOT / path).is_file():
            paths.add(path)
    return "".join(
        f"{hashlib.sha256((ROOT / path).read_bytes()).hexdigest()}  {path}\n"
        for path in sorted(paths)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify coverage and hashes without writing")
    args = parser.parse_args()
    manifest = ROOT / MANIFEST_NAME
    expected = render_manifest()
    if args.check:
        if not manifest.is_file() or manifest.read_text(encoding="utf-8") != expected:
            parser.exit(1, f"{MANIFEST_NAME} differs from the source tree. Run make manifest and review the diff.\n")
        print("Source manifest covers the complete checkout")
        return

    manifest.write_text(expected, encoding="utf-8")
    print(f"Wrote {MANIFEST_NAME} with {len(expected.splitlines())} entries")


if __name__ == "__main__":
    main()
