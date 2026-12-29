# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Check Thorcon's first-party SPDX headers without modifying files."""

import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SLASH = {".zig", ".zon", ".h"}
HASH = {".py", ".sh", ".yml", ".yaml"}
SIDECAR = {".json", ".png", ".svg", ".drawio"}


def header(path):
    if path.suffix in SIDECAR:
        return Path(f"{path}.license"), ""
    if path.suffix in SLASH:
        return path, "// "
    if path.suffix in HASH or path.name in {"Makefile", ".gitignore", ".gitmodules"}:
        return path, "# "
    if path.suffix == ".md":
        return path, ""
    return None


def check(path, prefix):
    with path.open(encoding="utf-8") as source:
        line = source.readline().rstrip()
        if line.startswith("#!"):
            line = source.readline().rstrip()
        if path.suffix == ".md":
            # GitHub issue templates must begin with YAML front matter.
            if line == "---":
                for line in source:
                    if line.rstrip() == "---":
                        break
                line = next((row.rstrip() for row in source if row.strip()), "")
            if line != "<!--":
                return "expected an SPDX header in an HTML comment"
            line = source.readline().rstrip()

        copyright_tag = prefix + "SPDX-FileCopyrightText:"
        if not line.startswith(copyright_tag) or not line[len(copyright_tag):].strip():
            return "missing SPDX-FileCopyrightText"

        if source.readline().rstrip() != prefix + "SPDX-License-Identifier: MIT":
            return "expected SPDX-License-Identifier: MIT"
        if path.suffix == ".md" and source.readline().rstrip() != "-->":
            return "expected closing HTML comment"


def main():
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT
    )
    checked = failures = 0
    for name in files.split(b"\0"):
        if not name:
            continue
        path = ROOT / os.fsdecode(name)
        spec = header(path)
        if spec is None or path.is_symlink() or not path.exists():
            continue
        target, prefix = spec
        checked += 1
        try:
            problem = check(target, prefix)
        except (OSError, UnicodeError) as exc:
            problem = str(exc)
        if problem:
            print(f"{target.relative_to(ROOT)}: {problem}", file=sys.stderr)
            failures += 1

    print(f"SPDX checked {checked} files, {failures} failed")
    return int(failures != 0 or checked == 0)


if __name__ == "__main__":
    sys.exit(main())
