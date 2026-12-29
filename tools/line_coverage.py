# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

"""Measure Thorcon's executable lines using kcov's production and test maps."""

import json
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def collect(binary, *args):
    # Separate directories prevent stale hits and collisions between test binaries.
    with tempfile.TemporaryDirectory() as temp:
        subprocess.run(
            ["kcov", "--clean", "--skip-solibs", f"--include-path={SRC}",
             temp, binary, *args],
            cwd=ROOT, check=True,
        )
        xml = ET.parse(Path(temp) / Path(binary).name / "cov.xml")
        base = Path(xml.findtext("sources/source"))
        lines = {}
        for cls in xml.iter("class"):
            path = (base / cls.attrib["filename"]).resolve()
            if not path.is_relative_to(SRC) or path.suffix != ".zig":
                continue
            hits = lines.setdefault(path.relative_to(ROOT).as_posix(), {})
            for line in cls.findall("lines/line"):
                number = int(line.attrib["number"])
                hits[number] = max(hits.get(number, 0), int(line.attrib["hits"]))
        if not any(lines.values()):
            raise RuntimeError(f"No Thorcon line data for {binary}")
        return lines


def merge(production, tests):
    # Zig omits unreferenced functions. Keep the production map intact, including
    # zero-hit lines, and discard test bodies and helpers absent from that map.
    for path, lines in tests.items():
        target = production.get(path, {})
        for number, hits in lines.items():
            if number in target:
                target[number] += hits


def report(files, output):
    covered = sum(n > 0 for lines in files.values() for n in lines.values())
    total = sum(map(len, files.values()))
    rate = covered / total
    summary = {"line-rate": f"{rate:.8f}", "lines-covered": str(covered),
               "lines-valid": str(total)}
    xml = ET.Element("coverage", summary, timestamp=str(int(time.time())), version="1")
    ET.SubElement(ET.SubElement(xml, "sources"), "source").text = "."
    package = ET.SubElement(ET.SubElement(xml, "packages"), "package", summary, name="thorcon")
    classes = ET.SubElement(package, "classes")
    page = [
        '<!doctype html><meta charset="UTF-8"><title>Thorcon line coverage</title>',
        '<style>body{font:16px system-ui;margin:3em}summary{cursor:pointer;padding:.4em}'
        'pre{overflow:auto;line-height:1.5}.hit{background:#def7e5}.miss{background:#ffe0dd}'
        'span{display:block}</style>',
        f'<h1>Thorcon line coverage &mdash; {rate:.2%}</h1>',
        f'<p>{covered} of {total} executable lines covered by unit tests and thorcon --help.</p>',
        '<p>+ covered &nbsp; &minus; missed &nbsp; blank excluded</p>',
    ]
    rows = []
    for path, hits in sorted(files.items()):
        count = sum(n > 0 for n in hits.values())
        fraction = count / len(hits)
        rows.append(dict(file=path, covered_lines=count, total_lines=len(hits),
                         percent_covered=f"{100 * fraction:.2f}"))
        cls = ET.SubElement(classes, "class", name=path, filename=path,
                            attrib={"line-rate": f"{fraction:.8f}"})
        ET.SubElement(cls, "methods")
        lines = ET.SubElement(cls, "lines")
        for number, value in sorted(hits.items()):
            ET.SubElement(lines, "line", number=str(number), hits=str(value))
        page.append(f'<details><summary>{escape(path)} &mdash; {count}/{len(hits)} '
                    f'({fraction:.2%})</summary><pre>')
        for n, text in enumerate((ROOT / path).read_text().splitlines(), 1):
            style, marker = ("", " ") if n not in hits else (
                ("hit", "+") if hits[n] else ("miss", "−"))
            page.append(f'<span class="{style}">{n:5} {marker}  {escape(text)}</span>')
        page.append('</pre></details>')

    dest = output / "test"
    # Older kcov builds created a test symlink to a binary-specific directory.
    if dest.is_symlink() and dest.resolve().parent == output.resolve():
        dest.unlink()
    if dest.is_symlink():
        raise RuntimeError(f"Unexpected coverage output symlink: {dest}")
    dest.mkdir(parents=True, exist_ok=True)
    ET.indent(xml)
    ET.ElementTree(xml).write(dest / "cov.xml", encoding="utf-8", xml_declaration=True)
    data = dict(files=rows, covered_lines=covered, total_lines=total,
                percent_covered=f"{100 * rate:.2f}")
    (dest / "coverage.json").write_text(json.dumps(data, indent=2) + "\n")
    (output / "index.html").write_text("".join(page))
    print(f"Thorcon line coverage: {covered}/{total} ({rate:.2%})")


if __name__ == "__main__":
    exe, library_tests, cli_tests = sys.argv[1:]
    production = collect(exe, "--help")
    if "src/main.zig" not in production or not any(p.startswith("src/libcontainer/") for p in production):
        raise RuntimeError("Incomplete Thorcon executable coverage map")
    for test in (library_tests, cli_tests):
        merge(production, collect(test))
    report(production, ROOT / ".coverage")
