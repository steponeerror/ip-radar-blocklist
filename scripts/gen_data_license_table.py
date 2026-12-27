#!/usr/bin/env python3
"""Regenerate the per-source license table in DATA-LICENSE.md.

The table between the BEGIN/END markers is machine-generated from the
engine's own declarations (`backend/ipdb/_sources/*.py` class bodies
plus `backend/ipdb/sources.d/*.yaml` frontmatter: `data_license` plus
the `attribution` url / required credit text). Sources whose engine
declaration moved from a `.py` module to a yaml file (main repo 12-24
#1907/#1922) stay in the table. This
script is the only hand on that table — review blk-17 P1: a table that
claims "generated, not hand-maintained" must have a generator.

Usage:
    python3 scripts/gen_data_license_table.py [--check] [ENGINE_BACKEND]

ENGINE_BACKEND defaults to $IP_RADAR_ENGINE_BACKEND, then to
../../pi-ip-lookup-tool/backend relative to this repository (the usual
layout on the maintainer's machine). With --check, regenerate and
compare: exit 1 (red) without writing if the checked-in file differs —
that is the mode the CI workflow runs against the engine's master.

Text scanning, not import: same two declaration regexes as
tests/test_license_files.py (four-space class-body indentation, one
`name` / one `data_license` per file), so the generator and the test can
never disagree about what the engine declares.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_LICENSE_MD = REPO_ROOT / "DATA-LICENSE.md"

BEGIN_MARK = ("<!-- BEGIN GENERATED LICENSE TABLE"
              " (scripts/gen_data_license_table.py; do not edit by hand) -->")
END_MARK = "<!-- END GENERATED LICENSE TABLE -->"

TABLE_HEADER = (
    "| Source | Declared data license | Where to read the terms / required credit |\n"
    "|---|---|---|\n")

# 与 tests/test_license_files.py 同一口径(文本扫描,不 import)
NAME_RE = re.compile(r'^    name = "([^"]+)"', re.M)
DL_RE = re.compile(r'^    data_license = "([^"]+)"', re.M)
ATTR_RE = re.compile(r'^    attribution = \{(.*?)\}[ \t]*$', re.M | re.S)
URL_RE = re.compile(r'"url":\s*"([^"]+)"')
TEXT_RE = re.compile(r'"text":\s*"((?:[^"\\]|\\.)*)"')

# sources.d/*.yaml 声明(引擎 12-24 #1907/#1922 起部分源声明迁到
# 这里):顶层 `name:` / `data_license:` 标量,attribution 块内
# 两空格缩进的 `url:`。文本扫描,不 import yaml。
YAML_NAME_RE = re.compile(r'^name:\s*"?([^"\n#]+?)"?\s*(?:#.*)?$', re.M)
YAML_DL_RE = re.compile(r'^data_license:\s*"?([^"\n#]+?)"?\s*(?:#.*)?$', re.M)
YAML_URL_RE = re.compile(r'^  url:\s*(\S+)\s*$', re.M)


def scan_declarations(sources_dir: Path,
                      yaml_dir: Path | None = None) -> dict[str, dict]:
    """Scan the engine source modules → {source: {license, url, text}}.

    Only feeds that declare a license other than `unknown` get a row —
    absence of a declaration is not a grant (DATA-LICENSE.md wording).
    A file with several classes of the same source name keeps the first:
    source names are registry keys, duplicates are an engine bug.

    `yaml_dir` (`backend/ipdb/sources.d`) is scanned after the `.py`
    modules. A source name declared in both places must agree on every
    field (same declaration, migrated form) — merged; disagreeing
    values are an engine bug and abort with exit 1 (no silent pick).
    """
    decl: dict[str, dict] = {}
    for path in sorted(sources_dir.glob("*.py")):
        if path.name.startswith("_"):
            continue
        text = path.read_text(encoding="utf-8")
        nm = NAME_RE.search(text)
        dl = DL_RE.search(text)
        if not (nm and dl) or dl.group(1) == "unknown":
            continue
        entry: dict = {"license": dl.group(1), "url": "", "text": ""}
        attr = ATTR_RE.search(text)
        if attr:
            block = attr.group(1)
            mu = URL_RE.search(block)
            mt = TEXT_RE.search(block)
            if mu:
                entry["url"] = mu.group(1)
            if mt:
                entry["text"] = mt.group(1).replace('\\"', '"')
        decl.setdefault(nm.group(1), entry)
    if yaml_dir is not None and yaml_dir.is_dir():
        for path in sorted(yaml_dir.glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            nm = YAML_NAME_RE.search(text)
            dl = YAML_DL_RE.search(text)
            if not (nm and dl) or dl.group(1) == "unknown":
                continue
            entry = {"license": dl.group(1), "url": "", "text": ""}
            mu = YAML_URL_RE.search(text)
            if mu:
                entry["url"] = mu.group(1)
            prev = decl.get(nm.group(1))
            if prev is not None and prev != entry:
                raise SystemExit(
                    f"source {nm.group(1)!r} declared in both "
                    f"_sources and sources.d with different values: "
                    f"py={prev!r} yaml={entry!r} — fix the engine, "
                    f"then regenerate")
            decl.setdefault(nm.group(1), entry)
    return decl


def build_table(decl: dict[str, dict]) -> str:
    """Declarations → markdown table rows (sorted by source name)."""
    rows = [TABLE_HEADER]
    for name in sorted(decl):
        e = decl[name]
        cell = e["url"]
        if e["text"]:
            # credit text on its own line inside the cell; texts never
            # contain pipes or newlines (engine declaration convention)
            cell = f"{cell}<br>{e['text']}" if cell else e["text"]
        rows.append(f"| {name} | `{e['license']}` | {cell} |\n")
    return "".join(rows)


def regenerate(file_text: str, table: str) -> str:
    """Splice the table between the BEGIN/END markers of DATA-LICENSE.md."""
    begin = file_text.find(BEGIN_MARK)
    end = file_text.find(END_MARK)
    if begin == -1 or end == -1 or end < begin:
        raise SystemExit(
            f"markers not found in {DATA_LICENSE_MD}: need both\n"
            f"  {BEGIN_MARK!r}\n  {END_MARK!r}")
    return file_text[:begin + len(BEGIN_MARK)] + "\n" + table \
        + file_text[end:]


def default_backend() -> Path | None:
    env = os.environ.get("IP_RADAR_ENGINE_BACKEND")
    if env:
        return Path(env)
    # 工作树(.worktrees/<name>)与主检出层级不同,两处都试
    for guess in (REPO_ROOT.parent.parent / "pi-ip-lookup-tool" / "backend",
                  Path.home() / "dev" / "pi-ip-lookup-tool" / "backend"):
        if guess.is_dir():
            return guess
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("backend", nargs="?", default=None,
                    help="engine backend dir (default: $IP_RADAR_ENGINE_BACKEND"
                         " or ../../pi-ip-lookup-tool/backend)")
    ap.add_argument("--check", action="store_true",
                    help="compare instead of writing; exit 1 on difference")
    args = ap.parse_args()

    backend = Path(args.backend) if args.backend else default_backend()
    if backend is None or not backend.is_dir():
        print(f"engine backend not found ({args.backend or 'no default'});"
              " set IP_RADAR_ENGINE_BACKEND", file=sys.stderr)
        return 2
    decl = scan_declarations(backend / "ipdb" / "_sources",
                             backend / "ipdb" / "sources.d")
    if not decl:
        print("no declarations scanned — regex vs engine format drift?",
              file=sys.stderr)
        return 2

    file_text = DATA_LICENSE_MD.read_text(encoding="utf-8")
    new_text = regenerate(file_text, build_table(decl))
    if new_text == file_text:
        print("DATA-LICENSE.md table is up to date")
        return 0
    if args.check:
        print("DATA-LICENSE.md is stale vs the engine declarations;"
              " run scripts/gen_data_license_table.py to regenerate",
              file=sys.stderr)
        return 1
    DATA_LICENSE_MD.write_text(new_text, encoding="utf-8")
    print(f"DATA-LICENSE.md table regenerated ({len(decl)} sources)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
