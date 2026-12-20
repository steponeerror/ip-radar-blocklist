"""#1621 许可落地自检(所有者 2026-12-20 裁「按推荐」= 事实包方案 A):

- LICENSE = MIT(代码);
- 数据不发统一许可,逐源条款在 DATA-LICENSE.md,免责声明在位;
- 源↔许可映射与引擎声明一致:DATA-LICENSE.md 的表逐行对拍
  引擎 backend/ipdb/_sources/*.py 的 `data_license` 声明(文本扫描,
  不 import —— 与主仓 #1520 合入后的声明格式对齐),不自造对应关系。

导出文件头的源+许可清单由 emit_tiers 的 csv `Source:` 行承载
(tests/test_emit_tiers.py 已钉行序与许可格),本文件不重复。
"""
import os
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LICENSE = REPO_ROOT / "LICENSE"
DATA_LICENSE_MD = REPO_ROOT / "DATA-LICENSE.md"

ENGINE_BACKEND = Path(os.environ.get(
    "IP_RADAR_ENGINE_BACKEND", "/home/huxiao/dev/pi-ip-lookup-tool/backend"))
SOURCES_DIR = ENGINE_BACKEND / "ipdb" / "_sources"

_ROW_RE = re.compile(r"^\| (\S[^|]*?) \| `([^`]+)` \|$", re.M)
_NAME_RE = re.compile(r'^    name = "([^"]+)"', re.M)
_DL_RE = re.compile(r'^    data_license = "([^"]+)"', re.M)


def test_license_is_mit_for_code():
    text = LICENSE.read_text(encoding="utf-8")
    assert text.startswith("MIT License")
    assert "Copyright (c) 2026 steponeerror" in text
    assert "Permission is hereby granted, free of charge" in text
    # 范围注记:MIT 只盖代码,不盖数据(指向 DATA-LICENSE.md)
    assert "DATA-LICENSE.md" in text


def test_data_license_file_states_no_unified_license_and_disclaimer():
    text = DATA_LICENSE_MD.read_text(encoding="utf-8")
    assert "does not grant a unified license" in text
    assert "AS IS" in text and "WITHOUT WARRANTY OF ANY KIND" in text
    # 逐源表在位,且口径指向引擎声明(不自造)
    assert "| Source | Declared data license |" in text
    assert "`data_license`" in text


def _table_rows() -> dict[str, str]:
    text = DATA_LICENSE_MD.read_text(encoding="utf-8")
    return {name.strip(): lic for name, lic in _ROW_RE.findall(text)}


def _engine_declarations() -> dict[str, str]:
    """文本扫描引擎源模块的类级声明:name / data_license(非 unknown)。

    与主仓 #1520 后的声明格式对齐(类体四空格缩进);一个文件里多个
    类同源名时取首个 —— 源名即注册表键,重复即引擎自身的 bug。
    """
    decl: dict[str, str] = {}
    for path in sorted(SOURCES_DIR.glob("*.py")):
        if path.name.startswith("_"):
            continue
        text = path.read_text(encoding="utf-8")
        nm = _NAME_RE.search(text)
        dl = _DL_RE.search(text)
        if nm and dl and dl.group(1) != "unknown":
            decl.setdefault(nm.group(1), dl.group(1))
    return decl


def test_table_rows_match_engine_declarations():
    if not SOURCES_DIR.is_dir():
        import pytest
        pytest.skip(f"engine backend not found: {ENGINE_BACKEND}")
    decl = _engine_declarations()
    assert decl, "引擎源目录在,却没扫到任何声明 —— 扫描口径失效"
    table = _table_rows()
    assert table, "DATA-LICENSE.md 没有逐源表行"
    # 表里每一行都与引擎声明一致(源↔许可不漂移)
    for name, lic in table.items():
        assert decl.get(name) == lic, \
            f"{name}: DATA-LICENSE.md 写 {lic!r}, 引擎声明 {decl.get(name)!r}"
    # 引擎里已声明的源不得缺席(许可对应以主仓声明为准,逐源列全)
    missing = sorted(set(decl) - set(table))
    assert not missing, f"DATA-LICENSE.md 缺引擎已声明源: {missing}"


def test_restricted_sources_are_flagged_in_the_table():
    """受限源(share-alike / NC)必须在表里,行值与引擎声明一致。"""
    if not SOURCES_DIR.is_dir():
        import pytest
        pytest.skip(f"engine backend not found: {ENGINE_BACKEND}")
    decl = _engine_declarations()
    table = _table_rows()
    for name in ("turris_greylist", "dshield", "drb_ra", "dataplane",
                 "stopforumspam", "binarydefense", "threatfox", "urlhaus"):
        assert decl.get(name) != "unknown", f"{name} 引擎声明丢了"
        assert table.get(name) == decl[name], f"{name} 表行与声明不一致"
