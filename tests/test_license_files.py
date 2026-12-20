"""#1621 许可落地自检(所有者 2026-12-20 裁「按推荐」= 事实包方案 A):

- LICENSE = MIT(代码);
- 数据不发统一许可,逐源条款在 DATA-LICENSE.md,免责声明在位;
- 逐源表 = 机械生成(scripts/gen_data_license_table.py):
  用夹具快照(tests/fixtures/engine_declarations.json)重新生成一次,
  与仓里文件逐字节比对 —— 不需要引擎检出也能跑(评审 blk-17 P1:写
  了「机械生成」就必须有生成脚本,且重复表不能再溜进来);
- 每个源名只出现一次、表头只出现一次(重复键曾被 _table_rows 的字典
  吞掉,评审 blk-17 P1);
- 源↔许可映射与引擎声明一致:设 IP_RADAR_ENGINE_BACKEND 指向引擎
  backend 后,逐行对拍引擎声明(文本扫描,不 import)。没设就跳过
  ——写死的个人路径评审点名删掉;日常防线是上面的逐字节比对 +
  导出仓 CI 对引擎 master 的 --check(见 .github/workflows/)。

导出文件头的源+许可清单由 emit_tiers 的 csv `Source:` 行承载
(tests/test_emit_tiers.py 已钉行序与许可格),本文件不重复。
"""
import importlib.util
import json
import os
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LICENSE = REPO_ROOT / "LICENSE"
DATA_LICENSE_MD = REPO_ROOT / "DATA-LICENSE.md"
FIXTURE = Path(__file__).resolve().parent / "fixtures" / "engine_declarations.json"

ENGINE_BACKEND = Path(os.environ["IP_RADAR_ENGINE_BACKEND"]) \
    if os.environ.get("IP_RADAR_ENGINE_BACKEND") else None
SOURCES_DIR = ENGINE_BACKEND / "ipdb" / "_sources" if ENGINE_BACKEND else None

_ROW_RE = re.compile(r"^\| (\S[^|]*?) \| `([^`]+)` \|.*$", re.M)
_NAME_RE = re.compile(r'^    name = "([^"]+)"', re.M)
_DL_RE = re.compile(r'^    data_license = "([^"]+)"', re.M)


def _gen_module():
    """加载 scripts/gen_data_license_table.py(scripts/ 不是包)。"""
    spec = importlib.util.spec_from_file_location(
        "gen_data_license_table",
        REPO_ROOT / "scripts" / "gen_data_license_table.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


def test_table_rows_unique_and_header_once():
    """评审 blk-17 P1:重复的表曾被字典合并吞掉 —— 源名只准出现一次,
    表头只准出现一次。"""
    text = DATA_LICENSE_MD.read_text(encoding="utf-8")
    rows = _ROW_RE.findall(text)
    names = [n.strip() for n, _ in rows]
    dupes = sorted({n for n in names if names.count(n) > 1})
    assert not dupes, f"DATA-LICENSE.md 逐源表有重复行: {dupes}"
    assert text.count("| Source | Declared data license |") == 1


def test_regen_from_fixture_snapshot_is_byte_identical():
    """机械生成自检:用夹具快照重新生成一次,与仓里 DATA-LICENSE.md
    逐字节相同。夹具 = 2026-12-20 引擎声明快照;引擎声明变了这条会红,
    属预期 —— 重新生成表 + 更新快照(见 CI workflow 注释)。"""
    gen = _gen_module()
    decl = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert decl, "夹具快照空了 —— 扫描口径或快照文件坏了"
    expected = gen.regenerate(
        DATA_LICENSE_MD.read_text(encoding="utf-8"), gen.build_table(decl))
    assert expected == DATA_LICENSE_MD.read_text(encoding="utf-8"), \
        "DATA-LICENSE.md 与生成器输出不一致(手改了表?快照过期了?)" \
        " —— 跑 scripts/gen_data_license_table.py 重新生成"


def _engine_declarations() -> dict[str, str]:
    """文本扫描引擎源模块的类级声明:name / data_license(非 unknown)。

    与 scripts/gen_data_license_table.scan_declarations 同一口径
    (类体四空格缩进);一个文件里多个类同源名时取首个 —— 源名即
    注册表键,重复即引擎自身的 bug。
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
    """对拍引擎当前声明(需 IP_RADAR_ENGINE_BACKEND;没设跳过,
    日常防线是上面的逐字节比对 + CI 的 --check)。"""
    if SOURCES_DIR is None:
        import pytest
        pytest.skip("IP_RADAR_ENGINE_BACKEND not set — engine mapping"
                    " check runs in CI against the engine's master")
    if not SOURCES_DIR.is_dir():
        import pytest
        pytest.skip(f"engine backend not found: {ENGINE_BACKEND}")
    decl = _engine_declarations()
    assert decl, "引擎源目录在,却没扫到任何声明 —— 扫描口径失效"
    table = dict(_ROW_RE.findall(DATA_LICENSE_MD.read_text(
        encoding="utf-8")))
    table = {n.strip(): lic for n, lic in table.items()}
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
    text = DATA_LICENSE_MD.read_text(encoding="utf-8")
    table = {n.strip(): lic
             for n, lic in _ROW_RE.findall(text)}
    for name in ("turris_greylist", "dshield", "drb_ra", "dataplane",
                 "stopforumspam", "binarydefense", "threatfox", "urlhaus"):
        assert name in table, f"{name} 受限源不在逐源表里"
        assert table[name] != "unknown"
