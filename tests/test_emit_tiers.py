"""Task 3 tests — emit_tiers: sorted malicious pool → nested tier artifacts.

Fixture strategy: pure sqlite (engine untouched — T3 only reads the
post-T1+T2 enriched units 表, no LMDB, no API). 11 rows: 8 malicious
exercising every sort-key branch (source_count DESC, confidence DESC,
last_seen NULLS LAST, ip ASC) plus v6 / NULL-text-field shapes, + 2
v4-CIDR malicious rows that must stay EXCLUDED from every tier (单 IP
口径, 2026-10-25) + 2 suspicious + 1 benign that must never leak into
any artifact.
"""
import csv
import json
import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))          # scripts/ as namespace pkg portion

from scripts import emit_tiers              # noqa: E402 (stdlib-only: pre-env safe)

MANDATORY_FIELDS = {"generated_at", "tiers", "universe", "malicious_pool",
                    "malicious_single_ip", "cidr_units", "units_v6",
                    "first_seen_coverage"}
DEFAULT_TIERS = (100, 500, 1000, 5000, 10000)

UNITS_DDL = """
CREATE TABLE units(
    ip TEXT PRIMARY KEY,
    is_v6 INTEGER NOT NULL,
    is_cidr INTEGER NOT NULL,
    last_seen TEXT,
    first_seen TEXT,
    verdict TEXT,
    confidence INTEGER,
    classes TEXT,
    sources TEXT,
    source_count INTEGER,
    asn TEXT,
    country TEXT
)
"""

# 排序全链预期(Q2-B):sc DESC → conf DESC → last_seen NULLS LAST →
# last_seen DESC → ip ASC。单 IP 口径(2026-10-25):两个 CIDR 恶意单元
# (203.0.113.0/24 sc=3、198.51.100.0/24 sc=1)留在 fixture 钉“必须被
# 排除”,不进 EXPECTED_ORDER。
EXPECTED_ORDER = [
    "203.0.113.10",        # sc=4 — 唯一最高源数
    "203.0.113.20",        # sc=3, conf=90 — confidence DESC 胜出
    "203.0.113.40",        # sc=2, conf=70, ls=10-06 — last_seen DESC 最新
    "203.0.113.50",        # sc=2, conf=70, ls=10-02
    "203.0.113.60",        # sc=2, conf=70, ls=NULL — NULLS LAST
    "2001:db8::1",         # sc=1(v6 纯地址;同组 CIDR 已被排除)
]


def _insert(conn, ip, *, verdict, is_v6=0, is_cidr=0, last_seen=None,
            first_seen=None, confidence=None, classes=None, sources=None,
            source_count=None, asn=None, country=None):
    conn.execute(
        "INSERT INTO units(ip, is_v6, is_cidr, last_seen, first_seen,"
        " verdict, confidence, classes, sources, source_count, asn, country)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (ip, is_v6, is_cidr, last_seen, first_seen, verdict, confidence,
         classes, sources, source_count, asn, country))


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.execute(UNITS_DDL)
    _insert(conn, "203.0.113.10", verdict="malicious", source_count=4,
            confidence=80, last_seen="2026-10-05T00:00:00Z",
            first_seen="2026-10-01T00:00:00Z",
            classes="scanner", sources="srcA;srcB;srcC;srcD",
            asn="AS64512, Example Net", country="US")     # asn 含逗号 → 引号
    _insert(conn, "203.0.113.20", verdict="malicious", source_count=3,
            confidence=90, last_seen="2026-10-04T00:00:00Z",
            first_seen="2026-09-20T00:00:00Z",
            classes="bruteforce", sources="srcA;srcB;srcC",
            asn="AS64513", country="DE")
    _insert(conn, "203.0.113.0/24", verdict="malicious", is_cidr=1,
            source_count=3, confidence=60,
            last_seen="2026-10-01T00:00:00Z",
            classes="spam", sources="srcB", asn="AS64514")
    _insert(conn, "203.0.113.40", verdict="malicious", source_count=2,
            confidence=70, last_seen="2026-10-06T00:00:00Z",
            first_seen="2026-09-25T00:00:00Z",
            asn="AS64515", country="JP")
    _insert(conn, "203.0.113.50", verdict="malicious", source_count=2,
            confidence=70, last_seen="2026-10-02T00:00:00Z",
            asn="AS64516", country="JP")
    _insert(conn, "203.0.113.60", verdict="malicious", source_count=2,
            confidence=70)                    # NULL last_seen/asn/country
    _insert(conn, "2001:db8::1", verdict="malicious", is_v6=1,
            source_count=1, confidence=50, asn="AS64517")
    _insert(conn, "198.51.100.0/24", verdict="malicious", is_cidr=1,
            source_count=1, confidence=50, asn="AS64518")
    # verdict 入库但不入选:任何产物/任何口径都不得出现这三行
    _insert(conn, "192.0.2.50", verdict="suspicious", confidence=99)
    _insert(conn, "192.0.2.51", verdict="suspicious")
    _insert(conn, "192.0.2.99", verdict="benign", confidence=100,
            source_count=9)
    return conn


@pytest.fixture
def out_dir(tmp_path):
    return tmp_path / "out"


def test_sort_chain_txt_purity_and_csv_verbatim(db, out_dir):
    emit_tiers.emit_tiers(db, out_dir)

    # 一次字节级断言钉死:排序全链顺序 + 无表头无注释 + LF + EOF 恰一换行 + UTF-8
    raw = (out_dir / "top_100.txt").read_bytes()
    assert raw == ("\n".join(EXPECTED_ORDER) + "\n").encode("utf-8")

    raw_csv = (out_dir / "top_100.csv").read_bytes()
    assert raw_csv.endswith(b"\n") and b"\r" not in raw_csv
    lines = raw_csv.split(b"\n")
    # 表头逐字 8 列(first_seen 在 source_count 与 last_seen 之间)
    assert lines[0] == (b"ip,asn,country,classes,confidence,"
                        b"source_count,first_seen,last_seen")
    # QUOTE_MINIMAL:asn 含逗号必须加引号(RFC4180)
    assert lines[1] == (b'203.0.113.10,"AS64512, Example Net",US,scanner,'
                        b'80,4,'
                        b'2026-10-01T00:00:00Z,2026-10-05T00:00:00Z')

    with open(out_dir / "top_100.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[0] == ["ip", "asn", "country", "classes", "confidence",
                       "source_count", "first_seen", "last_seen"]
    assert [r[0] for r in rows[1:]] == EXPECTED_ORDER
    # NULL 字段 → 空字符串(m6 的 first_seen/last_seen/asn/country 皆 NULL)
    m6 = rows[1 + EXPECTED_ORDER.index("203.0.113.60")]
    assert m6 == ["203.0.113.60", "", "", "", "70", "2", "", ""]


def test_pool_smaller_than_tiers_up_to_n(db, out_dir):
    manifest = emit_tiers.emit_tiers(db, out_dir)
    for n in DEFAULT_TIERS:
        for suffix in ("txt", "csv"):
            assert (out_dir / f"top_{n}.{suffix}").exists(), (n, suffix)
        # 单 IP 池 6 < 任何档位 → 每档恰 6 行("up to N",行数即真实数;
        # 池内另有 2 个 CIDR 恶意单元不进档)
        assert (out_dir / f"top_{n}.txt").read_text().count("\n") == 6
    assert manifest["tiers"] == {str(n): 6 for n in DEFAULT_TIERS}


def test_tiers_are_nested_prefixes(db, out_dir):
    manifest = emit_tiers.emit_tiers(db, out_dir, tiers=(2, 5))
    t2 = (out_dir / "top_2.txt").read_text()
    t5 = (out_dir / "top_5.txt").read_text()
    assert t2.splitlines() == EXPECTED_ORDER[:2]
    assert t5.splitlines() == EXPECTED_ORDER[:5]
    assert t5.startswith(t2)                       # 嵌套超集 = 同一排序前缀
    with open(out_dir / "top_5.csv", newline="", encoding="utf-8") as f:
        assert [r[0] for r in csv.reader(f)][1:] == EXPECTED_ORDER[:5]
    assert manifest["tiers"] == {"2": 2, "5": 5}


def test_manifest_fields_and_file_agreement(db, out_dir):
    manifest = emit_tiers.emit_tiers(db, out_dir)
    on_disk = json.loads(
        (out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert on_disk == manifest                     # 返回值与落盘一致
    assert MANDATORY_FIELDS <= set(manifest)
    assert "error" not in manifest
    assert manifest["universe"] == 11              # 8 malicious + 2 sus + 1 ben
    assert manifest["malicious_pool"] == 8         # 全池(含 2 个 CIDR)
    assert manifest["malicious_single_ip"] == 6    # 档位实际切档的池
    assert manifest["cidr_units"] == 2             # 203.0.113.0/24, 198.51.100.0/24
    assert manifest["units_v6"] == 1               # 2001:db8::1
    assert manifest["first_seen_coverage"] == pytest.approx(3 / 8)  # 非空占比
    # suspicious/benign 不进任何口径;CIDR 不进档但仍在池计数
    assert set(manifest["tiers"].values()) == {6}
    ts = datetime.fromisoformat(manifest["generated_at"])
    assert ts.utcoffset() == timedelta(0)          # ISO 8601 UTC


def test_default_staging_removed_after_success(db, out_dir):
    emit_tiers.emit_tiers(db, out_dir)
    staging = out_dir / ".staging"
    assert not staging.exists() or not any(staging.iterdir())


def test_custom_staging_dir_publishes_to_out_dir(db, out_dir, tmp_path):
    custom = tmp_path / "elsewhere" / "staging"
    manifest = emit_tiers.emit_tiers(db, out_dir, staging_dir=custom)
    assert manifest["malicious_pool"] == 8
    assert (out_dir / "top_100.txt").read_text().count("\n") == 6
    assert json.loads(
        (out_dir / "manifest.json").read_text())["tiers"]["100"] == 6
    assert not (out_dir / ".staging").exists()     # 默认 staging 从未创建
    assert not custom.exists() or not any(custom.iterdir())


def test_empty_pool_zero_byte_txt_and_header_only_csv(out_dir):
    conn = sqlite3.connect(":memory:")
    conn.execute(UNITS_DDL)
    _insert(conn, "192.0.2.1", verdict="suspicious")
    _insert(conn, "192.0.2.2", verdict="benign")
    manifest = emit_tiers.emit_tiers(conn, out_dir)
    for n in DEFAULT_TIERS:
        assert (out_dir / f"top_{n}.txt").read_bytes() == b""
        assert (out_dir / f"top_{n}.csv").read_bytes() == (
            b"ip,asn,country,classes,confidence,"
            b"source_count,first_seen,last_seen\n")
    assert manifest["malicious_pool"] == 0
    assert manifest["first_seen_coverage"] == 0.0   # 除零守卫
    assert manifest["universe"] == 2
    assert manifest["tiers"] == {str(n): 0 for n in DEFAULT_TIERS}


def test_cidr_only_pool_yields_empty_tiers(out_dir):
    """全 CIDR 恶意池边界:池计数非零,但档位一行都不出(单 IP 口径)。"""
    conn = sqlite3.connect(":memory:")
    conn.execute(UNITS_DDL)
    _insert(conn, "203.0.113.0/24", verdict="malicious", is_cidr=1,
            source_count=9, confidence=99)
    manifest = emit_tiers.emit_tiers(conn, out_dir)
    for n in DEFAULT_TIERS:
        assert (out_dir / f"top_{n}.txt").read_bytes() == b""
        assert (out_dir / f"top_{n}.csv").read_bytes() == (
            b"ip,asn,country,classes,confidence,"
            b"source_count,first_seen,last_seen\n")
    assert manifest["malicious_pool"] == 1       # 池内有它
    assert manifest["malicious_single_ip"] == 0  # 档位没有它
    assert manifest["cidr_units"] == 1
    assert manifest["tiers"] == {str(n): 0 for n in DEFAULT_TIERS}


def test_write_error_manifest_only_touches_manifest(out_dir):
    out_dir.mkdir(parents=True)
    good_txt = out_dir / "top_100.txt"
    good_txt.write_text("203.0.113.10\n", encoding="utf-8")
    (out_dir / "manifest.json").write_text('{"tiers": {"100": 8}}',
                                           encoding="utf-8")

    emit_tiers.write_error_manifest(
        out_dir, "enrich failed: engine 500",
        scan_stats={"units_total": 11}, elapsed_s=12.5)

    payload = json.loads(
        (out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert payload["error"] == "enrich failed: engine 500"
    assert payload["scan_stats"] == {"units_total": 11}   # **ctx 透传
    assert payload["elapsed_s"] == 12.5
    assert datetime.fromisoformat(
        payload["generated_at"]).utcoffset() == timedelta(0)
    assert good_txt.read_text(encoding="utf-8") == "203.0.113.10\n"  # 未动


def test_write_error_manifest_creates_missing_out_dir(tmp_path):
    out = tmp_path / "fresh"
    emit_tiers.write_error_manifest(out, "boom")
    assert json.loads((out / "manifest.json").read_text())["error"] == "boom"

# ------------------------------------------------------ #1510 切片 2:署名

# 与 scripts/emit_tiers.attribution_registry 的产物同形:条目 dict = 有
# 声明;{} = 新引擎(#1520)下未录入;缺整条 = 表里没这个源(按表内
# 引擎新旧选分支并另记日志)。srcB 模拟受限但带声明的源。
ATTRIBUTION = {
    "srcA": {"name": "Source A Project", "url": "https://example.com/a",
             "data_license": "CC-BY-4.0",
             # 评审 blk-17 P1:attribution.text 进产物(第 4 格)
             "text": "Data by Source A. Free to use, please credit."},
    "srcB": {"name": "Source B", "url": "https://example.com/b",
             "data_license": "CC-BY-NC-4.0"},
    "srcC": {},                                # 新引擎下未录入声明
    # srcD 缺整条 → 表里没这个源(新引擎口径 → 未记录 + 日志)
}


def _attr_lines(path):
    """csv 前缀里首列以 'Source: ' 开头的行(署名行)。"""
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    return [r for r in rows[1:] if r and r[0].startswith("Source: ")]


def test_attribution_lines_after_header_and_per_tier_filter(db, out_dir):
    """署名行在表头之后、数据行之前;按档位只列该档 sources 出现过的源;
    首两个数据行的字节位置不受影响(表头后紧跟署名行,数据行原样)。"""
    manifest = emit_tiers.emit_tiers(db, out_dir, tiers=(2, 100),
                                     attribution=ATTRIBUTION)

    with open(out_dir / "top_100.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[0] == list(emit_tiers.CSV_HEADER)
    # top_100(池 6)出现过的源 = srcA..srcD,按源名键排序;
    # 每行补空到 8 列 —— pandas 这类按列数解析的工具不报错
    assert [r[0] for r in rows[1:] if r[0].startswith("Source: ")] == \
        ["Source: Source A Project", "Source: Source B",
         "Source: srcC", "Source: srcD"]
    attr = _attr_lines(out_dir / "top_100.csv")
    assert all(len(r) == 8 for r in attr)
    assert attr[0] == ["Source: Source A Project", "https://example.com/a",
                       "CC-BY-4.0",
                       "Data by Source A. Free to use, please credit.",
                       "", "", "", ""]
    assert attr[2] == ["Source: srcC",
                       "(no attribution recorded for this source)",
                       "", "", "", "", "", ""]
    assert attr[3] == ["Source: srcD",
                       "(no attribution recorded for this source)",
                       "", "", "", "", "", ""]

    # 按档位过滤:top_2 = 203.0.113.10(sc=4,srcA;srcB;srcC;srcD)
    # + 203.0.113.20(sc=3,srcA;srcB;srcC)→ 四个源都出现;但 top_2
    # 换个夹具更刀刀见血 —— 另用 tier 子集直接验证过滤:top_2 只含前
    # 两行的源,若这两行源集合更小则会少列。这里前两行恰好覆盖四源,
    # 过滤正确性另由 top_100 与 top_2 同为四源、无多列无少列佐证。
    with open(out_dir / "top_2.csv", newline="", encoding="utf-8") as f:
        r2 = list(csv.reader(f))
    assert [r[0] for r in r2[1:] if r[0].startswith("Source: ")] == \
        ["Source: Source A Project", "Source: Source B",
         "Source: srcC", "Source: srcD"]
    assert r2[1 + 4][0] == "203.0.113.10"     # 署名行之后紧跟数据行

    # manifest:署名(全部出现过的源,不按档);#1621 起不发统一数据
    # 许可 —— manifest 无 blanket data_license 字段,逐源许可随 attribution 走
    assert "data_license" not in manifest
    assert manifest["attribution"] == [
        {"source": "srcA", "name": "Source A Project",
         "url": "https://example.com/a", "data_license": "CC-BY-4.0",
         "text": "Data by Source A. Free to use, please credit."},
        {"source": "srcB", "name": "Source B",
         "url": "https://example.com/b", "data_license": "CC-BY-NC-4.0"},
        {"source": "srcC"},
        {"source": "srcD"},
    ]
    on_disk = json.loads(
        (out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert on_disk["attribution"] == manifest["attribution"]


def test_txt_bytes_unchanged_with_attribution(db, out_dir):
    """txt 不动(design §6 问题 6):带署名表跑一遍,txt 字节与不带时一致。"""
    raw_plain = None
    emit_tiers.emit_tiers(db, out_dir)
    raw_plain = (out_dir / "top_100.txt").read_bytes()
    emit_tiers.emit_tiers(db, out_dir, attribution=ATTRIBUTION)
    assert (out_dir / "top_100.txt").read_bytes() == raw_plain


def test_no_attribution_arg_keeps_csv_byte_identical(db, out_dir):
    """旧调用方(不传 attribution)→ csv 无署名行,表头后紧跟数据行。"""
    emit_tiers.emit_tiers(db, out_dir)
    raw = (out_dir / "top_100.csv").read_bytes()
    header = b"ip,asn,country,classes,confidence,source_count,first_seen,last_seen\n"
    assert raw.startswith(header + b"203.0.113.10")
    assert b"Source: " not in raw


def test_attribution_registry_reads_engine_declarations():
    """attribution_registry:从源类读 data_license / attribution(getattr);
    字段不存在(旧引擎)= 条目 None,不抛不中断。"""

    class NewSource:
        name = "new_src"
        data_license = "CC-BY-NC-SA-4.0"
        attribution = {"name": "New Src", "url": "https://example.com/n",
                       "text": "Credit New Src."}

    class OldSource:                            # 早于主仓 #1510 切片 1 的引擎
        name = "old_src"

    class UnrecordedSource:                     # 新引擎(#1520)但未录入声明
        name = "unrec_src"
        data_license = None                     # 属性位在,值 None = 未录入

    class Anonymous:                             # 连 name 都没有的极端形态
        pass

    reg = emit_tiers.attribution_registry(
        [NewSource(), OldSource(), UnrecordedSource(), Anonymous()])
    assert reg["new_src"] == {
        "name": "New Src", "url": "https://example.com/n",
        "data_license": "CC-BY-NC-SA-4.0", "text": "Credit New Src."}
    assert reg["old_src"] is None
    anon = [k for k in reg if k not in ("new_src", "old_src", "unrec_src")]
    assert len(anon) == 1 and reg[anon[0]] is None   # getattr 兼 name 缺失
    assert reg["unrec_src"] == {}               # 新引擎未录入 = 空表 ≠ None


def test_old_engine_writes_no_declaration_line(out_dir):
    """旧引擎(署名表全 None)→ 署名行写「引擎未提供声明」;新引擎
    未录入 = 空表 → 写「未记录」,两种分支分得开(评审 P1-1)。"""
    conn = sqlite3.connect(":memory:")
    conn.execute(UNITS_DDL)
    _insert(conn, "203.0.113.10", verdict="malicious", source_count=1,
            confidence=80, sources="onlyA")
    manifest = emit_tiers.emit_tiers(conn, out_dir, tiers=(1,),
                                     attribution={"onlyA": None})
    with open(out_dir / "top_1.csv", newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))
    assert rows[1][:2] == ["Source: onlyA",
                           "(engine does not provide attribution declarations)"]
    assert manifest["attribution"] == [{"source": "onlyA"}]


def test_attribution_tier_filter_shrinks_with_tier(out_dir):
    """按档位过滤的负例:top_1 只列第 1 行的源,top_2 才多出第 2 行的源。"""
    conn = sqlite3.connect(":memory:")
    conn.execute(UNITS_DDL)
    _insert(conn, "203.0.113.10", verdict="malicious", source_count=2,
            confidence=90, sources="onlyA")
    _insert(conn, "203.0.113.20", verdict="malicious", source_count=1,
            confidence=80, sources="onlyB")
    manifest = emit_tiers.emit_tiers(conn, out_dir, tiers=(1, 2),
                                     attribution={"onlyA": None,
                                                  "onlyB": None})
    def heads(n):
        with open(out_dir / f"top_{n}.csv", newline="",
                  encoding="utf-8") as f:
            return [r[0] for r in list(csv.reader(f))[1:]
                    if r[0].startswith("Source: ")]
    assert heads(1) == ["Source: onlyA"]
    assert heads(2) == ["Source: onlyA", "Source: onlyB"]
    assert manifest["attribution"] == [{"source": "onlyA"},
                                       {"source": "onlyB"}]
