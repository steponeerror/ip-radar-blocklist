"""#1510 切片 3:measure_restricted_coverage 统计函数的单元测试。

合成 units 行(sources 列直接写分号串),不建引擎库 —— 统计函数只吃
sqlite,三类口径(只被受限源指控 / 混合 / 不涉及)与档位前缀切片在此钉住。
"""
import sqlite3

from scripts import generate_blocklist as gb
from scripts import scan_units as su
from scripts.generate_blocklist import measure_restricted_coverage
from tests.conftest import create_units

RESTRICTED = {"dataplane", "turris_greylist"}


def _db_with_rows(rows):
    """rows: (ip, sources, source_count, confidence, last_seen) 合成行。"""
    db = sqlite3.connect(":memory:")
    create_units(db)
    db.executemany(
        "INSERT INTO units(ip, is_v6, is_cidr, last_seen, first_seen,"
        " verdict, confidence, classes, sources, source_count, asn, country)"
        " VALUES (?, 0, 0, ?, '2026-12-01T00:00:00Z', 'malicious',"
        " ?, 'bruteforce', ?, ?, NULL, NULL)",
        [(ip, last_seen, confidence, sources, source_count)
         for (ip, sources, source_count, confidence, last_seen) in rows])
    db.commit()
    return db


def test_three_categories_are_counted_per_tier():
    # 行序 = 排序键(source_count DESC, confidence DESC, last_seen …):
    #   1. a  sc=4 只受限            → restricted_only
    #   2. b  sc=3 混合(dataplane+abuse)
    #   3. c  sc=2 不涉及
    #   4. d  sc=1 只受限
    rows = [
        ("10.0.0.1", "dataplane;turris_greylist", 4, 90, "2026-12-03T00:00:00Z"),
        ("10.0.0.2", "abuseipdb;dataplane", 3, 80, "2026-12-03T00:00:00Z"),
        ("10.0.0.3", "abuseipdb;spamhaus", 2, 70, "2026-12-03T00:00:00Z"),
        ("10.0.0.4", "dataplane", 1, 60, "2026-12-03T00:00:00Z"),
    ]
    out = measure_restricted_coverage(_db_with_rows(rows), RESTRICTED,
                                      tiers=(1, 2, 4))
    counts = lambda t: {k: v for k, v in out[t].items() if k != "rows"}
    assert counts("1") == {"restricted_only": 1, "mixed": 0, "unrelated": 0}
    assert counts("2") == {"restricted_only": 1, "mixed": 1, "unrelated": 0}
    assert counts("4") == {"restricted_only": 2, "mixed": 1, "unrelated": 1}
    # 明细只挂在最大档位,顺序 = 档位排序键
    assert [r["ip"] for r in out["4"]["rows"]] == [
        "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"]
    assert out["4"]["rows"][1] == {"ip": "10.0.0.2",
                                   "source_count": 3, "confidence": 80,
                                   "category": "mixed"}


def test_empty_and_null_sources_count_as_unrelated():
    rows = [
        ("10.1.0.1", "", 2, 70, "2026-12-03T00:00:00Z"),
        ("10.1.0.2", None, 1, 60, "2026-12-03T00:00:00Z"),
    ]
    out = measure_restricted_coverage(_db_with_rows(rows), RESTRICTED,
                                      tiers=(10,))
    assert out["10"]["unrelated"] == 2
    assert out["10"]["restricted_only"] == 0
    assert out["10"]["rows"] is not None


def test_non_malicious_and_cidr_rows_never_enter_tiers():
    db = sqlite3.connect(":memory:")
    create_units(db)
    _ins = ("INSERT INTO units(ip, is_v6, is_cidr, last_seen, first_seen,"
            " verdict, confidence, classes, sources, source_count, asn,"
            " country) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    # suspicious 单 IP:不进档(档位谓词 verdict='malicious')
    db.execute(_ins, ("10.2.0.1", 0, 0, "2026-12-03T00:00:00Z",
                      "2026-12-01T00:00:00Z", "suspicious", None, None,
                      "dataplane", 1, None, None))
    # 恶意 v4 网段单元:不进档(is_cidr=0 谓词)
    db.execute(_ins, ("10.2.0.2", 0, 1, "2026-12-03T00:00:00Z",
                      "2026-12-01T00:00:00Z", "malicious", 80, "bruteforce",
                      "dataplane;turris_greylist", 2, None, None))
    db.commit()
    out = measure_restricted_coverage(db, RESTRICTED, tiers=(10,))
    # suspicious 行与 CIDR 行都不进档(档位谓词排除),计数为 0
    assert out["10"]["restricted_only"] == 0
    assert out["10"]["mixed"] == 0
    assert out["10"]["unrelated"] == 0


def test_tier_slice_is_prefix_of_full_detail():
    rows = [(f"10.3.{i}.1", "dataplane", 1, 50 + i,
             "2026-12-03T00:00:00Z") for i in range(5)]
    out = measure_restricted_coverage(_db_with_rows(rows), RESTRICTED,
                                      tiers=(2, 5))
    assert out["2"]["restricted_only"] == 2
    assert out["5"]["restricted_only"] == 5
    # 排序键 confidence DESC:置信度高的在前
    assert out["5"]["rows"][:2] == [
        {"ip": f"10.3.{i}.1", "source_count": 1, "confidence": 50 + i,
         "category": "restricted_only"} for i in (4, 3)]


def test_max_rss_mb_reaches_scan_stage(tmp_path, monkeypatch):
    """--max-rss-mb 必须传到扫描阶段(#1513:此前只传给 geo,扫描吃缺省 140MB,
    全源量测在 580 万单元处必撞线)。只验参数接线:扫描器与引擎都换成桩。"""
    seen = {}

    def fake_scan(data_dir, db, asof=None, log=None, **kwargs):
        seen.update(kwargs)
        # 契约里扫描阶段自己量峰值;零单元让 main 走「不发空档位」的早退路径。
        return {"units_total": 0, "peak_rss_anon_mb": 0.0, "elapsed_s": 0.0,
                "changed_sources": [], "verified": False}

    monkeypatch.setattr(su, "import_engine", lambda *a, **k: None)
    monkeypatch.setattr(su, "scan_units", fake_scan)
    out = tmp_path / "out"
    out.mkdir()
    rc = gb.main(["--data-dir", str(tmp_path), "--out-dir", str(out),
                  "--measure-only", "--restricted-sources", "dataplane",
                  "--measure-out", str(out / "m.json"), "--max-rss-mb", "777"])
    assert seen.get("max_rss_mb") == 777
    assert rc != 0  # 零单元早退,不是成功发布
