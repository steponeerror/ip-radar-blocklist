"""#1513:--max-rss-mb 必须传到扫描阶段。

此前 generate_blocklist.main 只把它传给 geo 阶段,扫描阶段一直吃
scan_units 的函数缺省(140MB)——自 #444 起就没接上;2026-12-20 全源量测
在 580 万单元、158MB 处必撞线才发现。这里只验参数接线:扫描器与引擎都
换成桩,不建库。
"""
from scripts import generate_blocklist as gb
from scripts import scan_units as su


def test_max_rss_mb_reaches_scan_stage(tmp_path, monkeypatch):
    seen = {}

    def fake_scan(data_dir, db, asof=None, log=None, **kwargs):
        seen.update(kwargs)
        # 零单元让 main 走「不发空档位」的早退路径,不必再往下跑 geo。
        return {"units_total": 0, "peak_rss_anon_mb": 0.0, "elapsed_s": 0.0,
                "changed_sources": [], "verified": False}

    monkeypatch.setattr(su, "import_engine", lambda *a, **k: None)
    monkeypatch.setattr(su, "scan_units", fake_scan)
    rc = gb.main(["--data-dir", str(tmp_path), "--out-dir", str(tmp_path),
                  "--max-rss-mb", "777"])
    assert seen.get("max_rss_mb") == 777
    assert rc != 0  # 零单元早退,不是成功发布


def test_cli_default_budget_is_256(tmp_path):
    args = gb._parse_args(["--data-dir", str(tmp_path)])
    assert args.max_rss_mb == 256
