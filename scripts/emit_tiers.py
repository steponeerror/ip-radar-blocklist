#!/usr/bin/env python3
"""档位产出器 — sorted malicious pool → nested top_N.{txt,csv} + manifest.

Nightly blocklist pipeline stage 3 (plan 2026-10-03-blocklist-pipeline-v1
T3): rank the enriched units 表 (verdict == "malicious" AND is_cidr
= 0 — 单 IP 口径,2026-10-25 起) by the Global Constraints key chain
(Q2-B 全源口径) and slice nested supersets per tier —
every tier re-runs the SAME single sorted SQL with only a different LIMIT,
so tier files are guaranteed-consistent prefixes of one ranking. Files
always exist ("up to N"): pool smaller than a tier → fewer rows; pool 0 →
empty txt + header-only csv.

Memory redline: rows stream straight off the sqlite cursor into the staged
files — the pool is never materialized into a Python list/dict (plan Global
Constraints). Publish is atomic: everything lands in .staging/ first
(gitignored), is verified (per-tier on-disk row counts), then os.replace'd
into out_dir one file at a time with manifest.json LAST — it is the
consumer-visible commit point. Failure contract: write_error_manifest()
overwrites ONLY manifest.json; after an emit_tiers() exception the staging
leftovers are the caller's decision (Task 4 error path).
"""
from __future__ import annotations

import csv
import json
import logging
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

# CSV 8 列表头逐字(first_seen 在 source_count 与
# last_seen 之间);SELECT 列序与之一一对应
CSV_HEADER = ("ip", "asn", "country", "classes", "confidence",
              "source_count", "first_seen", "last_seen")

# 档位大小(嵌套超集)。geo 阶段(#444)选进榜集合取最大档位条数,
# 共用这份常量 —— 两处条数漂移 = 补查集合和档位集合不一致。
TIERS = (100, 500, 1000, 5000, 10000)

# 单条排序键链(Q2-B,#521 起第一键 = 第一手源数):source_count DESC →
# confidence DESC → last_seen NULLS LAST(SQLite 无 NULLS LAST 关键字,
# `last_seen IS NULL` 得 0/1,ASC 即非 NULL 在前)→ last_seen DESC 最新
# 优先 → ip ASC 终键保跨轮确定性。source_count 自 #521 起是引擎给的
# 第一手指控源数(去派生聚合器后去重,与网页同一个数),不再数转载。
# 档位 SQL 与 geo 补查选集(#444)共用这一份常量,不抄两份。
TIER_ORDER_BY = ("source_count DESC, confidence DESC,"
                 " last_seen IS NULL ASC, last_seen DESC, ip ASC")

# 档位筛选谓词:档位 SQL 与 geo 阶段选进榜集合(#444)共用这一份,不抄
# 两份——将来改筛选(比如 v6 单独一档)两处一起变。
TIER_WHERE = "verdict = 'malicious' AND is_cidr = 0"

# 数据许可口径(#1621 所有者 2026-12-20 裁「按推荐」= 事实包方案 A):
# 代码 MIT(LICENSE);数据**不发统一许可证**——受限源(turris / dshield /
# drb_ra 带 share-alike,dataplane / stopforumspam / binarydefense 等带
# 非商用条款;排除它们会让 top_10000 换血 15.25%,超 design-1510 §6 的
# 5% 闸,只能全部照出)使任何单一许可都与上游条款冲突。逐源条款在
# DATA-LICENSE.md(源↔许可对应以主仓 backend/ipdb/_sources/ 的
# data_license 声明为准,不自造),逐源署名随产物走(csv Source: 行、
# manifest.attribution、Release 正文)。

# 署名表条目形状: {"name", "url", "data_license"}(attribution_registry
# 的产物)。None = 旧引擎(源类连 data_license 属性位都没有,镜像早于
# 主仓 #1510 切片 1)→ 署名行写「引擎未提供声明」并不中断(任务书口径;
# design §7 的「响亮报错」被任务书取代为不中断)。{}(空表)= 新引擎
# (#1520 起 None = 未录入)但该源没录声明 → 写「未记录」,两种情形
# 分得开(评审 P1-1:新引擎下「引擎未提供声明」是一句错话、而且是常态)。
_NO_DECLARATION = "(engine does not provide attribution declarations)"
_UNRECORDED = "(no attribution recorded for this source)"

# 档位 SQL:is_cidr = 0(2026-10-25 口径)— 档位一行一个单 IP — 上游
# 原生 CIDR 单元(spamhaus DROP/firehol 聚合段)不展开、不进档;池内
# CIDR 计数仍由 manifest.cidr_units 观测,不静默。全档位共用,仅 LIMIT
# 不同 → 嵌套超集恒成立。
_TIER_SQL = f"""
SELECT {", ".join(CSV_HEADER)}
FROM units
WHERE {TIER_WHERE}
ORDER BY {TIER_ORDER_BY}
LIMIT ?
"""


def _utc_now_iso() -> str:
    """ISO 8601 UTC 时间戳(秒精度,+00:00 后缀)。"""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _scalar(db: sqlite3.Connection, sql: str) -> int:
    return db.execute(sql).fetchone()[0]


def _pool_count(db: sqlite3.Connection, cond: str) -> int:
    """恶意池内计数(cond 仅来自本模块字面量,非外部输入)。"""
    return _scalar(db, f"SELECT COUNT(*) FROM units"
                       f" WHERE verdict = 'malicious' AND ({cond})")


def _tier_source_names(db: sqlite3.Connection, limit: int) -> set[str]:
    """某档 sources 列里出现过的源名集合(署名行按档位过滤)。

    署名行要落在表头之后、数据行之前,而集合要读完行才知道 —— 内存
    红线不许物化行,故单独跑一条只取 sources 列的预游标(与档位 SQL
    同 WHERE/ORDER/LIMIT,字符串列,集合上限 = 全源数,约几十个)。
    """
    names: set[str] = set()
    sql = (f"SELECT sources FROM units WHERE {TIER_WHERE}"
           f" ORDER BY {TIER_ORDER_BY} LIMIT ?")
    for (text,) in db.execute(sql, (limit,)):
        names |= _names(text)
    return names


def _names(text: str | None) -> set[str]:
    """分号连接的源名串 → 集合(空串、NULL → 空集)。与
    generate_blocklist._names 同语义,不跨模块 import(本模块保持
    stdlib-only、可脱离引擎单测)。"""
    return set(text.split(";")) - {""} if text else set()


def attribution_registry(sources) -> dict:
    """从引擎源类声明建署名表(#1510 切片 2:从注册表读,不另抄一份)。

    sources = 引擎注册表给的源实例列表(公开导出读集)。读 `attribution`
    ({name, url},主仓 #1510 切片 1 声明,与前端 CSV_ATTRIBUTION 同形)与
    `data_license`(SPDX 标识);两者都经 getattr —— 字段不存在 = 引擎
    镜像还是旧版,该源记 None,署名行写「引擎未提供声明」,不中断。
    """
    reg: dict = {}
    for src in sources:
        name = getattr(src, "name", None) or str(src)
        # 引擎新旧按源类属性位判(#1520 评审 P1-1):新引擎源类带
        # data_license 位,未录入 = None → 空表 {};旧引擎类上无此位。
        new_engine = hasattr(type(src), "data_license")
        attr = getattr(src, "attribution", None)
        lic = getattr(src, "data_license", None)
        entry: dict = {}
        if isinstance(attr, dict) and attr.get("name"):
            entry["name"] = attr["name"]
            entry["url"] = attr.get("url", "")
            # 评审 blk-17 P1:上游要求的那句致谢原文(attribution.text)
            # 必须随产物走,不能只留 name/url —— offensive_agency 的
            # 条款写明「please credit both」,丢了就是违约。
            txt = attr.get("text")
            if isinstance(txt, str) and txt:
                entry["text"] = txt
        if isinstance(lic, str) and lic:
            entry["data_license"] = lic
        if new_engine:
            reg[name] = entry          # 空表 = 新引擎下未录入(≠ 旧引擎)
        else:
            reg[name] = entry or None  # 旧引擎:无任何声明 → None
    return reg


def _attribution_line(src: str, entry: dict | None) -> list[str]:
    """一个源的署名行单元格(与网页导出 csvExport.ts 同形):
    `Source: <名字>,<网址>[,<许可提示>][,<致谢原文>]`,补空到表头列数
    由调用方做。"""
    if entry is None:                       # 旧引擎:源类无声明属性位
        return [f"Source: {src}", _NO_DECLARATION]
    if not entry:                           # 新引擎但该源未录入声明
        return [f"Source: {src}", _UNRECORDED]
    cells = [f"Source: {entry.get('name', src)}", entry.get("url", "")]
    lic = entry.get("data_license")
    if lic:
        cells.append(lic)
    txt = entry.get("text")                 # 评审 blk-17 P1:第 4 格
    if txt:
        cells.append(txt)
    return cells


def _write_tier(db: sqlite3.Connection, txt_path: Path, csv_path: Path,
                limit: int, attribution: dict | None) -> tuple[int, int]:
    """Stream the LIMIT-n sorted cursor → txt + csv.
    Returns (rows written, attribution lines written).

    txt:每行单个 IP(v4/v6 纯地址;CIDR 单元已被档位 SQL 过滤),无表
    头无注释,行尾 LF、EOF 恰一换行;csv:表头逐字 8 列,QUOTE_MINIMAL
    (逗号字段自动引),NULL → ""。表头之后、数据行之前插该档 sources
    列里出现过的源的署名行(按源名键排序;attribution=None = 不插,
    旧调用方/单测保持字节不变;#1510 切片 2)。
    """
    attr_names = sorted(_tier_source_names(db, limit)) if attribution else []
    # 引擎新旧按表内有无 dict 条目判(attribution_registry 的产物约定;
    # 源名不在表里时据此选对分支,并另记一条日志 —— 评审 P1-1)。
    new_engine = any(isinstance(v, dict) for v in attribution.values()) \
        if attribution else False
    rows = 0
    with open(txt_path, "w", encoding="utf-8", newline="\n") as tf, \
            open(csv_path, "w", encoding="utf-8", newline="") as cf:
        writer = csv.writer(cf, lineterminator="\n")   # QUOTE_MINIMAL 默认
        writer.writerow(CSV_HEADER)
        for src in attr_names:
            entry = attribution.get(src)
            if entry is None and src not in attribution:
                logging.getLogger(__name__).warning(
                    "attribution: source %r appears in tier data but is not"
                    " in the attribution registry", src)
                entry = {} if new_engine else None
            cells = _attribution_line(src, entry)
            writer.writerow(cells + [""] * (len(CSV_HEADER) - len(cells)))
        for row in db.execute(_TIER_SQL, (limit,)):
            tf.write(row[0] + "\n")
            writer.writerow("" if v is None else v for v in row)
            rows += 1
    return rows, attr_names


def _verify_staged(staging: Path, tiers: tuple, pool: int,
                   attr_counts: dict) -> None:
    """发布前校验:每档 staged 落盘行数 = 表头 + 署名行 + min(N, 单 IP 池)。
    任何不符 → 不换入。"""
    for n in tiers:
        expected_data = min(n, pool)
        # csv 行数口径:csv.reader 数出的总行数 − 表头 = 署名行 + 数据行
        expected_csv = attr_counts.get(str(n), 0) + expected_data
        with open(staging / f"top_{n}.txt", "rb") as f:
            txt_rows = 0
            while chunk := f.read(1 << 16):
                txt_rows += chunk.count(b"\n")   # ip 文本无内嵌换行
        with open(staging / f"top_{n}.csv", newline="",
                  encoding="utf-8") as f:
            csv_rows = sum(1 for _ in csv.reader(f)) - 1   # 减表头
        if txt_rows != expected_data or csv_rows != expected_csv:
            raise RuntimeError(
                f"tier {n}: staged txt={txt_rows} csv={csv_rows} rows,"
                f" expected data {expected_data} (csv adds header +"
                f" {attr_counts.get(str(n), 0)} attribution lines;"
                f" single-IP malicious pool={pool})"
                " — refusing to publish")


def emit_tiers(db: sqlite3.Connection, out_dir: Path, *,
               tiers: tuple = TIERS,
               staging_dir: Path | None = None,
               attribution: dict | None = None) -> dict:
    """Rank the malicious pool, slice nested tiers, atomically publish.

    写 <staging>/top_N.{txt,csv}(staging 默认 <out_dir>/.staging)→ 逐档
    校验行数 = min(N, 单 IP 恶意池) → 逐文件 os.replace 换入 out_dir,
    manifest.json 最后落(消费者可见提交点)→ staging 收尾(我方文件已随
    replace 移走,他人内容不动,仅尽力 rmdir)。返回 manifest dict;
    异常向上抛(staging 残留由调方处置,见 Task 4 error 路径)。
    """
    out_dir = Path(out_dir)
    staging = Path(staging_dir) if staging_dir is not None \
        else out_dir / ".staging"
    out_dir.mkdir(parents=True, exist_ok=True)
    staging.mkdir(parents=True, exist_ok=True)

    pool = _scalar(db, "SELECT COUNT(*) FROM units"
                       " WHERE verdict = 'malicious'")
    single_pool = _pool_count(db, "is_cidr = 0")   # 档位实际切档的池
    manifest = {
        "generated_at": _utc_now_iso(),
        "attribution": [],
        "tiers": {},
        "universe": _scalar(db, "SELECT COUNT(*) FROM units"),
        "malicious_pool": pool,
        "malicious_single_ip": single_pool,
        "cidr_units": _pool_count(db, "is_cidr = 1"),
        "units_v6": _pool_count(db, "is_v6 = 1"),
        "first_seen_coverage": _pool_count(
            db, "first_seen IS NOT NULL") / pool if pool else 0.0,
    }

    # 流式写档:每档一条 LIMIT 游标,行到即写,池从不物化
    attr_counts: dict = {}
    seen: set[str] = set()
    for n in tiers:
        rows, attr_names = _write_tier(
            db, staging / f"top_{n}.txt", staging / f"top_{n}.csv", n,
            attribution)
        manifest["tiers"][str(n)] = rows
        attr_counts[str(n)] = len(attr_names)
        seen |= set(attr_names)

    # 机器可读署名记录(#1510 切片 2;切片 3 量测后全源照出,故清单记
    # 全部出现过的源,不按档)。键 = 引擎源名,值含声明名/网址/许可。
    if attribution:
        manifest["attribution"] = [
            {"source": src, **(attribution.get(src) or {})}
            for src in sorted(seen)]

    _verify_staged(staging, tiers, single_pool, attr_counts)

    manifest_path = staging / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    # 原子换入:逐文件 os.replace;manifest.json 最后 = 提交点
    for n in tiers:
        os.replace(staging / f"top_{n}.txt", out_dir / f"top_{n}.txt")
        os.replace(staging / f"top_{n}.csv", out_dir / f"top_{n}.csv")
    os.replace(manifest_path, out_dir / "manifest.json")

    try:                                       # 空则除名;余他人内容则保留
        staging.rmdir()
    except OSError:
        pass
    return manifest


def write_error_manifest(out_dir: Path, error: str, **ctx) -> None:
    """失败契约:仅覆写 manifest.json(error + **ctx 透传 + generated_at),
    绝不碰其他产物文件——消费者从此读到显式错误态,而非半新半旧产物。
    Task 4 在任何管线失败路径调用(walk/enrich stats 等经 **ctx 传入)。
    写入走 tmp + os.replace(同发布路径):kill/ENOSPC 也不留撕裂 manifest。
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {"error": error, **ctx, "generated_at": _utc_now_iso()}
    tmp = out_dir / "manifest.json.tmp"
    tmp.write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, out_dir / "manifest.json")
