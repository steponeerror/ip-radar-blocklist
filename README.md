# ip-radar-blocklist

Daily tiered IP blocklist generated from the
[ip-radar](https://github.com/steponeerror/ip-radar) threat-intelligence engine —
consensus verdicts across the enabled public sources, all evidence recomputed
before export.

> ip-radar 威胁情报引擎的每日阶梯黑名单导出：多源共识判定，供防火墙 / fail2ban / 研究直接取用。

## Download

Each day's export is published as a [GitHub Release](releases) with all tiers attached as assets.

**Always-latest URL** (CDN-backed, stable):

```
https://github.com/steponeerror/ip-radar-blocklist/releases/latest/download/top_100.txt
```

Swap `top_100` for `top_500` / `top_1000` / `top_5000` / `top_10000`, or `.csv` for the enriched format.

## Files

| File | Content |
|---|---|
| `top_100.txt` … `top_10000.txt` | Pure list: one single IP per line (IPv4 + IPv6 mixed, no CIDR netblocks) |
| `top_100.csv` … `top_10000.csv` | Same entries with full context (8 columns) plus `Source:` attribution lines after the header |
| `manifest.json` | Machine-readable counts, per-source data licenses and attribution (Release asset) |

Tiers are nested: `top_100 ⊂ top_500 ⊂ top_1000 ⊂ top_5000 ⊂ top_10000`.
Each tier always exists and holds up to its size ("up to N" — row count is the
honest signal). Updated daily.

## CSV columns

```
ip,asn,country,classes,confidence,source_count,first_seen,last_seen
```

- `ip` — single IP (v4 or v6); CIDR units are counted in the manifest but excluded from tiers
- `classes` — threat categories (`;`-joined, e.g. `brute-force;scanner`)
- `confidence` — engine fused consensus confidence (`threat.confidence`, the
  same number the web UI shows; #521)
- `source_count` — first-hand accusing sources (engine's
  `first_hand_source_count`: distinct sources accusing, derived aggregators
  that republish other feeds excluded; #521)
- `first_seen` / `last_seen` — earliest / latest observation across sources (may be empty)

Each CSV carries, right after its header and before the data rows, one
`Source: <name>,<url>[,<license>[,<credit text>]]` line per upstream source accused in
that tier (padded to the 8-column width, so column-aware parsers still
read the file; the credit text is the upstream feed's own required
attribution wording, quoted verbatim — several feeds make it a condition
of use). Line-oriented consumers: skip any row whose `ip` column
starts with `Source:`. The same records are in `manifest.json`
(`data_license`, `attribution`).

Entries are ranked by **source_count ↓, confidence ↓, recency ↓** — the top of
`top_100` is the most heavily corroborated malicious infrastructure.

## Selection

An IP enters the list only when the engine's fused consensus verdict is
**malicious** (suspicious-only entries are excluded). No aggregation, no range
expansion. Sources that publish whole netblocks (e.g. Spamhaus DROP, FireHOL
aggregates) are counted in the manifest (`cidr_units`) but excluded from the
tier files, which carry single IPs only — one IP per line.

## Usage

```bash
# fetch latest
curl -fsSL -o blocklist.txt \
  https://github.com/steponeerror/ip-radar-blocklist/releases/latest/download/top_1000.txt

# ipset (iptables)
ipset create ipradar hash:net
while read -r ip; do ipset add ipradar "$ip"; done < blocklist.txt
iptables -I INPUT -m set --match-set ipradar src -j DROP
```

For fail2ban, point an `ipset`-backed action at the same URL.

## License

Code and data are licensed separately:

- **Code** (the exporter scripts, deployment tooling and tests in this
  repository) is MIT-licensed — see [LICENSE](LICENSE).
- **Data** (the exported blocklists) carries **no unified license**: the
  upstream feeds it aggregates include non-commercial and share-alike terms
  (turris, dshield and drb_ra are share-alike; dataplane, stopforumspam,
  binarydefense and others are non-commercial), so a single blanket grant
  would conflict with those terms. Each feed is redistributed under its own
  terms; the per-source mapping is in [DATA-LICENSE.md](DATA-LICENSE.md).
  Sources that make no license statement are not a grant either.
- Source attribution travels with the data: the per-tier CSV `Source:` lines
  (which include each source's declared license and its required credit
  text), the Release notes and the `attribution` field in `manifest.json`
  all list the upstream feeds.
- **Historical exports**: releases published before 2026-12-20 went out
  with a README line saying "no redistribution restrictions" and carried
  no per-source attribution. That statement is withdrawn: the upstream
  terms described in [DATA-LICENSE.md](DATA-LICENSE.md) apply to those
  exports too — check each day's release notes for which sources it
  contained.
- The data is provided AS IS, without warranty of any kind; see the
  disclaimer in [DATA-LICENSE.md](DATA-LICENSE.md).
