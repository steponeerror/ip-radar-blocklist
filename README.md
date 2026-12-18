# ip-radar-blocklist

Daily tiered IP blocklist generated from the
[ip-radar](https://github.com/steponeerror/ip-radar) threat-intelligence engine —
dozens of upstream feeds, consensus verdicts, all evidence recomputed before export.

> ip-radar 威胁情报引擎的每日阶梯黑名单导出：数十个上游源聚合、全源共识判定，供防火墙 / fail2ban / 研究直接取用。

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
| `top_100.csv` … `top_10000.csv` | Same entries with full context (8 columns) |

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
ipset restore < blocklist.txt
iptables -I INPUT -m set --match-set ipradar src -j DROP
```

For fail2ban, point an `ipset`-backed action at the same URL.

## License

**Code** (exporter, deployment, tests): **MIT** — see [`LICENSE`](LICENSE).
**Data** (the exported `top_*.txt` / `top_*.csv` Release assets): **ODbL 1.0** — see [`DATA-LICENSE.md`](DATA-LICENSE.md).

The export is consensus-derived and recomputed from upstream evidence, but upstream feeds carry their own terms, which pass through to the derived export. Sources with non-commercial or share-alike terms are flagged 🚩 in the table below — if your use of the blocklist is commercial, read those rows before relying on the ODbL label alone. Rows marked *no statement* publish data without any license text; absent a grant, default copyright restrictions apply.

### Upstream sources & licenses

Sources below are the feeds scanned by the export pipeline (source names match the exporter manifest). "Module note" = verified when the feed was enrolled in the ip-radar engine; "verified 2026-12-19" = re-checked first-hand for this license split.

🚩 **Terms that conflict with (or exceed) ODbL redistribution:**

| Source | Upstream | Terms | Evidence |
|---|---|---|---|
| 🚩 dshield | https://feeds.dshield.org/block.txt | CC BY-NC-SA 2.5 (`some rights reserved` header) — non-commercial + share-alike | feed header, verified 2026-12-19 |
| 🚩 drb_ra | https://github.com/drb-ra/C2IntelFeeds | CC BY-NC-SA 4.0 (`License.md`) | license file, verified 2026-12-19 |
| 🚩 turris_greylist | https://view.sentinel.turris.cz/greylist-data/greylist-latest.csv | CC BY-NC-SA 4.0 | module note (LICENSE.txt checked at enrollment); site unreachable 2026-12-19 |
| 🚩 stopforumspam | https://www.stopforumspam.com/downloads/listed_ip_365_all.zip | "Your use of this data and supporting software is **non-commercial**." | usage page, verified 2026-12-19 |
| 🚩 dataplane | https://dataplane.org/signals/*.txt | "free for **non-commercial use ONLY**" (per signal file header) | file header, verified 2026-12-19 |
| 🚩 binarydefense | https://www.binarydefense.com/banlist.txt | "may **not be used for commercial resale** or in products that are charging fees" (ATIF feed header) | feed header, verified 2026-12-19 |
| 🚩 threatfox | https://threatfox.abuse.ch/ | abuse.ch Terms of Use: platforms free **for not-for-profit purposes**; commercial/for-profit use "may require a paid subscription" | terms page, verified 2026-12-19 |
| 🚩 urlhaus | https://urlhaus.abuse.ch/ | same abuse.ch Terms of Use as threatfox | terms page, verified 2026-12-19 |
| 🚩 myip_ms | https://myip.ms/files/blacklist/htaccess/latest_blacklist.txt | file header "Copyright 2026, Myip.ms" — no redistribution grant | module note; site bot-blocked 2026-12-19 |
| 🚩 echelon | https://echelonlabs.co/api/tag/block | R&E free tier only; no redistribution license stated | module FLAG, 2026-11-22 |

**Remaining sources:**

| Source | Upstream | Terms | Evidence |
|---|---|---|---|
| abuseipdb | https://docs.abuseipdb.com/ | no data license statement found (ToS page bot-blocked) | verified 2026-12-19 |
| anycast_census | https://manycast.net/api/v1/export/IPv4-latest.csv.gz | MPL-2.0 (repo license; data terms not separately checked) | module note |
| az0_vpn_ip | https://github.com/az0/vpn_ip | GPL-3.0 | GitHub API, 2026-12-19 |
| blocklist_de | https://lists.blocklist.de/lists | no license statement (export + terms pages checked) | verified 2026-12-19 |
| blocklist_netua | https://blocklist.net.ua/blocklist.csv | no statement | module note |
| bruteforce | https://danger.rulez.sk/projects/bruteforceblocker/blist.php | not found | verified 2026-12-19 (page returned near-empty) |
| cdn_edges | AWS `ip-ranges.json` / https://www.cloudflare.com/ips-v4 / Fastly `public-ip-list` | publisher-public ranges; no redistribution ban found (AWS data under AWS Site Terms) | module note |
| ciarm | https://cinsscore.com/list/ci-badguys.txt | no explicit terms ("give back to the community") | module note 2026-11-29 |
| cloud_ranges | cloud-ip-ranges.com / Oracle / Microsoft / AWS ranges | publisher-public ranges; no redistribution ban found (not checked per-vendor) | module note |
| cloudzy | CPS mirror https://github.com/CriticalPathSecurity/cloudzy | mirror MIT; original publisher terms unknown | module note |
| cps_collected_iocs | https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds | MIT | GitHub API, 2026-12-19 |
| danmeuk_tor | https://www.dan.me.uk/torlist/ | not found (site unreachable) | verified 2026-12-19 |
| dns_public | https://github.com/DNSCrypt/dnscrypt-resolvers | repo has NO LICENSE file (factual IP data) | GitHub API, 2026-12-19 |
| emerging_threats | https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt | ET Open public feed; no separate license statement for the IP list | verified 2026-12-19 |
| f3csystems | https://github.com/f3cSystems/BlockList_IP | repo has NO LICENSE file | GitHub API, 2026-12-19 |
| firehol | https://github.com/firehol/blocklist-ipsets | repo has NO LICENSE file; second-order aggregator — sub-lists carry their own terms | GitHub API, 2026-12-19 |
| gorkemgun_sgb_blocklist | https://github.com/gorkemgun/sgb-blocklist | MIT (`LICENSE` file) | license file, verified 2026-12-19 |
| greensnow | https://blocklist.greensnow.co/greensnow.txt | not found (site unreachable) | verified 2026-12-19 |
| honeypot_fyi | https://honeypot.fyi/data/blocklist.csv | no formal license (public release; about page unreachable 2026-12-19) | module note 2026-11-18 |
| honyport | ip-radar own honeypot fleet | first-party data | project-internal |
| hookzof | https://github.com/hookzof/socks5_list | repo has NO LICENSE file | GitHub API, 2026-12-19 |
| infra_services | ip-radar aggregation of publisher-public service ranges | first-party aggregation of public ranges | project-internal |
| insightflare_asn_blocklist | https://github.com/InsightFlare/asn-blocklist | MIT | GitHub API, 2026-12-19 |
| ip2proxy | IP2Location LITE (`PX2LITECSV`) | LITE data terms page returned 404 — not verified first-hand | verified 2026-12-19 |
| ipsum | https://github.com/stamparm/ipsum | Unlicense | GitHub API, 2026-12-19 |
| knock_knock | https://knock-knock.net/static/ip-blocklist-month.txt | repo MIT, feed free | module note |
| malicious_ip | https://github.com/romainmarcoux/malicious-ip | MIT | GitHub API, 2026-12-19 |
| maltrail_mass_scanner | https://github.com/stamparm/maltrail | MIT (license text quoted in module note, checked 2026-11-30) | module note + GitHub API |
| mirage_feed | https://github.com/offseq/mirage-feed | TLP:CLEAR; attribution required ("Mirage Feed by OffSeq Mirage … CC BY 4.0") | module note |
| nerd_medconf | https://nerd.cesnet.cz/nerd/data/bad_ips_med_conf.txt | no statement (rate-limit etiquette ≤1 fetch/h) | module FLAG |
| nordvpn | https://github.com/mthcht/awesome-lists | MIT (repo; upstream list publisher terms not stated) | GitHub API, 2026-12-19 |
| otx / otx_subscribed | https://otx.alienvault.com/ | terms page returned 503 / JS-rendered — not verified first-hand; consumed under registered account terms | verified 2026-12-19 |
| protonvpn | https://github.com/mthcht/awesome-lists | MIT | GitHub API, 2026-12-19 |
| proxyscrape | https://github.com/proxyscrape/free-proxy-list | MIT | GitHub API, 2026-12-19 |
| reportedip | https://reportedip.com/ | CC BY 4.0 (attribution required) | module note + license link, 2026-12-19 |
| root_servers | https://www.internic.net/domain/named.root | IANA public hints file; no redistribution restriction stated | verified 2026-12-19 |
| rtbh | https://list.rtbh.com.tr/output.txt | no explicit license on feed | module note |
| scanner_ranges | https://github.com/MISP/misp-warninglists (+ Palo Alto Xpanse public docs) | CC0 1.0 (warninglists README) | README, verified 2026-12-19 |
| siberkapan | https://siberkapan.org/api/v1/list/txt | not found (site unreachable) | verified 2026-12-19 |
| spamhaus | https://www.spamhaus.org/drop/drop.txt | **free for any use**, but credit to The Spamhaus Project required and date/© text must stay with the data; auto-fetch ≤ once per hour | DROP page, verified 2026-12-19 |
| sw_scanners | https://github.com/ShadowWhisperer/IPs | Unlicense | GitHub API, 2026-12-19 |
| sw_threats | https://github.com/ShadowWhisperer/IPs | Unlicense | GitHub API, 2026-12-19 |
| thespeedx | https://github.com/TheSpeedX/PROXY-List | repo has NO LICENSE file | GitHub API, 2026-12-19 |
| threatcluster | https://threatcluster.io/api/iocs/public/feed.csv | not found (site unreachable) | verified 2026-12-19 |
| tor_exits | https://check.torproject.org/exit-addresses | Tor Project public data; no redistribution restriction stated | module note |
| tweetfeed | https://github.com/0xDanielLopez/TweetFeed | CC0-1.0 | GitHub API, 2026-12-19 |
| ustc_blackip | https://blackip.ustc.edu.cn/list.php?txt | no statement | module note |
| voipbl | https://www.voipbl.org/update/ | free service + GPL-style no-warranty notice; no redistribution ban | module note 2026-11-29 |
| x4bnet_vpn | https://github.com/X4BNet/lists_vpn | MIT (per MISP warninglists license notice; repo license field unset) | MISP doc/licenses file, verified 2026-12-19 |

Note: `data_shield` and `ziyadnz` still appear in the 2026-12-01 run's manifest — both were retired upstream of the engine (echo-only sources, ip-radar #760) and should disappear from the next successful export once the pipeline runs against a current engine image.
