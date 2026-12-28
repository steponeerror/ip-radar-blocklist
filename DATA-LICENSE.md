# Data License & Notice

The exported blocklists (`top_*.txt` / `top_*.csv` Release assets) are a
consensus-derived aggregation of upstream threat-intelligence feeds collected
by the [ip-radar](https://github.com/steponeerror/ip-radar) engine.

**The project does not grant a unified license over this data.** Several
upstream feeds carry non-commercial, share-alike, or otherwise restricted
redistribution terms, so any single blanket license would conflict with those
terms. The export does not exclude feeds by license, which is why daily
publication was paused on 2026-12-28 (see the notice in
[README.md](README.md)); every release up to and including `v2026-12-28`
contains entries from all enabled feeds. Instead:

- **Code** in this repository is MIT-licensed — see [LICENSE](LICENSE).
- **Data** is redistributed under each upstream feed's own terms, as declared
  by that feed in the engine's source registry (`data_license` declarations in
  the ip-radar repo, `backend/ipdb/_sources/`). The per-source mapping is in
  the table below and travels with every artifact: each tier CSV lists its
  sources and licenses in the `Source:` lines right after the header,
  `manifest.json` carries a machine-readable `attribution` array, and the
  Release notes repeat both.
- Feeds marked `unknown` (or absent from the table) make **no** license
  statement at all. Absence of a license statement is not a grant: if you need
  certainty for commercial use, verify each feed's terms with its publisher
  yourself.

## Disclaimer

The data is provided **AS IS**, WITHOUT WARRANTY OF ANY KIND, express or
implied, including but not limited to the warranties of merchantability,
fitness for a particular purpose and noninfringement. IP addresses in these
blocklists are *accusations* aggregated from third-party feeds — they are not
verdicts of wrongdoing by any person or organization, and listing can be
wrong, stale, or reflect shared infrastructure. The authors are not
affiliated with any upstream feed and accept no liability for any damages
resulting from the use of this data.

## Per-source license table

Declared by each upstream feed in the ip-radar source registry
(`backend/ipdb/_sources/*.py`, `data_license`); generated from the engine
sources, not hand-maintained.

<!-- BEGIN GENERATED LICENSE TABLE (scripts/gen_data_license_table.py; do not edit by hand) -->
| Source | Declared data license | Where to read the terms / required credit |
|---|---|---|
| anycast_census | `MPL-2.0` | https://manycast.net |
| aprensec_malware | `CC0-1.0` | https://www.aprensec.com/threat-intel-feeds/ |
| artex_ioc_feed | `CC-BY-NC-4.0` | https://github.com/Defensive-Networks/ARTEX_IOC_FEED<br>Defensive Networks ARTEX IOC Feed |
| az0_vpn_ip | `GPL-3.0` | https://github.com/az0/vpn_ip |
| binarydefense | `LicenseRef-BinaryDefense-Banlist-NC` | https://binarydefense.com/banlist.txt |
| caida_asorg | `LicenseRef-CAIDA-AUA` | https://www.caida.org |
| codelake | `LicenseRef-Codelake-FreeUse` | https://feeds.codelake.dev |
| codelake_hashes | `LicenseRef-Codelake-FreeUse` | https://feeds.codelake.dev |
| cps_collected_iocs | `MIT` | https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds |
| dataplane | `LicenseRef-Dataplane-NC-Only` | https://dataplane.org |
| dbip_city | `CC-BY-4.0` | https://db-ip.com |
| dnsbunker_cti | `GPL-3.0` | https://github.com/DNSBunker/CTI |
| drb_ra | `CC-BY-NC-SA-4.0` | https://github.com/drb-ra/C2IntelFeeds |
| dshield | `CC-BY-NC-SA-2.5` | https://feeds.dshield.org/block.txt |
| echelon | `LicenseRef-EchelonLabs-ResearchFree` | https://echelonlabs.co |
| emerging_threats | `BSD-3-Clause` | https://rules.emergingthreats.net |
| gaoyifan_china_operator_ip | `MIT` | https://github.com/gaoyifan/china-operator-ip |
| geolite_city | `LicenseRef-MaxMind-GeoLite2-EULA` | https://www.maxmind.com |
| gorkemgun_sgb_blocklist | `MIT` | https://github.com/gorkemgun/sgb-blocklist |
| honyport | `LicenseRef-IPRadar-SelfCollected` | https://github.com/steponeerror/ip-radar |
| infra_services | `LicenseRef-IPRadar-Curated` | https://github.com/steponeerror/ip-radar |
| insightflare_asn_blocklist | `MIT` | https://github.com/InsightFlare/asn-blocklist |
| ipsum | `Unlicense` | https://github.com/stamparm/ipsum |
| loldrivers | `Apache-2.0` | https://www.loldrivers.io |
| maltrail_mass_scanner | `MIT` | https://github.com/stamparm/maltrail |
| malwarebazaar | `LicenseRef-Abusech-Nonprofit` | https://bazaar.abuse.ch |
| mirage_feed | `CC-BY-4.0` | https://github.com/offseq/mirage-feed<br>Mirage Feed by OffSeq Mirage (https://github.com/offseq/mirage-feed), CC BY 4.0 |
| misakaio_chnroutes2 | `CC-BY-SA-4.0` | https://github.com/misakaio/chnroutes2 |
| myip_ms | `LicenseRef-MyipMs-Copyright-Only` | https://myip.ms |
| netapi | `CC-BY-4.0` | https://netapi.com/compromised-ips/ |
| netapi_domains | `CC-BY-4.0` | https://netapi.com/compromised-urls/<br>NetAPI (https://netapi.com/) |
| netlas_free_iocs | `CC0-1.0` | https://github.com/netlas-io/netlas-free-iocs |
| nordvpn | `MIT` | https://github.com/mthcht/awesome-lists |
| offensive_agency | `CC-BY-4.0` | https://www.offensive.agency<br>Data by ONYPHE (https://www.onyphe.io), published by offensive.agency. Free to use, please credit both. |
| phishdestroy | `CC0-1.0` | https://github.com/phishdestroy/destroylist |
| phishing_database | `MIT` | https://github.com/Phishing-Database/Phishing.Database |
| phishunt | `CC0-1.0` | https://phishunt.io |
| proxyscrape | `MIT` | https://proxyscrape.com |
| ransomware_live | `CC-BY-4.0` | https://www.ransomware.live |
| reportedip | `CC-BY-4.0` | https://reportedip.com |
| rir_abuse | `LicenseRef-RIR-Whois-Terms` | https://www.ripe.net |
| rir_delegated | `LicenseRef-RIR-Whois-Terms` | https://www.nro.net |
| rir_org | `LicenseRef-RIR-Whois-Terms` | https://www.nro.net |
| rtbh | `LicenseRef-UserApproved-SelfHosted` | https://rtbh.com.tr |
| sapics_origin_asn | `PDDL-1.0` | https://github.com/sapics/ip-location-db |
| sapics_user_country | `PDDL-1.0` | https://github.com/sapics/ip-location-db |
| scanner_ranges | `CC0-1.0` | https://github.com/MISP/misp-warninglists |
| second_edge_intel | `CC-BY-4.0` | https://www.second-edge.com/intel.html<br>Threat data from Second Edge (https://www.second-edge.com/intel.html), licensed under CC BY 4.0 |
| sgitf_ai_agents | `LicenseRef-Sgitf-Attribution-Pending` | https://sgitf.org/agents/feeds/ |
| smet_nrd | `CC-BY-4.0` | https://smet.cz/nrd/<br>smet.cz (https://smet.cz/nrd/) |
| spamdomains | `MIT` | https://github.com/tsirolnik/spam-domains-list |
| spamhaus | `LicenseRef-Spamhaus-Drop` | https://www.spamhaus.org/drop/ |
| stopforumspam | `LicenseRef-StopForumSpam-NC` | https://www.stopforumspam.com |
| sw_scanners | `Unlicense` | https://github.com/ShadowWhisperer/IPs |
| sw_threats | `Unlicense` | https://github.com/ShadowWhisperer/IPs |
| threatcluster | `LicenseRef-ThreatCluster-Community` | https://threatcluster.io |
| threatdefence | `MIT` | https://github.com/ThreatDefence |
| threatfox | `LicenseRef-Abusech-Nonprofit` | https://threatfox.abuse.ch |
| turris_greylist | `CC-BY-NC-SA-4.0` | https://view.sentinel.turris.cz/greylist-data/ |
| tweetfeed | `CC0-1.0` | https://github.com/0xDanielLopez/TweetFeed |
| unit42_timely_iocs | `GPL-3.0` | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel |
| urlhaus | `LicenseRef-Abusech-Nonprofit` | https://urlhaus.abuse.ch |
| validin_phish_feed | `MIT` | https://github.com/MikhailKasimov/validin-phish-feed |
| vps_providers | `LicenseRef-IPRadar-Curated` | https://github.com/steponeerror/ip-radar |
| x4bnet_vpn | `MIT` | https://github.com/X4BNet/lists_vpn |
<!-- END GENERATED LICENSE TABLE -->

Feeds that declare no license (`unknown`) and their count change with engine
releases; the CSV `Source:` lines in each artifact always reflect the sources
actually present in that file. This file describes the 2026-12-20 engine
state. When the engine's declarations change, regenerate this table with
`scripts/gen_data_license_table.py` — CI re-checks it against the engine's
master on every push, so a stale table turns the build red instead of
drift silently. Historical note: exports released before 2026-12-20 went
out with a README line saying "no redistribution restrictions"; that
statement is withdrawn and the upstream terms above apply to those exports
too — check the release notes of the day for which sources they contained.
