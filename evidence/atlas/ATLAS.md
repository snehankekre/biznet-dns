# Biznet DNS interception in public RIPE Atlas data

> In this repo: this file was `round2-atlas/ATLAS.md` in my working folder and now lives in `evidence/atlas/`. Included: the CSVs, summaries, `scripts/`, `raw/urls.log` and `raw/receipts/`. Not included: `raw/results/` (80 MB of API responses), `raw/probe_archive/`, `raw/probes_*.json`, the fetch logs and the venv. Every one of those can be fetched again from the URLs in `raw/urls.log` and the commands under Rebuilding. The `from` and `src_addr` fields (probe public and LAN addresses) are stripped from the receipt JSON. Fetch a receipt URL to see the full record.

Compiled 17 Dec 2026 from the public RIPE Atlas API, read-only, no account. All times are UTC unless marked. WIB is UTC+7, WITA is UTC+8.

## Short answer

Every Biznet (AS17451) Atlas probe that answered after 21 Jan 2025 had its UDP/53 queries to the root servers answered by a resolver that calls itself `noc-dev`, `dns-redirect-2` or `dns-btv-redirect` and reports `version.bind` as unbound (1.9.4 until mid-2026, 1.19.2 now). That is 78 of 81 answered monthly samples on 6 probes, Feb 2025 to Dec 2026. Before 21 Jan 2025, 105 of 114 answered samples from Biznet probes were genuine root-server answers, and the other 9 (three probes) carry none of Biznet's strings. Three probes in the Jakarta area switched within one hour of each other on 21 Jan 2025, between 02:17 and 03:11 UTC (09:17 to 10:11 WIB). TCP/53 from the same probes still reaches the real root server.

Biznet is one of several Indonesian ISPs that do this. Link Net (First Media), Telkom, Telkomsel and XL's mobile network also answer UDP/53 queries addressed to K-root on probes in their networks, and Telkom's probes show it as far back as Sept 2014. Indosat, CBN, MyRepublic (none since May 2025), GMedia, XL's FTTH network and Biznet's datacentre network (Biznet Gio) show no ISP-level interception in 2026.

## Method

### Measurements

RIPE Atlas runs built-in DNS measurements from every probe to every root server. I listed the built-in DNS measurements in the documented range and read each definition:

`https://atlas.ripe.net/api/v2/measurements/?id__gte=10001&id__lte=10500&type=dns&page_size=500&fields=id,description,target,target_ip,query_argument,query_class,query_type,protocol,af,interval,start_time,stop_time,status,use_probe_resolver` (saved as `raw/builtin_dns_10001_10500.json`, 70 measurements)

The ones used here, all IPv4, all ongoing since Oct 2011:

| ID | Query | Transport | Target | Interval | Definition |
|---|---|---|---|---|---|
| 10301 | CHAOS TXT `hostname.bind` | UDP | k.root-servers.net (193.0.14.129) | 240 s | https://atlas.ripe.net/api/v2/measurements/10301/ |
| 10201 | CHAOS TXT `version.bind` | UDP | k.root-servers.net | 43200 s | https://atlas.ripe.net/api/v2/measurements/10201/ |
| 10001 | IN SOA `.` | UDP | k.root-servers.net | 1800 s | https://atlas.ripe.net/api/v2/measurements/10001/ |
| 10101 | IN SOA `.` | TCP | k.root-servers.net | 1800 s | https://atlas.ripe.net/api/v2/measurements/10101/ |
| 10309 | CHAOS TXT `hostname.bind` | UDP | a.root-servers.net | 240 s | https://atlas.ripe.net/api/v2/measurements/10309/ |
| 10312 | CHAOS TXT `hostname.bind` | UDP | d.root-servers.net | 240 s | https://atlas.ripe.net/api/v2/measurements/10312/ |

The range also holds `id.server` (10401 to 10416). I did not use it because `hostname.bind` carries the same information at a shorter interval. There are no built-in DoT or DoH measurements in this range, so item 6 of the brief (DoT/853) is not covered by this data.

The queries the probes send carry RD=0 (no recursion desired). The responses echo the RD bit, and none of the decoded responses has it set.

### Probes

- Current Biznet probes: `https://atlas.ripe.net/api/v2/probes/?asn_v4=17451&page_size=500` (19 probes, any status, saved as `raw/probes_as17451.json`).
- All Indonesian probes: `https://atlas.ripe.net/api/v2/probes/?country_code=ID&page_size=1000` and `&page=2` (518 probes, saved as `raw/probes_country_ID*.json`). The API caps a page at 500.
- The probe API only gives a probe's current ASN. For the ASN on each sample date I used RIPE's daily probe archive, one dump per month, from `https://ftp.ripe.net/ripe/atlas/probes/archive/YYYY/MM/YYYYMMDD.json.bz2` (2014-04-01 to 2026-12-01; 2014-01 to 2014-03 do not exist and 2019-02-01 is missing, so the nearest month is used). Only the Indonesian and AS17451 rows are kept, in `raw/probe_archive/`.
- 29 probe IDs sat in AS17451 in at least one monthly snapshot. 25 of them have at least one hostname.bind result on a date when they were in AS17451.
- One probe (25828, Telkom AS17974 in 2014 to 2017) has since left Indonesia and was not in the country list. I fetched it separately for 2014 to 2017 (`*_extra.json`). Eight other probes that left Indonesia were in ASNs outside the comparison set and are not included.

ISP names come from RIPEstat, for example `https://stat.ripe.net/data/as-overview/data.json?resource=AS17451`.

### Sampling

- Monthly: a one-hour window, 00:00 to 01:00 UTC on the 1st of every month from Jan 2014 to Dec 2026, for all 518 Indonesian probes in one request per window. Measurement 10301 (157 windows, including an extra one on 16 Dec 2026) and 10001 (156 windows).
- Key dates only: 10101 (TCP SOA) and 10201 (version.bind, one-day window) on 11 and 12 dates between 2016 and Dec 2026.
- Narrowing: daily windows 1 Jan to 1 Feb 2025 for the Biznet probes active then (`*_bznd.json`), then every result from 21 Jan 2025 00:00 to 22 Jan 2025 01:00 for three probes (`10301_2025-01-21T0000_flip.json`, 1124 results).
- Cross-check against other roots: 10309 (A) and 10312 (D) on 7 dates for the 29 ever-Biznet probes (`*_bzn.json`).

Request template: `https://atlas.ripe.net/api/v2/measurements/<ID>/results/?start=<unix>&stop=<unix>&probe_ids=<comma list>&format=json`. Every request made, with its exact URL, is in `raw/urls.log` (the all-Indonesia URLs carry 518 probe IDs each, so they are long). 432 result requests in total, with a 1.5 s pause between them, plus the six receipt queries below.

### Classification

Each `abuf` (base64 DNS wire format) is decoded with dnspython 2.9.2 (`scripts/decode.py`). Per result (`scripts/classify.py`):

- **genuine**: for hostname.bind, rcode NOERROR, RA=0, and a TXT string in the root operator's naming scheme (K: ends in `.k.ripe.net`, A: `nnnN-xxx` or `rootns-xxx`, D: contains `droot`). For SOA, rcode NOERROR and AA=1. For version.bind, RA=0.
- **intercepted**: any other answer. A root server is authoritative and never offers recursion, so RA=1 alone is enough. Answers with RA=0 and a non-root string (for example `anggur`, `sawo`, `dns-local`, an empty TXT) also count.
- **empty**: NOERROR with RA=0 and no TXT record. No root server answers hostname.bind this way, but nothing proves a resolver answered either, so these are kept apart. They occur on XL Axiata mobile probes in 2015 to 2019 (with AA=1) and on a handful of other probes.
- **noanswer**: timeout or error.

A probe on a sample date is `intercepted` if it has intercepted results and no genuine ones, `mixed` if it has both, `genuine` if it has genuine results and no intercepted ones, `empty` if its only answers were empty, and `noanswer` if nothing came back. I also record the median RTT. An interceptor that answers in under 2 ms is almost certainly inside the probe host's own LAN (a home router or a Pi-hole), and the tables flag those separately.

### Outputs

- `classifications.csv`: one row per probe per sample date per measurement, 20,578 rows. Columns: sample set, measurement, date, probe, ASN that day and its source, label, result counts by class, median RTT, decoded answers.
- `flip_2025-01-21.csv`: every decoded result for the switch-on window, 1124 rows.
- `summary_10301.txt`, `summary_10001.txt`: per-ISP per-year counts.
- `raw/results/*.json`: the API responses, unmodified. `raw/receipts/`: the six short receipt queries below and their responses.
- `scripts/`: `fetch.py`, `probe_archive.py`, `decode.py`, `classify.py`, `summarize.py`, `flip.py`, `build.sh` (rebuilds every CSV from the cached JSON with no network).

Public probe IP addresses are in the raw JSON as the API returns them. They are left out of the CSVs and this file.

## Receipts

Six short queries that reproduce the main claims. Each response is saved in `raw/receipts/rN.json`, and the URLs are in `raw/receipts/URLS.tsv`.

| | What it shows | URL |
|---|---|---|
| r1 | Switch-on, 21 Jan 2025 00:00 to 22 Jan 01:00, three Jakarta probes, hostname.bind to K-root | https://atlas.ripe.net/api/v2/measurements/10301/results/?probe_ids=23473,33512,1002497&start=1737417600&stop=1737507600&format=json |
| r2 | version.bind goes from `BIND` (the real K-root) to `unbound 1.9.4`, 20 to 24 Jan 2025 | https://atlas.ripe.net/api/v2/measurements/10201/results/?probe_ids=23473,33512,1002497,1010039&start=1737331200&stop=1737676800&format=json |
| r3 | Today: `noc-dev` (Jakarta, Surabaya) and `dns-btv-redirect` (Bali), 16 Dec 2026 00:00 to 01:00 | https://atlas.ripe.net/api/v2/measurements/10301/results/?probe_ids=22272,64388,1010039&start=1797379200&stop=1797382800&format=json |
| r4 | Same probes, same hour, SOA over TCP: genuine, AA=1, serial 2026121502 | https://atlas.ripe.net/api/v2/measurements/10101/results/?probe_ids=22272,64388,1010039&start=1797379200&stop=1797382800&format=json |
| r5 | SOA over UDP with RD=0: REFUSED with RA=1, 1 Dec 2026 | https://atlas.ripe.net/api/v2/measurements/10001/results/?probe_ids=22272,64388,1010039&start=1796083200&stop=1796086800&format=json |
| r6 | `unbound 1.9.4` on four probes on 1 Jan 2026 | https://atlas.ripe.net/api/v2/measurements/10201/results/?probe_ids=22272,33512,1002497,1010039,64388&start=1767225600&stop=1767312000&format=json |

Decoded counts from those responses (`venv/bin/python -I scripts/decode.py raw/receipts/rN.json`):

```
r1  23473    319 x noc-dev (RA=1)   54 x ns1.id-jog.k.ripe.net (AA=1)   2 timeouts
    33512    318 x noc-dev          55 x ns1.id-jog.k.ripe.net          1 timeout
    1002497  335 x noc-dev           5 x ns1.id-jog.k.ripe.net         35 timeouts
r2  23473/33512: 2 x BIND (AA=1), then 6 x unbound 1.9.4 (RA=1); 1002497: 6 x unbound 1.9.4; 1010039: 4 x unbound 1.9.4
r3  22272 15 x noc-dev, 64388 15 x noc-dev, 1010039 15 x dns-btv-redirect, all RA=1
r4  all three: NOERROR, AA=1, SOA a.root-servers.net. 2026121502
r5  22272 1 x REFUSED RA=1 + 1 timeout; 64388 2 x REFUSED RA=1; 1010039 2 x REFUSED RA=1
r6  2 x unbound 1.9.4 on each of 22272, 33512, 1002497, 1010039
```

## Biznet

### When it started

The daily samples (00:00 to 01:00 UTC each day) show probes 23473 and 33512, both in Jakarta, getting genuine `ns1.id-jog.k.ripe.net` answers from 1 Jan to 21 Jan 2025, and `noc-dev` with RA=1 from 22 Jan to 1 Feb 2025. Probe 1002497 timed out on every daily sample until 21 Jan and returned `noc-dev` from 22 Jan.

The full 25-hour window (r1, `flip_2025-01-21.csv`):

| Probe | First intercepted answer (UTC) | Genuine again (UTC) | Intercepted from (UTC) |
|---|---|---|---|
| 1002497 | 02:17:24 | 18:25:21 | 18:45:24 |
| 23473 | 03:07:22 | 03:43:24, then 18:23:24 | 03:55:22, then 18:47:22 |
| 33512 | 03:11:36 | 03:43:38, then 18:23:37 | 03:55:35, then 18:47:37 |

So interception came on between 02:17 and 03:11 UTC on 21 Jan 2025 (09:17 to 10:11 WIB). Probes 23473 and 33512 went back to the real K-root together from 03:43 until before 03:55. All three went back from 18:23 to 18:25 until 18:45 to 18:47. After 18:47:37 UTC (01:47 WIB on 22 Jan), all 279 answers in the window are `noc-dev`. Before 02:17, the two answering probes got 33 genuine answers each and nothing else. Reversions at the same minute on separate home lines point at a change on Biznet's side.

`version.bind` agrees: `BIND` with AA=1 in the window starting 20 Jan 2025, `unbound 1.9.4` with RA=1 in the window starting 23 Jan 2025 (r2).

### Before and after, all Biznet probes

Measurement 10301, monthly samples, only dates when the probe was in AS17451:

| Period | Probe-samples | Probes | Genuine | Intercepted | No answer | Carrying Biznet's identity strings |
|---|---|---|---|---|---|---|
| up to 1 Jan 2025 | 360 | 22 | 105 (11 probes) | 9 (3 probes) | 246 | 0 |
| 1 Feb 2025 to 16 Dec 2026 | 90 | 7 | 3 (2 probes) | 78 (6 probes) | 9 | 78 |

The UDP SOA measurement (10001), judged by the AA flag only, gives the same split: 101 genuine and 11 intercepted before, 3 genuine and 81 intercepted after. The 3 genuine samples after the switch are the same three probe-dates in both measurements.

The 9 intercepted samples before 2025 carry none of Biznet's strings. Probe 29257 (tagged `wireless-isp`, Madiun area, Dec 2016 to Apr 2017) got NOTIMP with RA=1 at about 3 ms. Probe 61558 got NOTIMP at 1.2 ms in one sample (Apr 2023). Probe 1006348 got REFUSED or NOTIMP in Jun to Oct 2024, mostly at 1.1 ms. Those RTTs and answers fit an interceptor inside the probe host's network, or a reseller's, more than Biznet's.

After the switch, every one of the 6 probes that answered hostname.bind returned Biznet's identity at least once. The seventh, 1011447 (an OPNsense homelab), never answered CHAOS queries but its UDP SOA was intercepted (RA=1) in every month from Jul to Dec 2025.

### Per probe

Samples are monthly 10301 results on dates when the probe was in AS17451.

| Probe | Samples | Before 21 Jan 2025: genuine / intercepted / no answer | After: genuine / intercepted / no answer |
|---|---|---|---|
| 16120 | 2017-07 to 2023-11 (14) | 9 / 0 / 5 | 0 / 0 / 0 |
| 21718 | 2021-03 to 2023-03 (23) | 0 / 0 / 23 | 0 / 0 / 0 |
| 22272 | 2022-09 to 2026-12 (38) | 0 / 0 / 21 | 1 / 16 / 0 |
| 22603 | 2017-09 to 2018-11 (14) | 0 / 0 / 14 | 0 / 0 / 0 |
| 23473 | 2016-01 to 2025-06 (84) | 29 / 0 / 52 | 0 / 3 / 0 |
| 23761 | 2018-06 to 2018-07 (2) | 0 / 0 / 2 | 0 / 0 / 0 |
| 27438 | 2018-05 (1) | 0 / 0 / 1 | 0 / 0 / 0 |
| 29257 | 2016-12 to 2017-04 (4) | 0 / 4 / 0 | 0 / 0 / 0 |
| 33413 | 2017-09 to 2024-02 (69) | 20 / 0 / 49 | 0 / 0 / 0 |
| 33437 | 2018-07 to 2018-11 (2) | 1 / 0 / 1 | 0 / 0 / 0 |
| 33512 | 2017-08 to 2026-09 (98) | 29 / 0 / 54 | 0 / 13 / 2 |
| 33513 | 2018-07 (1) | 0 / 0 / 1 | 0 / 0 / 0 |
| 35521 | 2019-09 to 2019-12 (2) | 1 / 0 / 1 | 0 / 0 / 0 |
| 35522 | 2018-08 (1) | 0 / 0 / 1 | 0 / 0 / 0 |
| 35523 | 2018-08 (1) | 0 / 0 / 1 | 0 / 0 / 0 |
| 51557 | 2022-10 to 2024-05 (3) | 3 / 0 / 0 | 0 / 0 / 0 |
| 61558 | 2023-02 to 2023-05 (4) | 1 / 1 / 2 | 0 / 0 / 0 |
| 64388 | 2026-08 to 2026-12 (5) | 0 / 0 / 0 | 0 / 5 / 0 |
| 1001533 | 2021-03 (1) | 0 / 0 / 1 | 0 / 0 / 0 |
| 1002497 | 2023-08 to 2026-09 (38) | 8 / 0 / 10 | 2 / 18 / 0 |
| 1003256 | 2021-12 (1) | 0 / 0 / 1 | 0 / 0 / 0 |
| 1006030 | 2023-08 (1) | 1 / 0 / 0 | 0 / 0 / 0 |
| 1006348 | 2023-11 to 2024-11 (13) | 3 / 4 / 6 | 0 / 0 / 0 |
| 1010039 | 2025-02 to 2026-12 (24) | 0 / 0 / 0 | 0 / 23 / 1 |
| 1011447 | 2025-07 to 2025-12 (6) | 0 / 0 / 6 | 0 / 0 / 6 (UDP SOA intercepted all 6) |

The probes with data after the switch, with metadata from the probe API (location is Atlas's public, rounded coordinates):

| Probe | Area | User tags | Status today | Notes |
|---|---|---|---|---|
| 22272 | Surabaya | dsl, home, nat | Connected | Telkom (AS17974, then AS7713) 2015 to 2020, Biznet from Sept 2022, AS38060 Feb to Jul 2025, Biznet again from Aug 2025. `noc-dev` on K-root every month Aug 2025 to Dec 2026 except Nov 2026 (genuine, `ns1.id-sub.k.ripe.net`). |
| 23473 | Jakarta | fibre, home, datacentre, core, noc, isp, ftth | Abandoned (last seen Jun 2025) | Genuine id-jog/id-jkt in every answered sample Dec 2021 to 21 Jan 2025 (no answer Jul 2023 to Jan 2024), then `noc-dev`. |
| 33512 | Jakarta | fibre, home, ipv6-tunnel | Connected, no DNS results since Oct 2026 | Genuine in every answered sample Dec 2021 to 21 Jan 2025, then `noc-dev`. |
| 1002497 | Jakarta area (Depok) | none | Disconnected Sept 2026 | `noc-dev` from 21 Jan 2025, `dns-redirect-2` Oct 2025 to Jan 2026, `dns-btv-redirect` Jun to Sept 2026, genuine `ns1.id-dep.k.ripe.net` in Mar and Apr 2026. |
| 1010039 | Bali (Gianyar) | fibre, home, nat, double-nat | Connected | First connected 22 Jan 2025, the day after the switch. Intercepted in every answered sample: `noc-dev` and `dns-redirect-2` alternating until May 2026, `dns-btv-redirect` from Jun 2026. |
| 64388 | Jakarta | none | Connected | First connected 31 Jul 2026. `noc-dev` in every sample. |
| 1011447 | Jakarta | ftth, homelab, docker, opnsense | Abandoned Dec 2025 | No CHAOS answers. UDP SOA intercepted every month. |

### Identity strings and software versions

- hostname.bind on K-root, Biznet probes, Feb 2025 to Dec 2026, counted in probe-samples: `noc-dev` 54, `dns-redirect-2` 16, `dns-btv-redirect` 12. `dns-btv-redirect` first appears in the 1 Jun 2026 sample. On A-root, `dns-redirect-2` already appears on 1 Feb 2025 (probes 1002497 and 1010039). On 1 Dec 2026, probe 22272 got `noc-dev` from K-root and D-root and `dns-btv-redirect` from A-root in the same hour, so on a single line the name changes with the destination.
- version.bind: `unbound 1.9.4` on every Biznet probe on 23 Jan 2025, 1 Jun 2025 and 1 Jan 2026. On 1 Jun 2026, 1002497 and 1010039 report `unbound 1.19.2` while 22272 and 33512 still report 1.9.4. On 1 Dec and 15 Dec 2026, all three active probes report 1.19.2. Unbound 1.9.4 was released on 3 Oct 2019 and 1.19.2 in March 2024 (NLnet Labs changelog, https://raw.githubusercontent.com/NLnetLabs/unbound/master/doc/Changelog, entries "3 October 2019" and "7 March 2024"). The 1.19.2 string matches what the round-1 home line saw on 17 Dec 2026.
- Non-recursive queries are refused. The built-in SOA query has RD=0. Since Feb 2025 the interceptor answers it with REFUSED and RA=1 in most samples (r5). From Jul to Dec 2025, one probe-sample a month got NOERROR with AA=0 and RA=1 instead. A real root answers with AA=1. Anything on a Biznet line that sends RD=0 queries over UDP to authoritative servers, such as a self-hosted recursive resolver, gets REFUSED from the root servers this way.

### TCP is untouched

TCP SOA to K-root (10101) from Biznet probes returned NOERROR with AA=1 on every Biznet sample with an answer on 1 Feb 2025 (4 probes), 1 Jun 2025 (3), 1 Jun 2026 (4), 1 Dec 2026 (3) and 16 Dec 2026 (3, r4), in the same hours that UDP was intercepted.

### Gaps before 2025

Before the switch, most Biznet samples have no UDP answer at all (246 of 360). This is not interception in the sense used here, because nothing answers, and it is destination-specific:

- On 1 Jun 2016, 1 Jun 2018 and 1 Jun 2020, Biznet probes timed out on UDP to K-root while TCP to K-root answered genuinely (RTT 158 to 202 ms, which means a distant K-root instance).
- On 1 Jun 2020 and 1 Oct 2023, the same probes got genuine answers from D-root's Jakarta instances (`jkid1` to `jkid4.droot.maxgigapop.net`, 0.9 to 16 ms) while K-root timed out on all of them and A-root on all but one (16120 on 1 Oct 2023).
- On 1 Oct 2023, TCP to K-root also failed, so that stretch (Jul 2023 to Jan 2024, all Biznet probes) looks like loss of reachability to K-root.

I cannot tell from this data why UDP to K-root failed for years while TCP worked.

## Other Indonesian ISPs

hostname.bind to K-root (10301), monthly samples, probes grouped by their ASN on each date. "Answered" counts probes with at least one answer that year. "Intercepted" counts probes with at least one intercepted sample that year. "<2 ms" is the subset whose interceptor answered in under 2 ms, likely inside the probe host's LAN.

### 2026

| ISP (ASN) | Probes answered | Intercepted | of which <2 ms | Interceptor answer |
|---|---|---|---|---|
| Biznet (17451) | 5 | 5 | 0 | `noc-dev` / `dns-redirect-2` / `dns-btv-redirect`, RA=1; version.bind unbound |
| Link Net / First Media (23700) | 5 | 5 | 1 | REFUSED, RA=1 (one probe NOTIMP at 1.3 ms) |
| Telkom (7713) | 6 | 4 | 0 | REFUSED, RA=1 |
| Telkomsel (23693) | 2 | 2 | 0 | REFUSED, RA=1 |
| XL Axiata mobile (24203) | 1 | 1 | 0 | REFUSED, RA=1 |
| XL Axiata FTTH (139994) | 4 | 1 | 1 | NOTIMP, RA=1 |
| Kings Network (45725) | 2 | 1 | 1 | NOTIMP, RA=1 |
| Indosat (4761) | 4 | 0 | 0 | |
| MyRepublic (63859) | 4 | 0 | 0 | |
| CBN (4787) | 1 | 0 | 0 | |
| CBN Broadband (135478) | 3 | 0 | 0 | |
| GMedia (55666) | 5 | 0 | 0 | |
| TMD (141067) | 4 | 0 | 0 | |
| Bali Fiber (136119) | 3 | 0 | 0 | |
| Biznet Gio, datacentre (133800) | 2 | 0 | 0 | |
| All other Indonesian ASNs | 116 | 11 | 10 | mixed |

On the single sample of 16 Dec 2026, 114 Indonesian probes answered and 14 were intercepted: Biznet 3 of 3, Link Net 3 of 3, Telkomsel 2 of 2, Telkom 1 of 3, Kings 1 of 2, and 4 probes in other ASNs, 3 of them at 0.8 to 1.1 ms. One more probe got an empty answer at 1.2 ms.

### History

| ISP | Earliest intercepted sample (ISP-level, RTT 2 ms or more) | Pattern |
|---|---|---|
| Telkom (AS17974, IndiHome era) | 1 Sept 2014, probe 19489 | 1 of 1 probes in 2014, 5 of 7 in 2016, 12 of 14 in 2017, 11 of 12 in 2018 (these counts include 2, 2 and 3 probes under 2 ms) |
| Telkom (AS7713) | 1 Apr 2018, probe 18845 | Every answering probe intercepted 2019 to 2021 and 2024 to 2025, apart from the 1 Aug 2025 sample, when three probes (1006029, 50271, 60058) got genuine answers and were intercepted again the next month. In 2026, 50462 is genuine from Feb, 1006029 from Mar, and 1016297 in every sample since its first in Aug. |
| XL Axiata mobile | 1 Feb 2022, probe 30240 | 2015 to 2019: every answering probe (1 to 4 a year) got an empty authoritative answer (NOERROR, AA=1, RA=0, no TXT, 29 to 100 ms), which no K-root instance sends. Possibly a local copy of the root zone answering on K-root's address, unverified. 2022 to 2024 and 2026: REFUSED with RA=1 on the one answering probe. |
| Biznet | 21 Jan 2025 (Biznet's strings) | Genuine where answered until 21 Jan 2025, intercepted since |
| MyRepublic | 1 May 2017, probe 30230 | Every answering probe intercepted 2017 to 2020, with resolver names `JKT-NDC-DNS-01/02`, `JKT-CSF-UCS2`, `csf-ucs-unbound-01..03`, `ndc-dns-0N.novalocal`. Last intercepted samples: Jun 2024 (1008263) and May 2025 (1006035, a mix of genuine and `bsd-dns-01..05`, `idc-dns01` at 2.9 ms). Genuine on all 4 probes in 2026. |
| Link Net / First Media | 1 Oct 2019, probe 25497 | Genuine on 1 to 3 probes a year 2015 to 2018. Every answering probe intercepted 2020 to 2026 (3 to 7 probes a year). |
| Kings Network | 1 Nov 2019, probe 29296 | NOTIMP; one probe intercepted 2020 to 2026, mostly under 2 ms |
| Telkomsel | 1 Aug 2025, probe 62126 | Before 2025 the probes either timed out (2017 to 2019, 2021, 2024) or answered genuinely (2020, 2023). Intercepted on both probes in 2026. |
| Indosat | none | 1 to 5 probes a year 2015 to 2019 and 2023 to 2026, all genuine |
| CBN | one sample, Nov 2023, probe 1006010 | Otherwise genuine 2014 to 2026 |

Across all Indonesian probes, the number of probes with an intercepted sample, split by RTT, per year (answered / intercepted at 2 ms or more / intercepted under 2 ms): 2015: 54 / 1 / 2. 2017: 101 / 20 / 6. 2019: 80 / 13 / 7. 2021: 68 / 18 / 7. 2023: 111 / 24 / 14. 2025: 152 / 24 / 16. 2026: 168 / 18 / 14. Full table: `summary_10301.txt`.

Biznet's interceptor is the only one in this set that names itself today. Telkom, Telkomsel, Link Net and XL mobile answer CHAOS queries with REFUSED, and Kings with NOTIMP. That hides the software, and the RA=1 flag still shows a recursive resolver answered. MyRepublic's resolvers named themselves until 2024.

## Proven

1. Measurement 10301 sends CHAOS TXT `hostname.bind` over UDP from each probe to 193.0.14.129 (K-root) every 240 s, with RD=0. Measurement 10101 sends SOA `.` over TCP to the same server. [definitions above, r1, r4]
2. On every Biznet probe that answered after 21 Jan 2025 (6 probes for hostname.bind, 7 for UDP SOA), the UDP answers to K-root came from a recursive resolver (RA=1) that names itself `noc-dev`, `dns-redirect-2` or `dns-btv-redirect`. 78 of 81 answered probe-samples on hostname.bind, Feb 2025 to Dec 2026. [classifications.csv, r3]
3. The same resolver reports `version.bind` as `unbound 1.9.4` from 23 Jan 2025 to at least 1 Jan 2026 and `unbound 1.19.2` from 1 Jun 2026 (two probes) and on all probes from 1 Dec 2026. [r2, r6, classifications.csv]
4. The interception came on between 02:17 and 03:11 UTC on 21 Jan 2025 on three Jakarta-area probes, reverted on two of them from 03:43 to before 03:55 and on all three from about 18:23 to 18:45, and every answer after 18:47 UTC that day was intercepted. [r1, flip_2025-01-21.csv]
5. Before 21 Jan 2025, 11 Biznet probes got genuine K-root answers in 105 monthly samples between Jul 2017 and Jan 2025, and none of the 360 samples from that period carries Biznet's identity strings. [classifications.csv]
6. The interception is in place in Jakarta, Depok, Surabaya and Bali (Gianyar), on probes that the owners tag as home fibre and home DSL. [probe API, r3]
7. TCP/53 to K-root from the same probes in the same hours gets the genuine root answer (AA=1, current root serial). [r4, 10101 rows in classifications.csv]
8. The interceptor refuses non-recursive (RD=0) UDP queries for the root SOA. A real root server answers them authoritatively. [r5, 10001 rows]
9. Link Net, Telkom, Telkomsel and XL Axiata mobile also answer UDP/53 queries addressed to K-root on probes in their networks in 2026 (5 of 5, 4 of 6, 2 of 2 and 1 of 1 answering probes), with REFUSED and RA=1. Telkom probes show the same pattern from Sept 2014, Link Net from Oct 2019, XL mobile from Feb 2022 and Telkomsel from Aug 2025. [summary_10301.txt]
10. Indosat, CBN, CBN Broadband, GMedia, TMD, Bali Fiber, MyRepublic and Biznet Gio probes show no ISP-level interception in 2026. [summary_10301.txt]

## Not proven, and caveats

- **Sample size.** After the switch, Biznet has 7 probes with data and 3 active today. They cover Jakarta, Depok, Surabaya and Bali. That is consistent with a network-wide policy and does not prove one.
- **Sparse sampling.** Each month is one hour on the 1st. Only January 2025 was narrowed down to the day and the minute. A short earlier trial, or a gap between monthly samples, would not show up. The 2016 to 2017 samples for probe 29257 and the 2023 to 2024 samples for 61558 and 1006348 show intercepted answers without Biznet's strings, mostly under 2 ms, which I attribute to the probe hosts' networks or a reseller. That attribution is an inference.
- **ASN by date** comes from one archive snapshot per month. A probe that changed ISP mid-month is attributed to the ISP on the 1st.
- **Line type.** Atlas tags are set by probe owners and are optional. 23473 is tagged both `home` and `datacentre, core, noc, isp`, which could mean a Biznet staff or NOC line. 64388 and 1002497 carry no user tags. Business lines, VPNs or a local resolver cannot be ruled out per probe, though RA=1 with Biznet's hostnames and a 2 to 30 ms RTT puts the resolver inside Biznet, consistent with round 1 (about seven hops away).
- **Genuine answers after the switch.** 1002497 got genuine answers from `ns1.id-dep.k.ripe.net` in Mar and Apr 2026 (5 ms RTT), and 22272 from `ns1.id-sub.k.ripe.net` in Nov 2026 (21 ms). The same probes were intercepted in the months either side. Why those flows escaped is unknown. Round 1 found that the interceptor only catches packets routed past its hop, and a nearby K-root instance on a different path would fit that, but this is unverified.
- **Destination coverage.** On 1 Feb 2025, A-root timed out for 23473 and 33512 while K-root and D-root were intercepted for the same probes. Atlas only tests root servers here, so this data says nothing about 1.1.1.1, 8.8.8.8 or other destinations. Round 1 covers those for one line.
- **Pre-2025 timeouts.** Biznet probes timed out on UDP to K-root (and often A-root) for long stretches in 2016 to 2021 and Jul 2023 to Jan 2024, while TCP to K-root and UDP to D-root worked on the dates checked. The cause is unknown. A middlebox that dropped some UDP/53 flows would fit, and so would routing problems, so I do not count these as interception.
- **What the names mean.** `noc-dev`, `dns-redirect-2` and `dns-btv-redirect` are strings the resolver returns. Nothing in Atlas says what they stand for or how many machines are behind them.
- **Blocking.** Atlas built-ins do not query blocked domains, so this data says nothing about when the Safesurf block page (202.169.44.80) started. It also does not test DoT or DoH.
- **Other ISPs.** Telkom's two genuine probes in 2026 (50462 from Feb, 1016297 from Aug) were not investigated. "REFUSED with RA=1" shows a recursive resolver answered in place of the root. It does not identify the software.
- **Probe IP history.** I did not map each result's source address to an ASN. The archive ASN was used throughout.

## Rebuilding

```
cd ~/Downloads/biznet-dns-investigation/round2-atlas
python3 -m venv venv && venv/bin/pip install dnspython requests
venv/bin/python -I scripts/probe_archive.py          # monthly probe archive (network)
xargs venv/bin/python -I scripts/fetch.py 10301 3600 < scripts/dates_monthly.txt   # (network)
xargs venv/bin/python -I scripts/fetch.py 10001 3600 < scripts/dates_monthly.txt   # (network)
scripts/build.sh                                     # all CSVs from cached JSON, no network
```

The 10101, 10201, daily, flip and A/D-root fetches are listed with their exact URLs in `raw/urls.log`.
