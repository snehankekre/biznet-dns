# Biznet DNS interception

Biznet (AS17451), a home fibre ISP in Indonesia, answers plain DNS queries sent over UDP port 53 to outside servers itself. Every routed outside address I tried was intercepted, 69 in all, and the exceptions were Biznet's published resolvers, the two Biznet routers before the interception point, and addresses with no route. Ask 1.1.1.1, 8.8.8.8, a root server, or 192.0.2.1 (a reserved address with no server behind it), and the reply comes from one unbound resolver inside Biznet that calls itself `dns-btv-redirect`. It forges the source address of whichever server you asked. TCP port 53 and encrypted DNS still reach the real servers.

Public RIPE Atlas data dates the switch-on to 21 January 2025, between 02:17 and 03:11 UTC (09:17 to 10:11 WIB). Before that day, Biznet probes got genuine root-server answers.

This repo holds the raw evidence from two rounds of tests on my Biznet Home line in Bali on 17 December 2026, the RIPE Atlas analysis, and a script you can run on any network to check whether your DNS is intercepted.

Write-up: https://snehankekre.com/posts/biznet-dns-interception

## Check your own line

`check.sh` is a POSIX shell script for macOS and Linux. It needs `dig`. It uses `curl` for an optional DNS-over-HTTPS comparison and `nc` (or `curl`) for the port 853 test, and skips those parts if they are missing. It needs no root, installs nothing and writes nothing. It sends 14 DNS queries (one of them over HTTPS) and four TCP connects, all read-only.

```
sh check.sh
```

`dig` ships with macOS. On Debian or Ubuntu it is in `dnsutils`, on Fedora in `bind-utils`, on Alpine in `bind-tools`.

`check.sh` runs four tests.

1. Asks `hostname.bind` and `version.bind` (CHAOS TXT) over UDP to 1.1.1.1, 8.8.8.8 and 192.0.2.1, and over TCP to 1.1.1.1 and 8.8.8.8. Any reply from 192.0.2.1 means something on the path answers for addresses that have no server. A name over UDP that differs from the TCP answer means the UDP query went somewhere else.
2. Asks a.root-servers.net (198.41.0.4) for `example.com` over UDP. A root server never offers recursion, so a reply with the RA flag set came from a resolver.
3. Asks 8.8.8.8 for `TXT o-o.myaddr.l.google.com` over UDP and TCP, and over DoH if `curl` is present. Google's authoritative servers reply with the address of whoever asked them, so this shows which resolver did the work.
4. Tries TCP port 853 (DNS over TLS) on 1.1.1.1, 9.9.9.9, 8.8.8.8 and 94.140.14.14, with a 3-second timeout. This does not affect the verdict. It tells you whether encrypted DNS is open to you.

It prints `INTERCEPTED` with the interceptor's name, if it gives one, or `NOT INTERCEPTED`, followed by the lines that decided it. The exit status is 1 for intercepted, 0 for not intercepted and 2 if `dig` is missing.

A positive result means something between you and the internet answers UDP/53. That could be your ISP, your router (some have a DNS redirect setting), or a local filter such as a Pi-hole with a redirect rule. Running it from a second network separates those.

Output on my Biznet line, 17 Dec 2026, 23:49 WITA (my subnet masked):

```
1. Server identity (CHAOS TXT). The same name on UDP for every address means one machine answers for all of them.
  udp  1.1.1.1          hostname.bind  NOERROR   "dns-btv-redirect"
  udp  8.8.8.8          hostname.bind  NOERROR   "dns-btv-redirect"
  udp  192.0.2.1        hostname.bind  NOERROR   "dns-btv-redirect"
  tcp  1.1.1.1          hostname.bind  REFUSED   -
  tcp  8.8.8.8          hostname.bind  SERVFAIL  -
  udp  1.1.1.1          version.bind   NOERROR   "unbound 1.19.2"
  udp  8.8.8.8          version.bind   NOERROR   "unbound 1.19.2"
  udp  192.0.2.1        version.bind   NOERROR   "unbound 1.19.2"
  tcp  1.1.1.1          version.bind   REFUSED   -
  tcp  8.8.8.8          version.bind   SERVFAIL  -

2. example.com A over UDP to a.root-servers.net (198.41.0.4). A root server never offers recursion, so RA must be off.
  udp  198.41.0.4       status NOERROR, flags [qr rd ra], answer 172.66.147.243 104.20.23.154

3. Who reaches Google's authoritative servers when you ask 8.8.8.8 (TXT o-o.myaddr.l.google.com).
  udp  "2404:8000:11:2:250:56ff:fea4:8e7c"
  tcp  "edns0-client-subnet 112.78.x.0/24" "172.253.84.208"
  doh  edns0-client-subnet 112.78.x.0/24 74.114.28.21  (Google over HTTPS, for comparison)

4. TCP port 853 (DNS over TLS). Informational: if these connect, encrypted DNS is an option on this line.
  1.1.1.1        853/tcp open
  9.9.9.9        853/tcp open
  8.8.8.8        853/tcp open
  94.140.14.14   853/tcp open

VERDICT: INTERCEPTED. The interceptor calls itself dns-btv-redirect.
Evidence:
  - UDP/53 to 192.0.2.1, a reserved address with no server, got a reply (NOERROR, hostname.bind "dns-btv-redirect").
  - hostname.bind from 1.1.1.1 is "dns-btv-redirect" over UDP and empty over TCP.
  - hostname.bind from 8.8.8.8 is "dns-btv-redirect" over UDP and empty over TCP.
  - a.root-servers.net (198.41.0.4) replied over UDP with the RA flag set and an answer (172.66.147.243 104.20.23.154). The real root returns a referral without RA.
  - Over UDP, Google's authoritative servers were reached from "2404:8000:11:2:250:56ff:fea4:8e7c". Over TCP, from Google's resolver ("edns0-client-subnet 112.78.x.0/24" "172.253.84.208").
Something on your path (your router, a local DNS filter, or your ISP) answers UDP/53 itself.
To find out which, run this again from another network or with your router's DNS redirect off.
```

The UDP answer for Google came from 2404:8000::/32, which is Biznet's IPv6 block. Its last 64 bits are an EUI-64 address with the OUI 00:50:56, which belongs to VMware.

## Layout

```
check.sh              the check above
evidence/round1/      tests T01 to T20, 17 Dec 2026, 22:10 to 22:30 WITA
  EVIDENCE.md         findings per test, then Proven and Not proven
  logs/               raw output per test: timestamp, exact command, full output
  blockpage/          the Safesurf block page as served
  *.sh, *.py          the scripts the tests ran
evidence/round2/      tests T21 to T37, 17 Dec 2026, 22:40 to 23:44 WITA
  EVIDENCE2.md
  logs/               includes text dumps of the packet captures
  scripts/
evidence/round3/      tests T38 to T50, 18 Dec 2026, 18:34 to 19:30 WITA, after Biznet was asked for comment
  EVIDENCE3.md
  logs/               includes a snapshot of the weekend sampler log
  scripts/
evidence/regulation/  the 2015 ministry letter that orders DNS redirection, with sources
evidence/atlas/       public RIPE Atlas data, Jan 2014 to Dec 2026
  ATLAS.md
  classifications.csv one row per probe, sample date and measurement (20,578 rows)
  flip_2025-01-21.csv every decoded result in the 25 hours around the switch-on
  summary_*.txt       per-ISP, per-year counts
  scripts/            fetch, decode, classify, summarise
  raw/urls.log        every API request made, with its exact URL
  raw/receipts/       the six receipt queries below and their responses
```

Each evidence file starts with a note on what was left out of this repo and why.

## What the evidence shows

Test numbers (T01 to T50) refer to `evidence/round1/EVIDENCE.md`, `evidence/round2/EVIDENCE2.md` and `evidence/round3/EVIDENCE3.md`. Receipts (r1 to r6) refer to `evidence/atlas/ATLAS.md`.

### Proven

1. Biznet answers UDP/53 sent to any routed destination tried, including web servers that run no DNS service, authoritative-only servers such as a.root-servers.net, and the reserved address 192.0.2.1. One cache answers for all of them. The TTL falls by one second per second across different destination addresses. [T01, T02]
2. The interceptor identifies itself as `unbound 1.19.2`, hostname `dns-btv-redirect`. [T02, T24]
3. One host forges every intercepted reply. Replies claiming ten unrelated source addresses share one IP TTL (57) and one IP ID counter. It sits about seven hops from my laptop, five past the ONT, inside Biznet. [T10, T16, T37]
4. Only UDP with destination port 53 is caught. TCP/53 reaches the real servers unmodified, and DNS on other UDP ports to 8.8.8.8 is untouched. [T01, T04, T05, T08]
5. Unique names sent over UDP to 8.8.8.8 or 1.1.1.1 reach the authoritative server only from 17 Biznet addresses with PTRs `dns-cache1b` to `dns-cache1j` and `dns-cache2a` to `dns-cache2j.biz.net.id`. Over TCP and DoT they arrive from Google and Cloudflare. [T27]
6. A UDP query addressed to a domain's own authoritative server never arrives there. The interceptor answers it, non-authoritatively, while claiming the authoritative server's address. Over TCP the query arrives from my line's public NAT address, byte for byte as sent. [T29]
7. Blocked names get 202.169.44.80, which redirects to Biznet's "Safesurf" page citing Law 36/1999 on Telecommunications, Article 21. Biznet's published resolvers and the ONT's resolver return the same block address. [T05, T06, T25, T31]
8. The interceptor replaces the resolver you chose. AdGuard's filtering (`doubleclick.net` to 0.0.0.0) disappears on UDP/53 to AdGuard's address and comes back over TCP/53 and DoT. [T04, T11]
9. The interceptor validates DNSSEC but never sets AD. A query on its own is handled as the CD bit asks (unvalidated answer with CD, SERVFAIL without), but a second query for the same name within about one to two seconds gets the first query's result whatever its own CD bit says, so a query without CD can receive bogus, unvalidated data. [T43] It serves TTLs up to 3600 where the authoritative TTL is 60 to 1800, HTTPS and ECH records included. ECH configs pass through byte for byte. [T07, T08, T23]
10. It strips the client's EDNS options (ECS, NSID, cookie, unknown options), refuses RD=0 queries and UDP zone transfers, and answers ANY from its cache. One query can be resolved upstream from two to five cache addresses at once. [T24, T28]
11. Answers larger than 1232 bytes come back empty with TC set, even when the client offers a 4096-byte buffer (tested from 1237 to 4856 bytes), and the client's TCP retry reaches the real resolver. [T22, T46, T50]
12. NXDOMAIN is passed through unchanged, and none of the tested DNS-provider or VPN-provider domains are DNS-blocked. [T05]
13. UDP/53 to Biznet's published resolvers (203.142.72.98, 182.253.196.238) is not intercepted. [T25]
14. No HTTP Host-header, TLS SNI or QUIC SNI filtering was seen for ten DNS-blocked names. pornhub.com (66.254.114.41) and bet365.com (5.226.179.10) are also dropped at the IP level. [T20, T32, T33, T34]
15. Between 22:15 and 22:19 WITA, TCP/853 to five AdGuard addresses failed from my laptop and router while TCP/443 to the same addresses worked, and AdGuard DoT worked from Kuala Lumpur in the same minutes. From 22:40 to 23:39, TCP connects to AdGuard on 853 and 443 succeeded in all 31 rounds from both, and AdGuard DoT returned its filtered answer 31 times out of 31. AdGuard DoQ worked at 22:49. [T09, T11, T13, T15, T21, T35]
16. On RIPE Atlas, every Biznet probe that answered after 21 Jan 2025 had its UDP/53 queries to K-root answered by a resolver naming itself `noc-dev`, `dns-redirect-2` or `dns-btv-redirect` (78 of 81 answered monthly samples, 6 probes, Jakarta, Depok, Surabaya and Bali). TCP to K-root from the same probes in the same hours got the genuine root answer. [r3, r4, ATLAS.md]
17. The switch came on between 02:17 and 03:11 UTC on 21 Jan 2025 on three Jakarta-area probes, flickered off twice that day, and every answer after 18:47 UTC was intercepted. `version.bind` went from `BIND` (the real K-root) to `unbound 1.9.4` within days. Before that date, 105 monthly samples on 11 Biznet probes got genuine root answers and none carried Biznet's names. [r1, r2, r6]
18. Link Net (First Media), Telkom, Telkomsel and XL Axiata mobile also intercept UDP/53 to K-root on probes in their networks in 2026, answering REFUSED with RA set. Indosat, CBN, MyRepublic, GMedia and Biznet's datacentre network (Biznet Gio) show no ISP-level interception in 2026. [summary_10301.txt]

### Not proven

- Whether the AdGuard DoT failure from 22:15 to 22:19 was a deliberate port block. It lifted by itself within 14 minutes and did not recur in the following hour. A degraded, load-balanced path through Cogent to CDN77 Singapore fits the data as well. [T13, T18, T21]
- That the interceptor runs on VMware. This rests on the 00:50:56 OUI in its IPv6 addresses. [T02, T37]
- That unbound is configured with `cache-min-ttl: 3600`. Inferred from served TTLs. [T08]
- Why the interceptor catches some destinations and not others. 192.0.2.1 is caught. 198.51.100.1 and 112.78.100.100 (PT Cyber Network Indonesia's, not announced in BGP) are not, and both fall into a 202.169.59.77/.78 loop at hop 5. Round 3 found 69 of 99 destinations intercepted. The rest were unannounced addresses in the same loop or Biznet routers before the interception hop. Interception at one hop, for packets routed past it, fits. Biznet's routing tables were not seen. [T01, T18, T37, T42, T44]
- That two routes divert UDP/53 to one front end. Destinations split by latency (21 and 33 ms in T37, 27 and 39 ms in T48) while replies share one IP ID counter. The catch hop does not follow the latency split. On 18 Dec 8.8.8.8 was caught at hop 7 while staying in the slower group, and each hop probe is a new flow, so load balancing across paths of different length can explain 7 and 8. [T37, T38, T48]
- That Biznet source-NATs traffic to AdGuard. Round 1 claimed it, and round 2 withdrew it. AdGuard sends ECS 203.142.82.0/24 for my line, but the reported address changes per query and once named a Biznet mail host. [T03, T36]
- Whether one subscriber's CD query can hand bogus data to another. The timing effect in T43 was seen from one line only.
- Query logging or replay. Unique names drew no second query within about an hour of sending (round 2) or within 18 minutes (round 3, still being polled). Passive collection, or a replay that never reaches the authoritative server, would not show up. [T30]
- That interception is network-wide, from the measurements alone. Atlas covers 7 Biznet probes after the switch in four cities, which is consistent with a network-wide policy and does not prove one. Monthly samples are one hour each. [ATLAS.md] Biznet said on 24 December 2026 that the policy applies to all its customers. Its full reply is in the [write-up](https://snehankekre.com/posts/biznet-dns-interception#right-of-reply).
- What `noc-dev`, `dns-redirect-2` and `dns-btv-redirect` mean, and how many machines sit behind them.
- Whether a rule in force today requires this. A 2015 letter from the communications minister told network operators to redirect all customer DNS traffic by 31 May 2015. I found no later order that repeats or withdraws it, and Biznet did not cite it in its reply of 24 December 2026. [evidence/regulation]
- Not tested: IPv6 (my line has none), source ports below 1024, HTTP/3 requests beyond the handshake, and rate limits above 50 queries in 2 ms.

## Reproduce the RIPE Atlas receipts

These six URLs query the public RIPE Atlas API. They need no account and return JSON. Each result carries an `abuf`, the DNS reply in base64 wire format. `evidence/atlas/scripts/decode.py` decodes a saved response (`python3 -I evidence/atlas/scripts/decode.py FILE`, needs dnspython).

| | What it shows | URL |
|---|---|---|
| r1 | Switch-on, 21 Jan 2025 00:00 to 22 Jan 01:00 UTC, three Jakarta probes, hostname.bind to K-root | https://atlas.ripe.net/api/v2/measurements/10301/results/?probe_ids=23473,33512,1002497&start=1737417600&stop=1737507600&format=json |
| r2 | version.bind changes from `BIND` (real K-root) to `unbound 1.9.4`, 20 to 24 Jan 2025 | https://atlas.ripe.net/api/v2/measurements/10201/results/?probe_ids=23473,33512,1002497,1010039&start=1737331200&stop=1737676800&format=json |
| r3 | `noc-dev` (Jakarta, Surabaya) and `dns-btv-redirect` (Bali), 16 Dec 2026 00:00 to 01:00 UTC | https://atlas.ripe.net/api/v2/measurements/10301/results/?probe_ids=22272,64388,1010039&start=1797379200&stop=1797382800&format=json |
| r4 | Same probes, same hour, SOA over TCP: genuine, AA=1, serial 2026121502 | https://atlas.ripe.net/api/v2/measurements/10101/results/?probe_ids=22272,64388,1010039&start=1797379200&stop=1797382800&format=json |
| r5 | SOA over UDP with RD=0: REFUSED with RA=1, 1 Dec 2026 | https://atlas.ripe.net/api/v2/measurements/10001/results/?probe_ids=22272,64388,1010039&start=1796083200&stop=1796086800&format=json |
| r6 | `unbound 1.9.4` on four probes, 1 Jan 2026 | https://atlas.ripe.net/api/v2/measurements/10201/results/?probe_ids=22272,33512,1002497,1010039,64388&start=1767225600&stop=1767312000&format=json |

The copies in `evidence/atlas/raw/receipts/` have the `from` and `src_addr` fields removed, which hold each probe's public and LAN addresses. Everything else is as the API returned it. Fetch a URL above to get the full records. The 80 MB of raw results behind the CSVs are not in this repo. Every request is listed in `evidence/atlas/raw/urls.log`, and `ATLAS.md` describes how to rebuild them.

## What was masked

The line sits behind Biznet's carrier-grade NAT, and the ONT's WAN address is a private 10.109.x.x address. The public IPv4 address that outside servers see shows as `112.78.x.x`. Local paths are shortened to `~`. MAC addresses, the router's SSH key fingerprint, the Mac's Tailscale details and the interactsh correlation ID (`<cid>`) are masked. Private LAN addresses (192.168.x.x) are left as they were. The interactsh registration was deregistered at the end of round 2.

## Licence

The code (`check.sh` and the scripts under `evidence/`) is under the MIT licence, in `LICENSE`. The write-up, the evidence files, the logs and the CSVs are under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). The block page in `evidence/round1/blockpage/` is Biznet's, kept as captured for the record. RIPE Atlas data is subject to the RIPE NCC's terms of use.

Snehan Kekre
