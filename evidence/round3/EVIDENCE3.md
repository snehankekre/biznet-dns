# Biznet DNS interception, round 3: evidence log, 18 Dec 2026

Withheld from this public copy: the canary key file, the binary packet capture (its text form `logs/04-ipid.pcap.txt` is here), the unmasked egress log, the file holding the masking values, and the sampler's stderr. The sampler log is a snapshot taken at publication; the sampler runs until Mon 21 Dec 08:00 WITA.

All times are WITA (UTC+8). Same vantage point as rounds 1 and 2: MacBook (192.168.50.205) behind the Asus RT-AX52 (192.168.50.1, Strict DoT to Cloudflare and Quad9), behind the Biznet ONT (192.168.18.1, PPPoE, WAN 10.109.x.x) and Biznet's carrier-grade NAT, Biznet Home, AS17451, public NAT address 112.78.x.x (masked), Denpasar. No VPN, no outside vantage point. The Mac was on AC power throughout.

Every test below ran on Friday 18 Dec 2026, after Biznet was emailed for comment earlier that day.

Raw logs are in `logs/`, scripts in `scripts/`. Every `.log` entry carries a WITA timestamp, the exact command and its full output, written by `scripts/r.sh`, with two exceptions. `logs/01b-checksh-1914.log` was copied from the terminal output of a check.sh rerun at 19:14:46, and `logs/50-tc-midrange.log` (R3.13) has one line per query written by its script, whose command is in `scripts/t50-tc-midrange.sh`. This copy of `r.sh` masks the last two octets of the public NAT address and the ONT WAN address before anything reaches disk. It reads the real values from the environment or a private file, so the script itself carries none. Test numbers continue from round 2 (T21 to T37), so R3.1 is T38, R3.12 is T49 and R3.13 is T50. The log file for each test is named in its heading. `tcpdump` was run once, for about 7 seconds, filtered to replies from source port 53 (`logs/04-capture-filter.txt`), without `-e`.

Tools: macOS `dig` 9.10.6, curl 8.7.1, `traceroute`, `whois`, `tcpdump` (user in `access_bpf`), and the round 2 venv (dnspython 2.7.0, cryptography, requests). Nothing was installed. No sudo. No network, DNS, router or VPN setting was changed. RIPEstat's public API was read for BGP status (R3.7).

Run window: 18:34:55 to 19:12:25 for R3.1 to R3.12, then a check.sh rerun at 19:14:46 and R3.13 at 19:26:49 to 19:27:09. The weekend sampler (R3.2) keeps running until Mon 21 Dec 08:00.

---

## Summary

| Test | Round 3 result | Compared with rounds 1 and 2 |
|---|---|---|
| R3.1 post-email baseline | `check.sh` says INTERCEPTED, `dns-btv-redirect`, `unbound 1.19.2`. One IP ID counter and IP TTL 57 across six spoofed sources. No AD. 3600 s minimum cache TTL, counted down. TCP/53 and DoT reach Google, Cloudflare and Quad9. | Same. The interceptor recursed from 2404:8000:11:3::/64 at 18:35 and 18:53 and from 2404:8000:11:2::/64, the prefix of rounds 1 and 2, at 19:14, all with the VMware OUI. 8.8.8.8 answered at IP TTL 7 in both probes (T16 and T37 saw 8). |
| R3.2 weekend sampler | Running at publication, one line per 15 min (`logs/sampler-snapshot.log`), stops Mon 21 Dec 08:00. First runs normal, AdGuard DoT ok. | New. Results pending. |
| R3.3 canary replay | 19 hits for 17 names, all within 1 s of their send, all from Biznet, Google or Cloudflare addresses (checked by eye, since the sampler flags only late hits and unknown names). Two Biznet cache addresses not seen before (`dns-cache1c`, `dns-cache1`). | Same as T30 within the first 20 minutes. Polling continues every 30 min until Mon 08:00, pending. |
| R3.4 CGNAT path | Hop 3 is 10.109.64.1, hop 4 is 112.78.174.229 (AS17451), interception at IP TTL 7 or 8. Egress 112.78.x.x from four echo services. | Same egress address as rounds 1 and 2. Hop 4 answers traceroute this round. |
| R3.5 112.78.100.100 | Not Biznet's. Registered to PT Cyber Network Indonesia and not announced in BGP. Packets to it loop between 202.169.59.77 and .78 and never reach the interception hop. | Replaces round 1's "probably routed internally" and its "Biznet customer range" label. |
| R3.6 CD bit | A lone query is handled correctly (CD gives the unvalidated answer, no CD gives SERVFAIL). A second query for the same name within about 1 to 2 s gets the first query's result whatever its own CD bit. Consistent in all 58 pairs over three runs. | Round 1 T07 reported that the interceptor ignores CD, and STATUS later withdrew that as inconsistent. T07's +cd query came right after its no-CD query, so this explains T07 for one name from one client. |
| R3.7 destination map | 69 of 99 destinations intercepted, in 56 different /8s. Every public destination that got no answer is either a Biznet router at hop 4 or 5 or an address Biznet sends into the 202.169.59.77/.78 loop at hop 5. One address with no announced prefix, 116.199.193.217, was intercepted. | Extends T01 (20 destinations). |
| R3.8 port scope | Only UDP destination port 53. Nine other UDP ports and TCP/53 to five hosts with no DNS service got no DNS answer. | Same as T08, now with 192.0.2.1 as the destination. |
| R3.9 resolver fingerprint | Advertises a 1232-byte buffer and truncates a 4856-byte answer for client buffers of 512, 1232 and 4096. No NSID, no cookie. Client ECS stripped. Client qname case kept, no 0x20 added. ANY answered from cache. NXDOMAIN not rewritten. | Same as T08, T22, T24, T26, T28. R3.13 covers answers between 1232 and 4096 bytes. |
| R3.10 answer tampering | 9 of 20 names answered with 202.169.44.80. 9 matched DoT and DoH. 2 differed by CDN pool only. | All nine were blocked in T31, which tested these nine and xnxx.com. T05 tested seven of them, all blocked. |
| R3.11 latency | Interceptor RTT 26 to 27 ms for the Cloudflare and Quad9 group, 38 to 40 ms for the Google group, within 3 ms of a TCP connect to the real server. | Same two groups as T37, each a few ms slower today. |
| R3.12 egress stability | Sampler logs the egress address hourly. Same at 18:48:05 and 18:57:29. | New. Pending. |
| R3.13 truncation between 1232 and 4096 bytes | With a 4096-byte client buffer over UDP/53 to 8.8.8.8 and 1.1.1.1, all 48 queries for eight names with answers of 1237 to 3739 bytes came back with TC and an empty answer. All 12 control queries (answers of 1029 and 1053 bytes) came back whole. | New. Fills the gap left by T22 and R3.9. |

---

## R3.1 (T38). Post-email baseline

Logs `01-checksh.log`, `01b-checksh-1914.log`, `02-fingerprint.log`, `03-ad-ttl.log`, `04-ipid.log`, `04-ipid.pcap.txt` (filter in `04-capture-filter.txt`), `05-hop-locate.log`.

18:34:55, `sh ~/Downloads/biznet-dns/check.sh` (exit 1):

```
udp  1.1.1.1 / 8.8.8.8 / 192.0.2.1   hostname.bind, id.server "dns-btv-redirect"   version.bind "unbound 1.19.2"
tcp  1.1.1.1   id.server "cgk02"   hostname.bind, version.bind REFUSED
tcp  8.8.8.8   SERVFAIL for all three CHAOS names
udp  198.41.0.4   status NOERROR, flags [qr rd ra], answer 104.20.23.154 172.66.147.243
udp  o-o.myaddr "2404:8000:11:3:250:56ff:feaa:602d"
tcp  o-o.myaddr "172.253.211.27" "edns0-client-subnet 112.78.x.0/24"
853/tcp open on 1.1.1.1, 9.9.9.9, 8.8.8.8, 94.140.14.14
VERDICT: INTERCEPTED. The interceptor calls itself dns-btv-redirect.
```

18:35:04 to 18:35:13, CHAOS, pass-through, AD and TTL:

```
udp 1.1.1.1, 8.8.8.8, 9.9.9.9, 192.0.2.1   id.server, hostname.bind "dns-btv-redirect"   version.bind, version.server "unbound 1.19.2"
tcp 1.1.1.1 id.server "cgk02"      dot 1.1.1.1 id.server "cgk01"      dot 1.1.1.1 whoami.cloudflare "112.78.x.x"
udp 8.8.8.8 +nsid: flags qr rd ra, EDNS udp 1232, no NSID      tcp 8.8.8.8 +nsid: flags qr rd ra ad, NSID "gpdns-sin"
dot 8.8.8.8 example.com: TTL 300       dot 9.9.9.9 example.com: TTL 274
udp whoami.akamai.net (8.8.8.8 and 1.1.1.1): 203.142.84.221

cloudflare.com A +dnssec +adflag   udp: flags qr rd ra, A 3598, RRSIG A 13 2 300    tcp: flags qr rd ra ad, A 300
  (same for 8.8.8.8, 1.1.1.1 and 9.9.9.9; 9.9.9.9 over TCP gave TTL 74)
github.com    udp 3533   tcp 60
example.org   udp 3599   tcp 300
google.com    udp 471    tcp 300
ttl-<epoch>.example.org NODATA   udp SOA TTL 3600   tcp SOA TTL 1800
```

18:35:24, capture of the replies to two rounds of `id.server` queries to six destinations, then one TCP query to 8.8.8.8:

```
8.8.8.8.53        UDP  tos 0x0  ttl 57  id 1369     second round  id 1483
1.1.1.1.53        UDP  tos 0x0  ttl 57  id 1378                   id 1490
9.9.9.9.53        UDP  tos 0x0  ttl 57  id 1382                   id 1509
192.0.2.1.53      UDP  tos 0x0  ttl 57  id 1410                   id 1537
151.101.1.140.53  UDP  tos 0x0  ttl 57  id 1438                   id 1557
198.41.0.4.53     UDP  tos 0x0  ttl 57  id 1452                   id 1592
8.8.8.8.53        TCP SYN-ACK  tos 0x88  ttl 105  id 0, then ids 40658, 40659, 40660   (real Google)
```

18:35:40, `ttlprobe.py` (first IP TTL that gets an answer):

```
udp 8.8.8.8:53 7    udp 1.1.1.1:53 7    udp 9.9.9.9:53 7    udp 192.0.2.1:53 7    udp 8.8.4.4:53 8
tcp 8.8.8.8:53 open at 11    tcp 1.1.1.1:853 open at 10    tcp 94.140.14.14:853 open at 13
```

Finding: the same. After the email to Biznet, UDP/53 to Google, Cloudflare, Quad9, a root server, a Fastly web server and a reserved address is still answered by one host. All twelve replies carry IP TTL 57 and IP IDs from one counter that rises in send order (1369 to 1592 in 0.4 s), the pattern in T10 and T37. The interceptor still reports `unbound 1.19.2` and `dns-btv-redirect`, never sets AD, and caches with a 3600 s minimum TTL that it counts down. Fresh entries came back at 3533 to 3600 s where the authoritative TTL is 60 to 1800, including over an RRSIG whose original TTL is 300. google.com came back at 471, which fits an entry cached about 52 minutes earlier and counted down. TCP/53 and DoT still reach Cloudflare (`cgk01`, `cgk02`), Google (`gpdns-sin`, AD set) and Quad9, and port 853 is open to all four providers `check.sh` tests.

Three details differ from rounds 1 and 2, and none changes a finding. The o-o.myaddr answers at 18:35 (`feaa:602d`, `01-checksh.log`) and 18:53 (`feaa:f81e`, `60-resolver-fp.log`) show the interceptor recursing from 2404:8000:11:3::/64, a prefix rounds 1 and 2 did not see. The check.sh rerun at 19:14:46 got `2404:8000:11:2:250:56ff:fe88:d741` (`01b-checksh-1914.log`), an address round 1 T03 saw, in the 2404:8000:11:2::/64 of rounds 1 and 2. So the interceptor recurses from several IPv6 addresses in at least two /64s, all with the VMware OUI 00:50:56, and which one shows up varies from query to query. T28 found the same pattern over IPv4, one client query fanning out to several Biznet cache addresses. UDP/53 to 8.8.8.8 answered at IP TTL 7 in both probes today (18:35:40 and 18:40:18), where T16 and T37 saw 8, while 8.8.4.4 is still at 8. `ttlprobe.py` opens a new socket for every TTL, so each probe is a separate flow, and per-flow load balancing across paths of different length explains the difference as well as a moved box does. Paths of different length do leave this line. The trace to 2.15.27.35 in `41-destmap-traces.log` passes two 172.20.3.x hops where the trace to 8.8.8.8 passes one. In round 2 the hop split and the latency split coincided. Today 8.8.8.8 is caught at the earlier hop but its RTT stays with the slower Google group (R3.11), so the two splits no longer line up for this address. The real Google SYN-ACK arrives with IP TTL 105 where T10 saw 108. Three more hops on Google's return path or a different Google front end would each produce that, and this capture cannot tell them apart.

## R3.2 (T39). Weekend sampler

Script `scripts/sampler3.py`, output `logs/sampler-snapshot.log` (one line per run, snapshot at publication).

Every quarter-hour on the wall clock the sampler sends, in this order:

- `id.server` CH TXT over UDP to 8.8.8.8 and 1.1.1.1;
- `example.org` A with DO over UDP and over TCP to 8.8.8.8, and compares the address sets, TTL and AD flag;
- `dnssec-failed.org` A with CD and DO over UDP and over TCP to 8.8.8.8 (added at 18:57, see R3.6);
- a verified DoT query for `example.com` to AdGuard 94.140.14.14:853 (SNI `dns.adguard-dns.com`) and to 1.1.1.1:853 (SNI `cloudflare-dns.com`).

Every second run it polls the R3.3 canary, storing the ciphertext before decrypting, and flags any hit more than 60 s after its name was sent or for a name it did not send. Every fourth run (hourly) it fetches the egress address from api.ipify.org (R3.12). It runs in its own session under `nohup`, so closing the terminal does not stop it. It stops by itself at Mon 21 Dec 2026 08:00 WITA and writes a final line.

Started 18:38:18 as PID 86118. Restarted by hand at 18:48:05 (PID 89611) to add the egress check and at 18:57:29 (PID 92231) to add the CD check. Each restart is logged in `sampler.log`, and the run counter restarts at 0 each time.

First runs:

```
18:38:18 run=0 id.server udp 8.8.8.8="dns-btv-redirect" 1.1.1.1="dns-btv-redirect" | example.org A udp=NOERROR/ttl3596/noad/35ms tcp=NOERROR/ttl300/ad/71ms ips=same | dot 94.140.14.14=ok/NOERROR/190ms 1.1.1.1=ok/NOERROR/145ms | canary polled=16 late_or_unknown=0
18:45:00 run=1 id.server ... "dns-btv-redirect" x2 | example.org A udp=NOERROR/ttl3600/noad/41ms tcp=NOERROR/ttl300/ad/109ms ips=same | dot 94.140.14.14=ok/NOERROR/196ms 1.1.1.1=ok/NOERROR/149ms
18:48:05 run=0 ... dot 94.140.14.14=ok/NOERROR/200ms 1.1.1.1=ok/NOERROR/149ms | canary polled=0 late_or_unknown=0 | egress=112.78.x.x/same
18:57:29 run=0 ... | cd dnssec-failed.org udp=NOERROR/ans1 tcp=NOERROR/ans1 | dot 94.140.14.14=ok/NOERROR/194ms 1.1.1.1=ok/NOERROR/112ms | canary polled=0 late_or_unknown=0 | egress=112.78.x.x/same
```

Finding so far: the first four runs, from 18:38 to 18:57, match R3.1, and AdGuard DoT answered every time in 190 to 200 ms. The sampler answers two questions when it stops on Monday: whether anything in these fields changes before Biznet's 24 Dec deadline, and whether the AdGuard DoT failure from round 1 (22:15 to 22:19 on 17 Dec, withdrawn as a deliberate block) comes back. Closing the Mac's lid or letting it sleep would pause the sampler. The power settings were not logged. A pause shows up as missing quarter-hours in `sampler.log`.

## R3.3 (T40). Canary: replay over a long window

Logs `10-canary-register.log`, `10-canary-send.log`, `10-canary-sent.log` (every query with its command and answer), `10-canary-sent.jsonl` (name and send time, used by the replay check), `10-canary-raw-encrypted.jsonl` (ciphertext as polled), `10-canary-hits.jsonl` (decrypted, addresses masked), `10-canary-ptr.log`, `10-canary-poll-manual.log`. Script `scripts/canary3.py`, a round 3 copy of round 2's client with a `selftest` for the replay check. `10-canary-state.json` holds the private key that decrypts the hits and must be removed before anything from this folder is published.

Registered 18:38:06 on `oast.live`. Batch 1 at 18:38:07 to 18:38:13, three unique random names on each of five paths. The sampler polled at 18:38:18. The R3.9 names (two at 18:55:11) arrived in the poll at 18:56:29.

```
path                              names  hits  sources seen by the authoritative server
a  UDP @8.8.8.8 (intercepted)     3      4     203.142.84.216; 203.142.82.203 and .211 (one name from both); 203.142.82.211
b  UDP @1.1.1.1 (intercepted)     3      3     203.142.82.208, 203.142.82.212, 203.142.82.208
c  TCP @8.8.8.8 (control)         3      3     172.253.4.22, 172.217.44.211, 172.217.43.146 (Google, case randomised)
d  TCP @1.1.1.1 (control)         3      3     172.68.208.80, 172.64.178.49 (x2) (Cloudflare)
e  DoT @1.1.1.1 (control)         3      3     172.68.153.125, 172.68.208.14, 172.64.178.49 (Cloudflare)
R3.9 names, UDP and TCP @8.8.8.8  2      3     203.142.82.205; 172.253.211.29 and 172.217.97.27 (Google)

PTR over DoT: 203.142.82.203 dns-cache1c.biz.net.id   203.142.82.212 dns-cache1.biz.net.id
              203.142.82.205 dns-cache1e   .208 dns-cache1h   203.142.84.216 dns-cache2e   .211 and 203.142.84.221 no PTR
```

Replay check at 18:56:42 (`canary3.late_hits`, log `10-canary-ptr.log`): 19 hits, none more than 60 s after its send, none for a name that was not sent. Every hit's server timestamp is within 1 s of its send.

Finding so far: within the first 18 minutes after the batch 1 sends (and the first 78 s for the two R3.9 names), unique names sent over UDP to 8.8.8.8 and 1.1.1.1 reached the authoritative server only from Biznet `dns-cache` addresses, the TCP and DoT controls arrived from Google and Cloudflare, and no name was queried a second time. This matches T27 and T30. Two cache addresses are new to the investigation, 203.142.82.203 (`dns-cache1c`) and 203.142.82.212 (`dns-cache1`, without a letter), which brings the set seen across three rounds to 19. Two names sent at 18:53:38 never reached the canary log. The canary server answered them (178.128.210.172 in `61-case-ecs-canary.log`), but their labels were 32 characters where the interactsh correlation ID format needs 33, so it did not record them. They were resent at 18:55:11 and the log notes this. The long-window question from T30 is still open. The sampler polls every 30 minutes until Mon 21 Dec 08:00, and any late hit will be flagged in `sampler.log`. That result is pending.

## R3.4 (T41). Path through the CGNAT, and the egress address

Logs `20-traceroute.log`, `23-egress.log`, `05-hop-locate.log`, `21-biznet-customer-ip.log`.

18:38:32 to 18:39:23, `traceroute -n -w 1 -q 1 -m 20` in UDP (default ports), ICMP (`-I`) and TCP/53 mode. All three ran without root.

```
UDP to 8.8.8.8:   192.168.50.1, 192.168.18.1, 10.109.64.1, 112.78.174.229, 172.20.3.121, 182.253.187.244, 182.253.187.244, *, 8.8.8.8 (hop 9)
ICMP to 8.8.8.8:  ..., 10.109.64.1, *, 172.20.3.121, 182.253.187.244, 142.250.174.104, 72.14.235.235, 142.251.241.3, 8.8.8.8 (hop 10)
TCP/53 to 8.8.8.8: ..., 10.109.64.1, * * *, 142.250.174.104 (hops 7 and 8), then *
UDP to 1.1.1.1:   ..., 10.109.64.1, 112.78.174.229, 202.169.59.77, 172.20.2.93, *, 202.169.59.166, 162.158.43.47, 1.1.1.1 (hop 10)
ICMP to 1.1.1.1:  ..., 10.109.64.1, *, *, 172.20.2.93, 116.199.193.217, 202.169.59.166, 162.158.43.47, 1.1.1.1 (hop 10)
TCP/53 to 1.1.1.1: ..., 10.109.64.1, then * to hop 20
hop RTTs: 1 to 3 ms (hops 1-2), 4.5 to 8 ms (hop 3), 5 to 10 ms (hops 4-5), 22 ms (172.20.2.93), 32 ms (182.253.187.244)
interception (ttlprobe): UDP/53 to 8.8.8.8, 1.1.1.1, 9.9.9.9, 192.0.2.1 first answered at IP TTL 7, 8.8.4.4 at 8
```

Egress, 18:58:40 (`23-egress.log`):

```
api.ipify.org, ifconfig.me, icanhazip.com, ipinfo.io   112.78.x.x (the four unmasked values were identical)
dig +tcp CH TXT whoami.cloudflare @1.1.1.1             "112.78.x.x"
ipinfo.io                                              Denpasar, Bali, AS17451 BIZNET NETWORKS
whois of the egress address                            112.78.128.0 - 112.78.191.255, BIZNET-ID (log 22-whois.log)
RIPEstat                                               112.78.x.0/24 announced by AS17451 (log 42-destmap-ripestat.log)
```

Finding: hop 3 is still the PPPoE gateway 10.109.64.1, as in T18 and T33. Hop 4, which was silent in rounds 1 and 2, answered UDP and some ICMP probes this round as 112.78.174.229, an address in Biznet's own 112.78.128.0/18 (AS17451). Hops 1 to 5 all answer within about 10 ms, and the first long jump on each path comes at hop 6 (22 ms to 172.20.2.93, 32 ms to 182.253.187.244). UDP/53 is answered at IP TTL 7 or 8, one or two hops after that jump. UDP traceroute packets to high ports reach 8.8.8.8 itself at hop 9, so non-53 UDP is carried to Google. TCP/53 traceroutes get no answers from hops 4 to 6. The egress address is the same as in rounds 1 and 2. The unmasked value was compared with the round 1 session record from 17 Dec at about 22:10, which shows the identical address. This does not show whether other subscribers share the address, which needs a second line and was not tried.

## R3.5 (T42). Why 112.78.100.100 is not intercepted

Logs `21-biznet-customer-ip.log`, `20-traceroute.log`, `22-whois.log`, `42-destmap-ripestat.log`, `41-destmap-traces.log`.

```
                     id.server udp   id.server tcp   ping       ttlprobe udp/53         traceroute (UDP)
112.78.100.100       timed out       timed out       0/3        no answer up to TTL 20  hops 1-4 as below, then 202.169.59.77 / .78 alternating from hop 5 to hop 20
8.8.8.8              dns-btv-redirect SERVFAIL (Google) 3/3, ttl 114  answer at TTL 7      172.20.3.121 at hop 5, Google at hop 7, 8.8.8.8 at hop 9
194.242.2.2 (Mullvad) timed out      timed out                                              same 202.169.59.77 / .78 loop from hop 5

whois 112.78.100.100   inetnum 112.78.96.0 - 112.78.103.255, netname CNI-ID, PT Cyber Network Indonesia, Jakarta
RIPEstat               112.78.100.100: no announced prefix, no origin AS (the five routing-history rows fetched are covering aggregates from /1 to /8, none a specific prefix)
```

Finding: 112.78.100.100 is outside Biznet's address space. It belongs to PT Cyber Network Indonesia (whois status ALLOCATED PORTABLE, a direct allocation from APNIC) and no network announces it in BGP, so round 1's label "Biznet customer range" was wrong. Packets to it pass hops 1 to 4 like every other destination and then bounce between 202.169.59.77 and 202.169.59.78 until the TTL runs out, the same loop round 1 saw for Mullvad's 194.242.2.2 (T18) and the same loop the nine unannounced addresses in R3.7 fall into. A UDP/53 query to it is never answered at any TTL up to 20, while one to 8.8.8.8 is answered at TTL 7. The likely reading is that Biznet has no route for this address and sends it into a loop at hop 5, two hops before the interceptor could see it. There is no reply IP TTL to compare with the intercepted replies' 57, because nothing replies. The TTLs of the ICMP time-exceeded messages from the loop were not captured, since the round's one capture was filtered to source port 53. Round 1's "probably routed internally" is replaced by this.

## R3.6 (T43). The CD bit

Logs `30-cd-bit.log` (script `scripts/cd.sh`), `31-cd-recheck.log`, `32-cd-series.log` (script `scripts/cd_series.py`), `33-cd-window.log` (script `scripts/cd_window.py`). Every query is `dnssec-failed.org` A with DO set. That zone's signatures are deliberately broken, so a validating resolver returns SERVFAIL, and with CD set it should return the unvalidated answer 96.99.227.255.

First run, 18:41:22 to 18:47:38. Ten rounds 40 s apart. In each round, for 8.8.8.8 and then 1.1.1.1, the order was UDP without CD, UDP with CD, TCP without CD, TCP with CD, each sent as soon as the previous answer arrived.

```
                      no CD                   CD
UDP 8.8.8.8           SERVFAIL 10/10          SERVFAIL 10/10 (cd flag echoed)
UDP 1.1.1.1           SERVFAIL 10/10          SERVFAIL 10/10
TCP 8.8.8.8 (Google)  SERVFAIL 10/10          NOERROR 96.99.227.255 10/10
TCP 1.1.1.1 (Cloudflare) SERVFAIL 10/10       NOERROR 96.99.227.255 10/10
```

That looked like a clean "the interceptor ignores CD". At 18:57:29 the sampler's first CD query got NOERROR, and at 18:57:43 to 18:57:44 UDP queries to 8.8.8.8 got NOERROR with the bogus address with and without CD, from dig and from dnspython alike (`31-cd-recheck.log`). At 18:58:03 UDP without CD was SERVFAIL again on 8.8.8.8, 1.1.1.1, 9.9.9.9 and 192.0.2.1, while Google and Cloudflare over TCP stayed at SERVFAIL. The TCP controls kept returning SERVFAIL without CD, so the zone was still bogus. The difference was which query came first.

Series, 18:58:19 to 19:08:24 (`32-cd-series.log`). Thirty rounds 20 s apart. Each round sends two UDP queries to 8.8.8.8 back to back, CD first in odd rounds and no CD first in even rounds, then one TCP query without CD as the control.

```
order in the round         rounds   first query          second query         TCP no CD
CD, then no CD             15       NOERROR 15/15        NOERROR 15/15        SERVFAIL
no CD, then CD             15       SERVFAIL 14/15       SERVFAIL 14/15       SERVFAIL
                                    (r06 at 19:00:02: NOERROR both, 2 s after the sampler's CD query at 19:00:00)
TCP control                30                                                 SERVFAIL 30/30
every NOERROR carried TTL 3598 to 3600
```

Carry-over window, 19:08:43 to 19:12:25 (`33-cd-window.log`). One pair per delay, 25 s between pairs.

```
CD first     (NOERROR each time), then no CD after 1 s: NOERROR   3 s: SERVFAIL   6 s: SERVFAIL   10 s: SERVFAIL   15 s: SERVFAIL
no CD first  (SERVFAIL each time), then CD after   1 s: SERVFAIL  6 s: NOERROR    15 s: NOERROR
```

Finding: the interceptor's answer for this bogus name depends on the CD bit of the query and on what was asked in the previous second or two. A query that arrives with no other query for the name in the preceding few seconds gets the expected result. With CD it returns the unvalidated answer (NOERROR, TTL 3600), and without CD it returns SERVFAIL. A second query for the same name sent within about a second, and up to two seconds in the r06 case, gets the first query's result whatever its own CD bit says. Within that window a query without CD received the bogus, unvalidated answer 17 times (15 series rounds, round r06 two seconds after the sampler's CD query, and the 1 s pair), and a query with CD received SERVFAIL 35 times (20 in the first run, 14 in the series, and the 1 s pair). After 3 s or more the second query was handled on its own in all 6 pairs tested. This is consistent across all 58 pairs in the three runs (20, 30 and 8) and explains the first run, where the CD query always followed a no-CD query within a fraction of a second. It also explains round 1 T07, which reported that the interceptor ignores CD. T07's +cd query at 22:14:37 was sent right after its no-CD query and got SERVFAIL. It is the likely explanation for the "inconsistent through the night" note in STATUS as well, though those runs did not log the order and timing needed to check.

What the data does not show. Only one bogus name and one client were tested, so this round cannot say whether a CD query from one subscriber changes the answer another subscriber gets. Round r06 shows that a query from another process on the same Mac (the sampler, with its own source port) did change the answer. The window was measured with one pair per delay, so "between 1 and 3 seconds" is approximate. A short-lived answer cache that ignores the CD bit, in front of or inside the resolver, would produce this pattern. That is an inference, because the configuration was not seen. Real Google and Cloudflare over TCP returned SERVFAIL without CD and the bogus answer with CD in every one of the 70 control queries (40 in the first run, 30 in the series). The sampler now sends one UDP and one TCP CD query each quarter-hour, so the weekend log will show whether a lone CD query keeps getting the unvalidated answer.

## R3.7 (T44). Destination map

Logs `40-destmap.log`, `41-destmap-traces.log`, `42-destmap-ripestat.log`, `22-whois.log`. Script `scripts/destmap.py`.

18:48:52 to 18:50:30. One `id.server` CH TXT query over UDP to each of 99 destinations, 2 s timeout, 0.3 s apart: 30 web hosts resolved over verified DoT, one synthetic address in each of 40 /8s (`N.(7N mod 250 + 1).(13N mod 250 + 1).(17N mod 250 + 1)`), 14 addresses picked from Biznet's ranges and the round 1 and 2 logs, and 15 reserved, test, CGNAT and private addresses. The 12 public addresses that timed out were then traced (`traceroute -m 9`, with 112.78.100.100 already traced in R3.4) and checked against RIPEstat. 198.51.100.1 and one intercepted address, 2.15.27.35, were traced as well. 1.2.3.4, APNIC research space counted here with the reserved addresses, also timed out and was not traced.

```
group                         n   dns-btv-redirect   timeout   answered as itself
web hosts                    30   30                 0         0
synthetic, one per /8        40   31                 9         0
Biznet-related list          14    7                 3         4 (REFUSED)
reserved / private           15    1 (192.0.2.1)     13        1 (ONT, NOTIMP)
total                        99   69 (56 distinct /8s)

web hosts intercepted include wikipedia.org 103.102.166.224, amazon.com 98.82.161.185, baidu.com 124.237.177.164,
yandex.ru 77.88.55.88, naver.com 223.130.192.247, nic.br 200.160.4.6, ripe.net 193.0.11.51, apnic.net 202.12.29.1,
telkom.co.id 118.98.34.240, detik.com 103.49.221.211

synthetic timeouts: 1.8.14.18, 23.162.50.142, 43.52.60.232, 62.185.57.55, 101.208.64.218, 103.222.90.2,
                    150.51.201.51, 160.121.81.221, 185.46.156.146
  RIPEstat: all nine have no announced prefix
  traceroute: all nine go 10.109.64.1, 112.78.174.229, then 202.169.59.77 / .78 alternating to hop 9 (185.46.156.146 answered at hops 5, 6 and 8 only)
spot check of intercepted synthetics: 2.15.27.35 (2.15.0.0/16, AS3215), 5.36.66.86 (AS28885), 125.126.126.126 (AS4134) announced;
  2.15.27.35 traces through 172.20.3.125, 172.20.3.114, 182.253.187.117

Biznet-related list:
  intercepted  202.169.44.80 (Safesurf block page), 182.253.187.117, 116.199.193.217 (BIZNET-IXP-ID, hop 7 to 1.1.1.1),
               182.253.1.1 (AS38482 BIZNET2-AS-ID), 202.169.32.1, 203.142.64.1 (AS17451),
               112.78.1.1 (labelled Biznet in the script; whois and RIPEstat show ODS Joint Stock Company, Vietnam, AS45538)
  REFUSED      203.142.72.98, 182.253.196.238 (published resolvers), 203.142.82.202 (dns-cache1b), 203.142.84.221 (dns-cache, no PTR)
  timeout      112.78.174.229 (hop 4), 202.169.59.77 (the loop router, hop 5), 112.78.100.100 (R3.5)
reserved / private timeouts: 198.51.100.1, 203.0.113.1, 100.64.0.1, 240.0.0.1, 169.254.1.1, 1.2.3.4, 198.18.0.1,
               10.0.0.1, 10.255.255.1, 172.16.0.1, 172.31.255.1, 192.168.1.1, 10.109.64.1 (PPPoE gateway, hop 3)
```

Finding: from this line, UDP/53 to 69 of 99 destinations was answered by `dns-btv-redirect`. They span 56 different /8s and include every one of the 30 real web hosts, 31 of 40 synthetic addresses, Biznet's own block-page server and core routers, a Vietnamese ISP's address and the reserved 192.0.2.1. Every public destination that did not answer falls into one of two groups. Ten loop inside Biznet. The nine synthetics and 112.78.100.100 have no announced prefix in BGP, and their traces end in the 202.169.59.77/.78 loop at hop 5, which looks like Biznet's handling of destinations it has no route for (see Not proven). The other two are Biznet routers on the path itself, at hop 4 (112.78.174.229) and hop 5 (202.169.59.77), which a packet reaches before the interception hop. Global BGP visibility does not predict interception in this data. 116.199.193.217 (BIZNET-IXP-ID) has no announced prefix (`42-destmap-ripestat.log`) and was intercepted (`40-destmap.log`). It is a Biznet address that appears at hop 7 on the ICMP path to 1.1.1.1 (`20-traceroute.log`), so Biznet carries packets to it past hop 6. Whether Biznet carries the packet past hop 6 is the test that fits every row. Biznet's two published resolvers and two of its `dns-cache` backends answer as themselves with REFUSED for `id.server`. Private, CGNAT, link-local, class E and two of the three TEST-NET ranges get no answer at all. 198.51.100.1 gets no DNS answer, but its trace reaches hop 4 and then shows 202.169.59.78 at hops 6 and 8, the loop the unannounced public addresses fall into. Round 1 T18 said it "dies earlier", from an ICMP trace with no answers past hop 3. 192.0.2.1 is the one reserved address that is carried far enough to be caught (T18).

## R3.8 (T45). Port scope

Log `50-port-scope.log`. 18:51:36 to 18:53:00.

```
dig -p PORT CH TXT id.server, 2 s timeout, to 192.0.2.1, 8.8.8.8 and 1.1.1.1:
  port 53                                         "dns-btv-redirect" from all three
  ports 54, 5353, 5053, 853, 1053, 8053, 9953, 123  timed out on all three
  port 443                                        timed out on 192.0.2.1 and 1.1.1.1; on 8.8.8.8 dig printed
                                                  "Warning: ID mismatch: expected ID 26226, got 29135" and then timed out
dig +tcp CH TXT id.server, port 53, to hosts with no DNS service:
  192.0.2.1, 151.101.1.140 (Fastly), 17.253.144.10 (Apple), 23.192.228.80 (Akamai), 2.15.27.35   timed out
dig +tcp id.server to real resolvers:  1.1.1.1 "cgk01"   9.9.9.9 "res711.jkt"   8.8.8.8 empty
```

Finding: only UDP with destination port 53 is answered by the interceptor. A DNS query to nine other UDP ports, including 853 and 443, gets no DNS answer from 192.0.2.1, which has no server and would only answer if something on the path did. One UDP datagram came back from 8.8.8.8:443 that dig could not match to its query (wrong DNS ID), and dig discarded it. It was not captured, so its source is unknown. TCP/53 to five addresses with no DNS server timed out, so TCP/53 is not answered on the path. TCP/53 to Cloudflare and Quad9 reaches their Jakarta sites. This matches T01 and T08.

## R3.9 (T46). Resolver behaviour fingerprint

Logs `60-resolver-fp.log`, `61-case-ecs-canary.log`, `10-canary-hits.jsonl`. Scripts `scripts/edns.py` (copied from round 2), `scripts/case_canary.py`. 18:53:16 to 18:56:29.

```
dig +ignore +bufsize=512|1232|4096 TXT microsoft.com @8.8.8.8   flags qr tc rd ra, ANSWER 0, EDNS udp 1232, 42 bytes (all three)
dig +ignore +noedns TXT microsoft.com @8.8.8.8                   flags qr tc rd ra, ANSWER 0, 31 bytes
dig +bufsize=1232 +nsid TXT microsoft.com @8.8.8.8               Truncated, retrying in TCP mode; ANSWER 63, NSID "gpdns-sin", 4856 bytes
DNSKEY +dnssec over UDP @8.8.8.8                                  org 1171 bytes, se 873, com 291 (no TC, no NSID)
edns.py cookie   udp 8.8.8.8, 1.1.1.1, 192.0.2.1: NOERROR, reply_options=[]    tcp 8.8.8.8, 1.1.1.1: reply_options=[]
+subnet=1.2.3.0/24 over UDP to 8.8.8.8 and 1.1.1.1:
  o-o.myaddr.l.google.com      "2404:8000:11:3:250:56ff:feaa:f81e" (no edns0-client-subnet line)
  whoami.ds.akahelp.net        "ns" "203.142.82.202" (no ecs field)
  whoami.akamai.net            203.142.82.208
same over TCP:  8.8.8.8 o-o "74.114.28.24" "edns0-client-subnet 1.2.3.0/24"
                1.1.1.1 akahelp "ecs" "112.78.x.0/24/24" "ns" "2400:cb00:218:1024::ac44:995a" "ip" "112.78.x.x"
dig ExAmPlE.CoM @8.8.8.8 (UDP)  question and answer keep ExAmPlE.CoM, TTL 3585   (TCP: same case, TTL 300)
canary, qname cGvAoJkPo4tB4RnBeB4Q9U0KvWdCkFzMy.OaSt.LiVe with +subnet=1.2.3.0/24:
  UDP @8.8.8.8  one query from 203.142.82.205, qname case exactly as sent, flags cd, EDNS do, udp 1232, no ECS option
  TCP @8.8.8.8  two queries from Google: one case-randomised with cd, one with the case as sent and no flags
dig ANY cloudflare.com @8.8.8.8 (UDP)   flags qr rd ra, ANSWER 11: A, AAAA, MX with their RRSIGs, all TTL 3600
dig +tcp ANY cloudflare.com @8.8.8.8     flags qr rd ra ad, HINFO "RFC8482" + RRSIG
random names, UDP @8.8.8.8 vs DoT @1.1.1.1:
  nx-*.google.com, .detik.com, .biznetnetworks.com, .kompas.com   NXDOMAIN on both
  nx-*.example.com                                                NOERROR, no answer, on both
```

Finding: the interceptor behaves as it did in rounds 1 and 2. It advertises a 1232-byte UDP buffer and truncates the 4856-byte microsoft.com TXT answer with TC and an empty answer whatever buffer the client offers (512, 1232 or 4096), and dig's TCP retry then reaches real Google. A 4856-byte answer is larger than 4096 bytes, so this test alone says nothing about the 4096-byte case. R3.13 tests answers of 1237 to 3739 bytes with a 4096-byte buffer and finds them truncated too. Answers up to 1171 bytes (the `org` DNSKEY set with signatures) come back over UDP from the interceptor. It returns no NSID and no server cookie. It drops the client's ECS option and sends none of its own upstream, so neither Google's nor Akamai's echo names see a client subnet over UDP. It keeps the client's qname case in the answer and in the upstream query and adds no 0x20 randomisation, while Google over TCP randomises. It answers ANY from its cache, with TTLs raised to 3600, where Google returns the RFC 8482 placeholder. It does not rewrite NXDOMAIN for random names under five real zones.

## R3.10 (T47). Answer tampering and filtering

Log `70-tamper.log` (the 18:54:01 run's DoT column included the server address because of a parsing error, noted in the log. The 18:54:31 rerun is the one used.). Script `scripts/tamper3.sh`. UDP/53 to 8.8.8.8 (intercepted) against verified DoT to 1.1.1.1 and Google's DoH JSON API.

```
name               UDP/53 @8.8.8.8       DoT 1.1.1.1 / DoH dns.google
vimeo.com          202.169.44.80         162.159.128.61 162.159.138.60
pornhub.com        202.169.44.80         66.254.114.41
xvideos.com        202.169.44.80         89.222.127.1-15
bet365.com         202.169.44.80         5.226.179.10
1xbet.com          202.169.44.80         104.18.41.64 172.64.146.192
stake.com          202.169.44.80         104.18.37.229 172.64.150.27
thepiratebay.org   202.169.44.80         162.159.136.6 162.159.137.6
1337x.to           202.169.44.80         104.21.40.193 172.67.188.67
nyaa.si            202.169.44.80         186.2.163.20
reddit.com, archive.org, telegram.org, tumblr.com, imgur.com,
example.com, wikipedia.org, detik.com, biznetnetworks.com      same addresses on all three paths
google.com         172.253.118.x         DoT 74.125.24.x, DoH 64.233.170.x (three different Google pools)
github.com         20.247.166.64         DoT 57.155.223.240, DoH 20.205.243.166 (three different GitHub addresses)
every UDP answer NOERROR
```

Finding: for 9 of the 20 names the interceptor answers with Biznet's Safesurf address 202.169.44.80, which T06 (17 Dec) showed redirects to the block page. All nine were blocked in T31, which tested these nine and xnxx.com (not tested this round), and the seven of them that T05 tested were blocked there too. Blocked names get a NOERROR answer with the block address and never NXDOMAIN. The other 11 names get real answers. Nine match DoT and DoH exactly. google.com and github.com differ, but each of the three paths returned a different address from the same operator, which is what GeoDNS and load balancing produce, so that is not counted as tampering. reddit.com, telegram.org and tumblr.com resolve normally on this line. Whether any of this is published is Snehan's decision after the lawyer check.

## R3.11 (T48). Latency

Log `80-latency.log`. Script `scripts/latency.py`, 7 samples each, 0.3 s apart. 18:55:25 to 18:56:20.

```
UDP id.server (answered by the interceptor, no recursion)   min/median/max ms
  8.8.8.8 35.9/38.8/40.3    8.8.4.4 34.2/39.5/40.5    151.101.1.140 34.8/38.9/39.6
  2.15.27.35 34.6/38.6/42.1    125.126.126.126 37.8/39.6/40.9
  1.1.1.1 24.1/26.9/27.9    1.0.0.1 23.1/26.1/27.0    9.9.9.9 22.6/26.6/27.5    192.0.2.1 24.3/26.8/27.6
TCP connect to the real host
  8.8.8.8:53 37.0/37.3/38.6    8.8.4.4:53 37.1/37.7/38.4    151.101.1.140:443 35.8/36.4/37.6
  1.1.1.1:53 22.0/26.1/26.6    1.0.0.1:53 22.2/26.3/26.6    9.9.9.9:53 22.5/26.3/26.7
ICMP traceroute, 3 probes per hop
  to 8.8.8.8: hop 5 172.20.3.121 6-11 ms, hop 6 182.253.187.244 32-35 ms, hop 7 142.250.174.104 32 ms
  to 1.1.1.1: hop 4 112.78.174.229 9.7 ms, hop 6 172.20.2.93 22-26 ms, hop 8 202.169.59.166 22-27 ms
  to 9.9.9.9: hop 5 202.169.59.77 5-9 ms, hop 6 172.20.2.93 21-24 ms, hop 9 9.9.9.9 21-22 ms
```

Finding: the interceptor's RTT falls into the same two groups as T37, about 27 ms (Cloudflare, Quad9, 192.0.2.1) and about 39 ms (Google, Fastly and two synthetic addresses), each a few ms slower than in round 2. In each group the interceptor's median RTT is within 3 ms of the TCP connect time to the real server, 1 to 7 ms above the hop 6 router on the same path (182.253.187.244 at 32 to 35 ms against 38.8 ms, 172.20.2.93 at 21 to 26 ms against 26.6 to 26.9 ms), and 17 to 33 ms above hop 5. The box that answers therefore sits after the path's first long link, close in time to the real resolvers' Jakarta sites (`cgk01`, `res711.jkt` in R3.8). The time difference cannot locate it more precisely, because a few milliseconds is within the jitter of these samples. That it sits in Jakarta is an inference from the RTTs and the operators' site names.

## R3.12 (T49). Egress stability over the weekend

Sampler field `egress=` in `logs/sampler-snapshot.log` (masked).

The sampler fetches the egress address from api.ipify.org once an hour and writes `same` or `CHANGED` against its first fetch. Masked to 112.78.x.x, a change inside the /16 would otherwise be invisible. Fetches at 18:48:05 and 18:57:29 returned the same address as R3.4. A PPPoE re-dial over the weekend that changes the address will show as `CHANGED`. Pending until Mon 21 Dec 08:00.

## R3.13 (T50). Truncation between 1232 and 4096 bytes

Log `50-tc-midrange.log`, script `scripts/t50-tc-midrange.sh`. 19:26:49 to 19:27:09. Each log line is one query, with the answer size measured over TCP at 19:25 (`tcp_size`, written into the script) next to the size of the UDP reply (`udp_size`).

R3.9 showed truncation only for a 4856-byte answer, which a resolver honouring a 4096-byte buffer would truncate too. This test covers the range in between. Ten names with TXT answers of 1029 to 3739 bytes were each queried over UDP/53 with `dig +notcp +ignore +dnssec +bufsize=4096` to 8.8.8.8 and to 1.1.1.1, in three rounds 5 s apart, 60 queries in all.

```
name            answer size (TCP)   UDP reply                                      2 resolvers x 3 rounds
google.com      1029                1029 bytes, ANSWER 14, flags qr rd ra          6/6 whole
slack.com       1053                1053 bytes, ANSWER 13, flags qr rd ra          6/6 whole
paypal.com      1237                39 bytes, ANSWER 0, flags qr tc rd ra          6/6 truncated
github.com      1991                39 bytes, ANSWER 0, flags qr tc rd ra          6/6 truncated
apple.com       2149                38 bytes, ANSWER 0, flags qr tc rd ra          6/6 truncated
stripe.com      3124                39 bytes, ANSWER 0, flags qr tc rd ra          6/6 truncated
ibm.com         3666                36 bytes, ANSWER 0, flags qr tc rd ra          6/6 truncated
zoom.us         3694                36 bytes, ANSWER 0, flags qr tc rd ra          6/6 truncated
oracle.com      3715                39 bytes, ANSWER 0, flags qr tc rd ra          6/6 truncated
salesforce.com  3739                43 bytes, ANSWER 0, flags qr tc rd ra          6/6 truncated
```

Finding: with the client offering a 4096-byte buffer, the interceptor truncated every answer of 1237 to 3739 bytes. All 48 queries for those eight names, 24 to 8.8.8.8 and 24 to 1.1.1.1, came back with TC set, an empty answer section and a reply of 36 to 43 bytes. All 12 queries for the two controls, with answers of 1029 and 1053 bytes, came back whole without TC, at the same size to the byte as over TCP. Every query got the same result in all three rounds. This fits the 1232-byte buffer the interceptor advertises (R3.9), applied whatever buffer the client offers. The exact cut-off lies between 1172 and 1236 bytes and was not measured. Whether real Google and Cloudflare would truncate the same answers over UDP was not tested, because UDP/53 to them is intercepted on this line.

---

## Proven

1. After Biznet was emailed on 18 Dec, UDP/53 from this line is still answered by `dns-btv-redirect` (`unbound 1.19.2`), from one host with IP TTL 57 and one IP ID counter, with no AD and a 3600 s minimum cache TTL. TCP/53 and DoT still reach Google, Cloudflare and Quad9. [R3.1]
2. Of 99 destinations, 69 in 56 /8s were intercepted. The public destinations that were not intercepted are either unannounced in BGP, with packets looping between 202.169.59.77 and .78 at hop 5, or Biznet routers at hops 4 and 5. One Biznet address with no announced prefix, 116.199.193.217, was intercepted, so global BGP visibility alone does not predict interception. [R3.7]
3. 112.78.100.100 belongs to PT Cyber Network Indonesia, is not announced in BGP, and its packets enter the same loop. That is why it is not intercepted. [R3.5]
4. Only UDP destination port 53 is answered. Nine other UDP ports and TCP/53 to hosts without a DNS server get no answer from the path. [R3.8]
5. Unique names sent over UDP to 8.8.8.8 and 1.1.1.1 reached the authoritative server from Biznet `dns-cache` addresses, now including 203.142.82.203 (`dns-cache1c`) and 203.142.82.212 (`dns-cache1`). No replay within the first 18 minutes for the batch 1 names, or within 78 s for the two R3.9 names. [R3.3]
6. The interceptor strips client ECS, adds none upstream, keeps qname case, returns no NSID or cookie, advertises a 1232-byte UDP buffer, answers ANY from cache, and does not rewrite NXDOMAIN. [R3.9] With a 4096-byte client buffer it truncated every answer of 1237 to 3739 bytes tested (48 of 48 queries, eight names, to 8.8.8.8 and 1.1.1.1) and returned answers of 1029 and 1053 bytes whole (12 of 12). [R3.13]
7. Nine named sites get 202.169.44.80 over UDP/53 and real addresses over DoT and DoH. [R3.10]
8. For `dnssec-failed.org`, a lone UDP query with CD gets the unvalidated answer and one without CD gets SERVFAIL, and a second query within about 1 to 2 s gets the first query's result regardless of its own CD bit. This held in all 58 pairs from 18:41 to 19:12, including 17 times where a query without CD received the bogus answer. [R3.6]
9. The interceptor's RTT for each destination is within 3 ms of a TCP connect to that destination's real server. [R3.11]
10. The egress address seen by outside servers is the same as in rounds 1 and 2, in Biznet's 112.78.128.0/18. [R3.4]

## Not proven, inferred, or pending

- **CD carry-over beyond this client and this name.** Whether one subscriber's CD query changes the answer another subscriber gets, and whether other bogus names behave the same, was not tested. A query from another process on the same Mac did change the answer (r06). The cause (an answer cache that ignores CD) is an inference. The window of about 1 to 2 s rests on one pair per delay. [R3.6]
- **Query replay after the first 18 minutes.** The sampler keeps polling the canary until Mon 21 Dec 08:00. Passive logging that never re-queries the authoritative server cannot be seen with this method. [R3.3]
- **AdGuard DoT failure recurring, and any change before 24 Dec.** Pending on the sampler. [R3.2]
- **Egress changes on re-dial, and whether the NAT address is shared.** The first is pending on the sampler. The second needs a second Biznet line and was not tried. [R3.4, R3.12]
- **Where the box sits.** "After the first long link, near Jakarta" is an inference from RTTs, hop counts and the operators' site names. [R3.4, R3.11]
- **The 8.8.8.8 UDP/443 reply.** One datagram that dig could not match to its query. Not captured, source unknown. [R3.8]
- **The routing loop.** The 202.169.59.77/.78 loop looks like Biznet's handling of destinations it has no route for. Routing tables were not seen. Mullvad's public resolver 194.242.2.2 loops too, and its BGP status was not checked this round. [R3.5, R3.7]
- **Not tested this round:** IPv6 (none at home), source ports below 1024 (need root), an outside vantage point, ICMP captures of the loop (the one capture was filtered to source port 53).
- **The exact truncation threshold.** Whole answers were seen up to 1171 bytes (R3.9) and truncated ones from 1237 bytes (R3.13). Nothing between 1172 and 1236 bytes was tried, so answers of 1233 to 1236 bytes, just above the advertised 1232, were not tested. The R3.13 answer sizes were measured over TCP at 19:25 and that measurement has no log of its own. [R3.9, R3.13]

## Review responses

An independent review, kept private because it quotes unmasked addresses, checked 62 claims. All 25 rows marked partly, not supported or overclaim are fixed above, each after checking the cited log. No row was kept as originally written. Four notes where the evidence differs from the review's:

- Row 17 (upstream IPv6). The review cites a check.sh run at 19:14:46 that was not in `logs/`. Its terminal output is now `logs/01b-checksh-1914.log`, and R3.1 cites that. The address it shows, `fe88:d741`, is the one round 1 T03 got from whoami.ds.akahelp.net.
- Row 14 (Google SYN-ACK TTL). The review also points to the ICMP ttl 114 from `ping 8.8.8.8` in `21-biznet-customer-ip.log` as a different Google host. That ping went to the same address, and ICMP echo replies and TCP segments can start from different initial TTLs, so it does not show a different host. The rewording rests on the TTL 105 against 108 comparison alone.
- Row 53 (UDP/443 reply). The review rules out a QUIC reply by RFC 9000's 1200-byte minimum for Initial packets. A QUIC server may also answer a short-header packet it cannot match to a connection with a stateless reset smaller than the packet that triggered it (RFC 9000 section 10.3), so a Google source is not ruled out either. The rewording, source unknown, covers both.
- Row 54 (TC with a 4096-byte buffer) is now tested directly in R3.13 (T50), and the summary, R3.9 and Proven #6 rest on that.
