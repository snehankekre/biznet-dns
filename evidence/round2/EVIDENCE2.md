# Biznet DNS interception, round 2: evidence log, 17 Dec 2026

> In this repo: this file was `round2-local/EVIDENCE2.md` in my working folder and now lives in `evidence/round2/`, with `logs/` and `scripts/` beside it. Not included: the Python `venv/`, the binary capture `logs/41-http-tls.pcap` (its text dump `41-http-tls.pcap.txt` and summary are here), and the canary's state file and still-encrypted poll data. The interactsh correlation ID is replaced by `<cid>` in every file, logs included, so the mixed-case query names in T28 show `<cid>` where the original carried the ID in the case it was sent.

All times are WITA (UTC+8). Same vantage point as round 1: MacBook (192.168.50.205) behind the Asus RT-AX52 (192.168.50.1, Strict DoT to Cloudflare and Quad9), behind the Biznet ONT (192.168.18.1, PPPoE, WAN 10.109.x.x) and Biznet's carrier-grade NAT, Biznet Home, AS17451, public NAT address 112.78.x.x (masked), Denpasar. The CGNAT detail was found on 18 Dec, after these tests. No outside vantage point this round (no Mullvad).

Raw logs are in `logs/`, scripts in `scripts/`. Every `.log` entry carries a WITA timestamp, the exact command and its full output, written by `scripts/r.sh`. Test numbers continue from round 1 (T01 to T20). The log file for each test is named in its heading. The last two octets of the public NAT address are masked everywhere. `tcpdump` was run without `-e`, so no MAC address appears in any capture.

Tools: macOS `dig` 9.10.6, curl 8.7.1, `traceroute`, `tcpdump` (user in `access_bpf`), and a venv in `venv/` with dnspython 2.7.0, aioquic 1.9.3, cryptography and requests. Nothing was installed outside the venv. An attempt to install the interactsh client and knot (`kdig`) through Homebrew was refused by the session's permission system, so the canary in T27 to T30 uses a small interactsh client written in Python (`scripts/canary.py`) against the public server `oast.live`, which needs no account.

Run window: 22:40 to 23:43:48 (sampler 22:40:16 to 23:38:41, canary polling until 23:43:48).

---

## T21. AdGuard and other DoT endpoints, sampled every 2 minutes for an hour

Logs `21-sampler-laptop.csv`, `21-sampler-router.csv`, `21-traceroutes.log`. Script `scripts/sampler.py`.

Started 22:40:16 (one dry-run round) and 22:40:41 (30 rounds, every 120 s). Each round:

- Laptop: a plain TCP connect with a 3 s timeout to 94.140.14.14, 94.140.15.15, 94.140.14.140 and 185.113.30.30 on 853 and 443, and to 1.1.1.1, 9.9.9.9, 45.90.28.0 (NextDNS), 8.8.8.8 and 194.242.2.2 (Mullvad DNS) on 853, all in parallel. When 94.140.14.14:853 connected, a full DoT query for `doubleclick.net` A with SNI `dns.adguard-dns.com` and certificate verification on (dnspython `dns.query.tls`). AdGuard answers 0.0.0.0 for that name.
- Router, over SSH: the same 13 connects with `openssl s_client -connect IP:PORT -servername dns.adguard-dns.com </dev/null`, all started in the background, polled every 100 ms for the `CONNECTED` line, killed after 3 s. BusyBox has no `timeout` or `nc`. Router times are an upper bound with 100 ms resolution.
- Traceroutes `traceroute -n -w 1 -q 1 -m 18 -P tcp -p 853|443 94.140.14.14` every third round, and in any round where 94.140.14.14 failed on either port.

Trimmed output of `scripts/sampler_summary.py` (full text in `logs/21-sampler-summary.txt`):

```
Laptop: 31 rounds, 22:40:16 to 23:38:41
target                      n  ok fail  connect ms median/max
94.140.14.14:853           31  31    0  35/38
94.140.14.14:443           31  31    0  34/38
94.140.15.15:853           31  31    0  34/38
94.140.15.15:443           31  31    0  35/1039
94.140.14.140:853          31  31    0  34/38
94.140.14.140:443          31  31    0  34/37
185.113.30.30:853          31  31    0  34/37
185.113.30.30:443          31  31    0  35/1032
1.1.1.1:853                31  31    0  23/25
9.9.9.9:853                31  31    0  23/24
45.90.28.0:853             31  31    0  35/40
8.8.8.8:853                31  31    0  34/36
194.242.2.2:853            31   0   31  TIMEOUT x31
DoT doubleclick.net @94.140.14.14 (SNI dns.adguard-dns.com, verified): 31/31 answered 0.0.0.0, median 199 ms, max 582 ms
connects >= 900 ms: 22:42:41 94.140.15.15:443 1039 ms; 22:50:41 185.113.30.30:443 1032 ms

Router: 31 rounds, 22:40:16 to 23:38:41
every target except 194.242.2.2: 31/31 CONNECTED, all within the first 100 ms poll except
  22:50:41 94.140.14.14:443 (<= 1500 ms) and 22:50:41 94.140.15.15:443 (<= 800 ms)
194.242.2.2:853: 31/31 no connection within 3 s

Traceroutes to 94.140.14.14 (22 runs, 11 per port), hops after Biznet:
22:40:30 tcp/853: 154.18.17.2 154.18.17.2 79.127.170.11 79.127.170.9 94.140.14.14
22:40:36 tcp/443: 154.54.92.70 79.127.194.51 79.127.170.11 79.127.170.11 94.140.14.14
22:40:54 tcp/853: 154.54.92.70 154.54.92.70 154.18.17.2 79.127.194.51 94.140.14.14
22:41:00 tcp/443: 154.18.33.74 154.18.17.2 79.127.194.52 79.127.170.11 94.140.14.14
...
23:34:55 tcp/853: 154.54.92.70 154.18.33.74 79.127.194.52 79.127.170.13 94.140.14.14
23:35:02 tcp/443: 154.18.33.74 154.18.17.2 94.140.14.14
```

Finding: for the whole hour, every TCP connect to all four AdGuard addresses on 853 and 443 succeeded from both the laptop (248 of 248) and the router (248 of 248), and the verified AdGuard DoT query returned AdGuard's filtered answer 31 times out of 31. Four connects were slow, all on port 443 and none on 853: two from the laptop at about 1.03 s (one SYN retransmit) and two from the router in the 22:50:41 round (at most 1.5 s and 0.8 s). The 22:15 to 22:19 failure from round 1 did not recur between 22:40 and 23:39. The Cogent hop after Biznet changes from probe to probe inside a single traceroute (154.54.92.70, 154.18.17.2, 154.18.33.74, and sometimes straight to CDN77's 79.127.194.51), on both ports. With no failures in the hour there was nothing to correlate with a next hop. Mullvad DNS 194.242.2.2 timed out in every round from both vantage points, consistent with the routing loop in round 1 T18.

## T22. Large answers: TC bit and TCP fallback

22:44:18 to 22:44:33 (log `31-large-tc.log`).

```
$ dig +ignore +bufsize=1232 TXT microsoft.com @8.8.8.8
;; flags: qr tc rd ra; QUERY: 1, ANSWER: 0 ...   ; EDNS: udp: 1232   MSG SIZE rcvd: 42
$ dig +ignore +noedns TXT microsoft.com @8.8.8.8
;; flags: qr tc rd ra; ANSWER: 0                  MSG SIZE rcvd: 31
$ dig +bufsize=1232 +nsid TXT microsoft.com @8.8.8.8
;; Truncated, retrying in TCP mode.
;; flags: qr rd ra; ANSWER: 63   ; EDNS: udp: 512   ; NSID: "gpdns-sin"   MSG SIZE rcvd: 4856
$ dig +bufsize=1232 +nsid TXT microsoft.com @1.1.1.1
;; Truncated, retrying in TCP mode.
;; flags: qr rd ra; ANSWER: 63   ; NSID: "cgk07"   MSG SIZE rcvd: 4852
$ dig +bufsize=1232 TXT microsoft.com @94.140.14.14
;; Truncated, retrying in TCP mode.
;; flags: qr rd ra; ANSWER: 63   ; EDNS: udp: 0   MSG SIZE rcvd: 4843
$ dig +bufsize=1232 +time=3 +tries=1 TXT microsoft.com @192.0.2.1
;; Truncated, retrying in TCP mode.
;; Connection to 192.0.2.1#53(192.0.2.1) for microsoft.com failed: timed out.
$ dig +bufsize=512 +nsid TXT google.com @8.8.8.8
;; Truncated, retrying in TCP mode.   ANSWER: 14   NSID: "gpdns-sin"   MSG SIZE rcvd: 1042
```

Finding: when the answer is larger than the client's buffer (1232 bytes, or 512 without EDNS), the interceptor returns an empty answer with TC=1. The client's TCP retry then goes to the address it asked, and the real operator answers: Google identifies as `gpdns-sin`, Cloudflare as `cgk07`, and AdGuard returns its `udp: 0` OPT signature. For a bogon (192.0.2.1) the TCP retry has nowhere to go and the lookup fails. Any answer above 1232 bytes therefore escapes the interceptor through TCP, and an unfiltered answer from the real resolver comes back. DNSKEY for `se.` with DNSSEC records was only 873 bytes, so it did not trigger TC and was answered from the interceptor (no `ad` flag over UDP, `ad` over TCP).

## T23. HTTPS records and ECH

22:44:35 (log `32-https-ech.log`). `scripts/q.py MODE SERVER NAME HTTPS` (dnspython parses type 65).

```
udp 8.8.8.8   crypto.cloudflare.com  3600 HTTPS 1 . alpn="h2" ipv4hint=... ech="AEX+DQBBLwAgACA4wMoJ8+5JEC2o..." ipv6hint=...
tcp 8.8.8.8   crypto.cloudflare.com   300 HTTPS 1 . (same SvcParams, same ech bytes)
dot 1.1.1.1   crypto.cloudflare.com   300 HTTPS 1 . (same)
udp 192.0.2.1 crypto.cloudflare.com  3600 HTTPS 1 . (same)
udp 8.8.8.8   defo.ie               3600 HTTPS 1 . ipv4hint="213.108.108.101" ech="AMD+DQA8XgAgACCAvJtU..." (3 configs)
tcp 8.8.8.8   defo.ie               1800 (same ech bytes)
dot 1.1.1.1   defo.ie               1800 (same)
udp 8.8.8.8   cloudflare-ech.com    3600 HTTPS 1 . alpn="h3,h2" ... ech="AEX+DQBBLwAgACA4wMoJ8+5JEC2o..."
tcp 8.8.8.8   cloudflare-ech.com     300 (same)
dot 1.1.1.1   cloudflare-ech.com     248 (same)
```

Finding: the interceptor passes HTTPS records through with every SvcParam intact, including the `ech=` config list, byte for byte identical to the TCP and DoT answers for all three names. It does not strip or alter ECH. It does raise the TTL from 300 to 3600 for the Cloudflare names and from 1800 to 3600 for defo.ie, so a client behind it can hold an ECH config for up to an hour after the publisher rotates it. Whether that breaks anything was not tested (ECH has a retry mechanism for stale configs).

## T24. ANY, AXFR over UDP, RD=0, opcodes

22:44:52 to 22:44:54 (log `33-any-axfr.log`).

```
$ dig +ignore ANY cloudflare.com @8.8.8.8      (UDP, intercepted)
;; flags: qr rd ra; ANSWER: 3
cloudflare.com. 3595 IN A 104.16.133.229 / A 104.16.132.229 / RRSIG A 13 2 300 ...
$ dig +tcp ANY cloudflare.com @8.8.8.8          (real Google)
;; flags: qr rd ra ad; ANSWER: 2
cloudflare.com. 3600 IN HINFO "RFC8482" ""  + RRSIG HINFO
$ q.py udp 8.8.8.8 zonetransfer.me AXFR         -> REFUSED flags=QR RD
$ q.py udp 192.0.2.1 zonetransfer.me AXFR       -> REFUSED flags=QR RD
$ q.py udp 8.8.8.8 zonetransfer.me IXFR         -> REFUSED flags=QR RD
$ q.py udp 81.4.108.41 zonetransfer.me AXFR     -> REFUSED flags=QR RD     (81.4.108.41 = nsztm1.digi.ninja, the zone's authoritative)
$ dig +tcp AXFR zonetransfer.me @81.4.108.41 | grep -cE 'IN'   -> 53       (real transfer works over TCP)
$ dig +ignore +norecurse example.com A @8.8.8.8 -> REFUSED, flags: qr ra
$ dig +ignore CH TXT version.server @8.8.8.8 +short   -> "unbound 1.19.2"
$ dig +ignore +opcode=notify example.com @8.8.8.8     -> REFUSED
$ dig +ignore +opcode=status example.com @8.8.8.8     -> NOTIMP, EDNS udp: 4096 echoed from the query
```

Finding: for ANY the interceptor returns whatever it has cached (here the A records it cached from an earlier test, TTL 3595), while real Google returns the RFC 8482 HINFO placeholder. Transfer requests over UDP are refused, including one addressed to the zone's authoritative server, which shows the UDP packet never reached 81.4.108.41. The same AXFR over TCP to that server returns the zone. Queries with RD=0 are refused with RA set, which is unbound's behaviour for `access-control: allow` (cache snooping disabled). Real Google answers RD=0 queries. `version.server` gives the same `unbound 1.19.2` as `version.bind` in T02.

## T25. Biznet's published resolvers

22:45:05 to 22:45:08 (log `34-biznet-resolvers.log`). For 203.142.72.98 and 182.253.196.238, over UDP and TCP: CHAOS `version.bind`, `hostname.bind`, `id.server`, `o-o.myaddr.l.google.com` TXT, `whoami.akamai.net`, `vimeo.com`, `+dnssec dnssec-failed.org`, `google.com`.

```
            CHAOS (3 names)   o-o.myaddr             whoami.akamai     vimeo.com       dnssec-failed.org   google.com TTL
UDP .72.98  no answer         "203.142.72.98"        203.142.72.98     202.169.44.80   NOERROR             233
TCP .72.98  no answer         "203.142.72.98"        203.142.72.98     202.169.44.80   NOERROR             243
UDP .238    no answer         "182.253.196.238"      182.253.196.238   202.169.44.80   SERVFAIL            143
TCP .238    no answer         "2404:8000:a0:4302::2" 182.253.196.238   202.169.44.80   (no status line)    187
```

Finding: UDP/53 to Biznet's published resolvers is not intercepted. They answer as themselves, recurse from their service addresses, give no CHAOS identity, and serve TTLs below 300 (no 3600 floor). Both return the same block address 202.169.44.80 for vimeo.com as the interceptor. 203.142.72.98 does not validate DNSSEC. 182.253.196.238 returned SERVFAIL over UDP and nothing over TCP for the bogus zone in this run. These are different systems from `dns-btv-redirect`, and the interceptor leaves traffic to them alone, as it does for the customer address 112.78.100.100 in T01.

## T26. DNS cookies and a 50-query burst

22:45:26 to 22:45:33 (logs `35-cookies.log`, `36-burst.log`). `scripts/edns.py`.

```
udp 8.8.8.8:   NOERROR client_cookie=8b24b4657388f9ea reply_options=[]
tcp 8.8.8.8:   NOERROR client_cookie=8b24b4657388f9ea reply_options=[]
udp 1.1.1.1:   NOERROR reply_options=[]          tcp 1.1.1.1: NOERROR reply_options=[]
udp 192.0.2.1: NOERROR reply_options=[]          tcp 192.0.2.1: Timeout
burst 8.8.8.8 example.com:   sent 50 in 2 ms, replies 50 {'NOERROR': 50}, first/median/last at 36/42/43 ms
burst 192.0.2.1 example.com: sent 50 in 2 ms, replies 50 {'NOERROR': 50}, first/median/last at 25/29/30 ms
```

Finding: the interceptor ignores a client cookie (no server cookie in the reply), which matches unbound's default `answer-cookie: no`. Real Google and Cloudflare also return no cookie over TCP, so cookies do not separate them here. Fifty back-to-back queries from one socket all came back; no client rate limit was hit at that size.

## T27. Canary: who reaches the authoritative server, per path

Logs `30-canary-sent.log` (every query sent, with command and answer), `30-canary-hits.jsonl` (decrypted interactsh records, including the raw DNS request as received by the authoritative server), `30-canary-summary.txt` (one line per hit, made by `scripts/canary_summary.py`), `30-canary-ptr.log`. The correlation ID is replaced by `<cid>` in this document. `oast.live` was used because the router's resolver returned no address for `oast.fun`, `oast.pro`, `oast.site` and `oast.me` while Cloudflare DoH did; which of the router's two upstreams filtered them was not checked.

Registered 22:42:06. Each name is unique and random, so no cache anywhere could hold it before the query. Batch 1 at 22:42:48 to 22:42:54, three names per path. (A batch 0 at 22:42:13 was lost because the first poll used the wrong cipher mode, and interactsh deletes records once polled; see `30-canary-sent-batch0-lost.log`. The client decrypts with AES-CTR, and every poll now stores the ciphertext before decrypting.)

```
path (3 names each)                    source addresses seen by the authoritative server
a1 UDP @8.8.8.8 (intercepted)          203.142.82.205, 203.142.84.216 (x2)
a2 UDP @1.1.1.1 (intercepted)          203.142.82.202, .204, .205 (x2), .211      (two names arrived twice, from two addresses)
b1 TCP @8.8.8.8                        74.114.31.151, 172.217.32.147, 172.253.84.213   (Google)
c1 DoT @1.1.1.1 (control)              172.68.208.14, 172.68.208.80, 172.68.153.125    (Cloudflare)
d1 UDP @192.168.18.1 (ONT)             203.142.72.98 and 182.253.196.238 for every name (the ONT asks both)
e1 TCP @94.140.14.14 (AdGuard)         79.127.170.12, .16, each name twice: once with ECS 203.142.82.0/24, once without
```

PTR records for the interceptor's source addresses (log `30-canary-ptr.log`, all of round 2):

```
203.142.82.202 dns-cache1b.biz.net.id   203.142.84.218 dns-cache2a.biz.net.id
203.142.82.204 dns-cache1d.biz.net.id   203.142.84.219 dns-cache2b.biz.net.id
203.142.82.205 dns-cache1e.biz.net.id   203.142.84.220 dns-cache2c.biz.net.id
203.142.82.206 dns-cache1f.biz.net.id   203.142.84.217 dns-cache2d.biz.net.id
203.142.82.208 dns-cache1h.biz.net.id   203.142.84.216 dns-cache2e.biz.net.id
203.142.82.209 dns-cache1i.biz.net.id   203.142.84.214 dns-cache2g.biz.net.id
203.142.82.210 dns-cache1j.biz.net.id   203.142.84.212 dns-cache2i.biz.net.id
203.142.82.211 (none)                   203.142.84.211 dns-cache2j.biz.net.id
                                        203.142.84.221 (none)
```

Finding: a unique name sent over UDP to 8.8.8.8 or 1.1.1.1 reaches the authoritative server only from Biznet addresses, never from Google or Cloudflare. Over TCP to 8.8.8.8 the same kind of name arrives from Google's resolvers, and over DoT to 1.1.1.1 from Cloudflare's. Across rounds 1 and 2 the interceptor recursed from 17 IPv4 addresses in two banks, 203.142.82.202 to .211 and 203.142.84.211 to .221, whose PTRs run from `dns-cache1b` to `dns-cache1j` and from `dns-cache2a` to `dns-cache2j` (two addresses have no PTR).

## T28. Canary: what the interceptor's upstream queries look like

Batch 3 at 22:54:26 to 22:54:32 (log `30-canary-sent.log`, after the note about 32-character labels). Two names per path.

```
f  UDP @8.8.8.8 with +subnet=1.2.3.0/24 +nsid +ednsopt=10:0102030405060708 +ednsopt=65001:cafe
   raw request at the authoritative server (203.142.82.208):
     ;; flags: cd; ... ADDITIONAL: 1
     ; EDNS: version 0; flags: do; udp: 1232
     ;<cid>f0yzpwxgczyss.oast.live. IN A
g  UDP @8.8.8.8, qname sent as <cid>g0jXgVk6h7t3w.oAsT.LiVe
   arrived from 203.142.84.219 as <cid>g0jXgVk6h7t3w.oAsT.LiVe (case preserved, no randomisation added)
h  UDP @8.8.8.8, x3.x2.x1.<cid>h0....oast.live
   from each of 203.142.82.204, .205, .208 and 203.142.84.217, four queries, all type A:
     <cid>h0...  ->  x1.<cid>h0...  ->  x2.x1.<cid>h0...  ->  x3.x2.x1.<cid>h0...
i  TCP @8.8.8.8, deep name: one query for the full name from Google, 0x20 case randomised
     X3.X2.X1.<cid>i0FC6XQTG3JpJ.Oast.lIVE.
j  DoT @1.1.1.1, deep name: Cloudflare walks the labels with NS and A queries (QNAME minimisation)
k  UDP @8.8.8.8, one AAAA query: 52 hits on the authoritative server across the two names, A and AAAA,
   from 203.142.82.209, .210, .211, 203.142.84.212, .214, .218, .221
```

All interceptor-originated queries carry the CD flag, the DO bit, a 1232-byte buffer, no ECS, no cookie and no NSID.

Finding: the interceptor strips every EDNS option the client sends (ECS, NSID, cookie, and the unknown option 65001) and replaces the OPT record with one carrying DO and a 1232-byte buffer. It sets CD upstream because it validates itself (T07). It uses QNAME minimisation with A queries for the intermediate names, which is unbound's default. It does not randomise case, and it forwards the client's case unchanged. One client query fans out to several Biznet cache addresses: the deep name in `h0` was resolved in full four times, from four addresses, in the same second; batch 1 names reached the authoritative server from two addresses each in two of six cases; one AAAA query in `k0` produced hits from five addresses. A single client query is therefore visible to several Biznet cache hosts.

## T29. Canary: queries addressed to the authoritative server itself

22:53:51 to 22:54:32 (log `30-canary-sent.log`, tags l, m, n).

```
l  dig +norecurse NAME @178.128.210.172          (UDP, RD=0)
   -> status: REFUSED, flags: qr ra       (no hit at the authoritative server)
m  dig +tcp +norecurse NAME @178.128.210.172     (TCP, RD=0)
   -> status: NOERROR, flags: qr aa, ANSWER 178.128.210.172
   hit from 112.78.x.x, flags=[ad], EDNS udp 4096 (dig's query as sent)
n  dig NAME @178.128.210.172                     (UDP, RD=1)
   -> status: NOERROR, flags: qr rd ra (no aa)
   hit from 203.142.84.211 / 203.142.84.212, flags=[cd], EDNS do, udp 1232 (unbound's query)
```

Finding: a UDP query addressed straight to the authoritative server for the name never arrives there. With RD=0 the interceptor refuses it. With RD=1 the interceptor resolves it and the authoritative server logs a Biznet cache address and unbound's query flags, while the client gets a non-authoritative answer that claims to come from 178.128.210.172. The same query over TCP arrives from the line's public NAT address, byte for byte as dig sent it, and the answer carries AA.

## T30. Canary: later queries and replay

Polled every 120 s from 22:43:29 until 23:43:48, then deregistered. One poll at 23:41:33 failed on name resolution through the router; interactsh keeps unpolled records, and the polls at 23:43:33 and 23:43:48 returned nothing (log `30-canary-poll-progress.log`).

`scripts/replay_check.py` (output in `logs/30-canary-replay-check.txt`) compares each hit's server timestamp with the send time of its name and checks the source against the networks expected for that path (Biznet 203.142.0.0/16 for intercepted UDP, Google, Cloudflare, AdGuard/CDN77, the two Biznet resolvers, and the line's public NAT address for direct TCP).

```
hits: 135; names sent: 73; hits for names not in send logs: 0
hits more than 60 s after their send: none
hits from a source outside the expected networks for the path: none
```

Finding: within the window from the first send at 22:42:48 to the last poll at 23:43:48 (49 to 61 minutes per name), no name was queried a second time after its initial resolution burst, and no hit came from an unexpected network. Every hit arrived within a few seconds of its send. This does not rule out logging. Passive DNS collection or a later replay that happens after an hour, or never touches the authoritative server, would not show up here.

## T31. Which names are DNS-blocked

22:46:18 (log `40-blocked-ips.log`). UDP to 8.8.8.8 (intercepted) against Cloudflare DoH JSON.

```
vimeo.com         202.169.44.80   DoH: 162.159.128.61 162.159.138.60
pornhub.com       202.169.44.80   DoH: 66.254.114.41
xvideos.com       202.169.44.80   DoH: 89.222.127.1-15
bet365.com        202.169.44.80   DoH: 5.226.179.10
thepiratebay.org  202.169.44.80   DoH: 162.159.136.6 162.159.137.6
xnxx.com          202.169.44.80   DoH: 152.233.100.1-15
1337x.to          202.169.44.80   DoH: 172.67.188.67 104.21.40.193
nyaa.si           202.169.44.80   DoH: 186.2.163.20
stake.com         202.169.44.80   DoH: 172.64.150.27 104.18.37.229
1xbet.com         202.169.44.80   DoH: 172.64.146.192 104.18.41.64
reddit.com, example.com: same answer on both paths
```

## T32. Blocking beyond DNS: HTTP, Host header, SNI

22:46:53 (log `41-http-tls.log`, script `scripts/httptls.sh`). Capture `41-http-tls.pcap` with filter in `41-capture-filter.txt`, text in `41-http-tls.pcap.txt`, per-endpoint summary from `scripts/pcapsum.py` in `41-http-tls.pcap-summary.txt`.

(a) Plain HTTP and HTTPS to the real IP with the real name (`curl --resolve NAME:80:IP http://NAME/`, then `:443` and `https://`):

```
                  HTTP/80                         HTTPS/443
vimeo.com         302 (vimeo), connect 0.022 s    302
pornhub.com       timeout, no connect             timeout, no connect
xvideos.com       301, connect 2.20 s             301, connect 0.20 s
bet365.com        timeout, no connect             timeout, no connect
thepiratebay.org  301                             302
xnxx.com          301, connect 1.19 s             301, connect 1.19 s
1337x.to          301                             403 (Cloudflare challenge)
nyaa.si           301                             200
stake.com         301                             200
```

(b) Plain HTTP with a blocked name in the Host header, sent to unrelated allowed IPs (`curl -H "Host: NAME" http://IP/`):

```
104.20.23.154 (example.com, Cloudflare)  Host: example.org 200; vimeo.com 302 to vimeo; pornhub.com 409; xvideos.com 530;
                                         bet365.com 301 to www.bet365.com; thepiratebay.org 301; xnxx.com 530; 1337x.to 301
23.192.228.80 (Akamai)                   every Host, control included: 400 Bad Request, Server: AkamaiGHost
```

(c) TLS ClientHello with a blocked SNI to unrelated allowed IPs (`scripts/sni.py`, handshake only):

```
104.20.23.154:443  example.org, vimeo.com, xvideos.com, bet365.com, thepiratebay.org, 1337x.to: handshake completed, cert CN = the SNI name
                   pornhub.com, xnxx.com, nyaa.si: TLS alert handshake failure after 77 to 82 ms
23.192.228.80:443  all nine names: handshake completed, cert CN=a248.e.akamai.net
```

Capture summary, inbound packets per remote endpoint:

```
66.254.114.41:80/443   SYN out 7 each   inbound: none
5.226.179.10:80/443    SYN out 7 each   inbound: none
104.20.23.154:443      inbound TTL {55: 57}          (every packet, including the alerts in (c))
104.20.23.154:80       inbound TTL {55: 36}
23.192.228.80:80/443   inbound TTL {45, 46}
89.222.127.7:80        SYN out 3, one SYN-ACK, inbound TTL {50}
152.233.100.1:80/443   SYN out 2 each, one SYN-ACK each, inbound TTL {50}
every other endpoint    one SYN, one SYN-ACK, a single inbound TTL per endpoint
no inbound RST, no inbound packet with a TTL different from the rest of its flow
```

Finding: on this line, at this time, Biznet's filtering for these ten names is DNS plus, for two of them, IP. No HTTP Host-header filtering was seen: a blocked Host header sent to Cloudflare or Akamai got the CDN's normal response, and no 302 to the Safesurf page, RST or other packet was injected. No TLS SNI filtering was seen: blocked SNIs completed handshakes on both CDNs. The three Cloudflare handshake failures come from Cloudflare (same TTL 55 as every other Cloudflare packet), which does not hold certificates for names it does not serve. pornhub.com (66.254.114.41) and bet365.com (5.226.179.10) are dropped silently at the IP level on ports 80 and 443, matching T20. xvideos.com and xnxx.com, which share an operator, lost one or two SYNs on three of four connections and then connected; the cause is unknown and both work.

## T33. Where the IP block sits

22:48:18 to 22:49:02 (log `42-ipblock-trace.log`).

```
traceroute -P tcp -p 443 66.254.114.41:  192.168.50.1, 192.168.18.1, 10.109.64.1, then * to hop 20
traceroute -P tcp -p 443 5.226.179.10:   192.168.50.1, 192.168.18.1, 10.109.64.1, then * to hop 20
ping -c 3 66.254.114.41 -> 0/3     ping -c 3 5.226.179.10 -> 0/3
curl http://66.254.114.1/  -> no connect in 5 s      curl http://5.226.179.1/ -> HTTP 403, connect 0.023 s
```

Finding: the drop covers ICMP and TCP for both addresses. 5.226.179.1 in the same /24 as bet365's address answers, so the bet365 block is narrower than the /24. Biznet's hops 4 to 9 do not answer traceroute on any path (T18), so these traces cannot locate the drop. 66.254.114.1 may simply have no server; it does not show the pornhub block is wider.

## T34. HTTP/3 (QUIC) with blocked SNI

22:49:25 and 22:50:53 (log `43-quic.log`, capture text `43-quic.pcap.txt`). `scripts/quic.py h3 IP SNI...` (aioquic, ALPN h3, no certificate check). The 22:50:01 run in the log is void: the script did not send the Initial packet, so every probe timed out; the note in the log explains it.

```
QUIC h3 104.20.23.154:443 SNI=example.org:  handshake ok 46ms alpn=h3
QUIC h3 104.20.23.154:443 SNI=vimeo.com, xvideos.com, thepiratebay.org, 1337x.to, stake.com: handshake ok 41-45ms
QUIC h3 104.20.23.154:443 SNI=bet365.com, www.bet365.com, pornhub.com, nyaa.si:
        FAIL closed: error_code=0x128 (CRYPTO_ERROR, TLS alert 40 handshake_failure)
QUIC h3 162.159.138.60:443 SNI=vimeo.com: ok 27ms     QUIC h3 172.64.150.27:443 SNI=stake.com: ok 41ms
QUIC h3 66.254.114.41:443 SNI=pornhub.com: timeout (IP block, T33)
capture: every packet from 104.20.23.154:443 has TTL 55; the failing handshakes get a 22-byte Initial
         from the server about 35 ms after the ClientHello
```

Finding: no QUIC SNI filtering was seen. Blocked names complete QUIC handshakes on Cloudflare. The four failures are closed by Cloudflare's server with a TLS handshake_failure alert carried in an Initial packet that has the same TTL as every other Cloudflare packet; The most likely reason is that Cloudflare does not serve those names over HTTP/3 on that address. bet365.com did complete a TLS-over-TCP handshake there (T32), so the refusal is specific to QUIC on Cloudflare's side. curl on the Mac has no HTTP/3 support, so no HTTP request was made over QUIC.

## T35. DNS over QUIC to AdGuard

22:49:37 to 22:49:39 (log `44-doq.log`). `scripts/quic.py doq IP SNI QNAME` (RFC 9250, UDP/853).

```
DoQ 94.140.14.14:853  SNI=dns.adguard-dns.com: handshake ok 74ms alpn=doq; doubleclick.net -> NOERROR 0.0.0.0
DoQ 94.140.15.15:853  SNI=dns.adguard-dns.com: handshake ok 73ms; doubleclick.net -> 0.0.0.0
DoQ 185.113.30.30:853 SNI=dns.adguard-dns.com: handshake ok 75ms; doubleclick.net -> 0.0.0.0
DoQ 45.90.28.0:853    SNI=dns.nextdns.io: handshake ok 44ms; example.com -> NOERROR 172.66.147.243,104.20.23.154
DoQ 76.76.2.0:853     SNI=p0.freedns.controld.com: timeout
```

Finding: AdGuard DoQ worked on three addresses at 22:49, a window when AdGuard DoT also worked (T21). This closes the round 1 gap "DoQ not tested" for a working window only. ControlD's bare anycast address did not answer DoQ, consistent with it refusing DoT on that address from both vantage points in round 1.

## T36. What AdGuard sees as the client subnet (correction to round 1)

22:51:30 to 22:51:56 (log `45-egress.log`).

```
dig +tcp CH TXT whoami.cloudflare @1.1.1.1          "112.78.x.x"
dig +tcp myip.opendns.com @208.67.222.222           112.78.x.x
dig +tcp TXT o-o.myaddr.l.google.com @8.8.8.8       "edns0-client-subnet 112.78.x.x/24"
dig +tcp TXT whoami.ds.akahelp.net @9.9.9.11        "ecs" "112.78.x.x/24/24"
dig +tcp TXT whoami.ds.akahelp.net @208.67.222.222  "ip" "112.78.x.x" "ecs" "112.78.x.x/24/24"
q.py dot 1.1.1.1 whoami.cloudflare CH               "112.78.x.x"
q.py dot 9.9.9.11 / dot 8.8.8.8                     ecs 112.78.x.x/24
dig +tcp TXT whoami.ds.akahelp.net @94.140.14.14    "ns" "79.127.170.12"  "ip" "203.142.82.242" "ecs" "203.142.82.0/24/24"
dig +tcp TXT whoami.ds.akahelp.net @94.140.15.15    "ns" "79.127.170.15"  "ip" "203.142.82.219" "ecs" "203.142.82.0/24/24"
dig +tcp TXT whoami.ds.akahelp.net @185.113.30.30   "ns" "149.102.250.14" "ip" "203.142.82.3"   "ecs" "203.142.82.0/24/24"
q.py dot 94.140.14.14 whoami.ds.akahelp.net         "ip" "79.127.170.16"  "ns" "79.127.170.16"  "ecs" "203.142.82.0/24/24"
q.py doh https://dns.adguard-dns.com/dns-query      "ip" "203.142.82.242" "ns" "79.127.170.12"  "ecs" "203.142.82.0/24/24"
PTR 203.142.82.3 = mx2-hosting.biz.net.id;  .219, .225, .242 have no PTR
```

Finding: Cloudflare, OpenDNS, Google and Quad9 see the line's public NAT address or its /24 over TCP and DoT. AdGuard, over TCP/53, DoT and DoH alike, sends the ECS subnet 203.142.82.0/24 for this client, and the `ip` field changes on every query (.225 in round 1, then .242, .219, .3, and AdGuard's resolver address over DoT). One of those addresses is a Biznet mail host. Round 1 read the AdGuard result as "traffic to AdGuard leaves Biznet from 203.142.82.0/24" (round 1 Proven #11). That reading does not hold up: a NAT pool that includes `mx2-hosting.biz.net.id` is unlikely, and the `ip` value moves between queries on one TCP-connection-per-query path. AdGuard choosing a representative subnet for the client's network fits the data at least as well. Without a way to see the source address AdGuard receives, this stays unresolved, and round 1 Proven #11 should be downgraded to "AdGuard's resolvers send ECS 203.142.82.0/24 for this client".

## T37. One front end, two interception points

22:52:31 to 22:52:40 (log `46-instances.log`, capture `46-instances.pcap.txt`, summary `46-instances.pcap-summary.txt`).

```
destination      dig query time   o-o.myaddr (upstream IPv6)              whoami.akamai    ttlprobe: first answer at IP TTL
8.8.8.8          38, 33 ms        2404:8000:11:2:250:56ff:fea4:8e7c       203.142.84.220   8
8.8.4.4          34, 32 ms        same                                    same             8
94.140.14.14     34, 32 ms        same                                    same
208.67.222.222   32, 34 ms        same                                    same
151.101.1.140    34, 34 ms        same                                    same
76.76.2.0        33, 33 ms        same                                    same
1.1.1.1          21, 21 ms        same                                    same             7
1.0.0.1          21, 21 ms        same                                    same
9.9.9.9          21, 21 ms        same                                    same             7
192.0.2.1        21, 21 ms        same                                    same             7

capture, replies with source port 53 (10 spoofed sources):
every reply IP TTL 57, tos 0x0; IP IDs from one increasing counter: 8.8.8.8 24025...24174, 8.8.4.4 24194...24293,
1.1.1.1 24302...24376, ... 76.76.2.0 25016...25114; the five ttlprobe replies 30974, 36437, 39663, 45847, 48200 in send order
```

Finding: all ten spoofed sources are answered by one host (one IP ID counter, one reply TTL of 57, one upstream identity in that minute). Destinations split into two groups by latency (21 ms and 33 ms) and by the hop where the query is caught (IP TTL 7 and 8). The replies in both groups come back with TTL 57, so the return path is the same length. The likely reading is that two routes towards the outside both divert UDP/53 to the same front end, one hop apart. The upstream IPv6 address in this run, `...:250:56ff:fea4:8e7c`, differs from the two in round 1 but carries the same VMware OUI 00:50:56.

---

## AdGuard sampler, 60 minutes

Window: 22:40:16 to 23:38:41, 31 rounds at 2-minute spacing (one dry-run round plus 30), from the laptop and the router in the same second.

```
                      laptop fails / rounds      router fails / rounds
                      853        443             853        443
94.140.14.14          0/31       0/31            0/31       0/31
94.140.15.15          0/31       0/31            0/31       0/31
94.140.14.140         0/31       0/31            0/31       0/31
185.113.30.30         0/31       0/31            0/31       0/31
DoT query 94.140.14.14  31/31 ok (0.0.0.0)
controls on 853: 1.1.1.1, 9.9.9.9, 45.90.28.0, 8.8.8.8: 0/31 fails from both
194.242.2.2:853: 31/31 timeouts from both (routing loop, round 1 T18)
```

Failures do not cluster because there were none. The only irregularity is four slow connects to AdGuard port 443: 22:42:41 laptop to 94.140.15.15 (1039 ms), and in the 22:50:41 round laptop to 185.113.30.30 (1032 ms), router to 94.140.14.14 (at most 1500 ms) and router to 94.140.15.15 (at most 800 ms). Three of the four fall in one round, on three different addresses, and the slowest DoT query of the hour (582 ms) is in the same round. That points to a short loss event on the shared path at 22:50. None touched 853. This hour neither confirms nor refutes the round 1 port split. It shows the 22:15 window was not a permanent block of AdGuard DoT on this line, and it agrees with the round 1 observation that both ports recovered by 22:29.

---

## Proven

1. UDP/53 queries addressed to a domain's authoritative server never arrive there. With RD=1 the authoritative server instead logs a query from a Biznet `dns-cache` address with unbound's flags, and the client gets a non-authoritative answer that claims to come from the authoritative address. Over TCP the same query arrives from the line's public NAT address, unchanged. [T29]
2. Unique names sent over UDP to 8.8.8.8 and 1.1.1.1 reach authoritative servers only from 17 Biznet addresses in 203.142.82.202-211 and 203.142.84.211-221, with PTRs `dns-cache1b` to `dns-cache1j` and `dns-cache2a` to `dns-cache2j`. Over TCP and DoT the queries arrive from Google and Cloudflare. [T27]
3. The interceptor strips the client's EDNS options (ECS, NSID, cookie, unknown option 65001), sets CD and DO upstream, uses QNAME minimisation, preserves the client's qname case and adds no case randomisation. [T28]
4. A single intercepted query can be resolved in parallel from two to five Biznet cache addresses. [T28]
5. When an answer exceeds the client buffer, the interceptor sets TC with an empty answer, and the client's TCP retry reaches the real resolver (Google `gpdns-sin`, Cloudflare `cgk07`, AdGuard). [T22]
6. The interceptor does not alter HTTPS/SVCB records or `ech=` configs. It raises their TTL to 3600. [T23]
7. The interceptor refuses AXFR and IXFR over UDP (including to the zone's authoritative server), refuses RD=0 queries, and answers ANY from its cache. [T24]
8. UDP/53 to Biznet's published resolvers 203.142.72.98 and 182.253.196.238 is not intercepted. Both resolvers return the same block address 202.169.44.80. [T25]
9. No HTTP Host-header filtering, TLS SNI filtering or QUIC SNI filtering was observed for ten DNS-blocked names. No injected packet (RST, redirect, alert) with an off-path TTL appeared in either capture. [T32, T34]
10. pornhub.com (66.254.114.41) and bet365.com (5.226.179.10) are dropped silently at the IP level, ICMP included. 5.226.179.1 in bet365's /24 is reachable. [T32, T33]
11. All intercepted replies in T37 came from one host (one IP ID counter, TTL 57), reached at IP TTL 7 for some destinations and 8 for others. [T37]
12. AdGuard DoQ (UDP/853) worked from Biznet at 22:49. [T35]
13. From 22:40:16 to 23:38:41, AdGuard was reachable on 853 and 443 at all four addresses from the laptop and the router in all 31 rounds, and AdGuard DoT returned filtered answers in all 31. [T21]

## Not proven, inferred, or contradictory

- **Round 1 Proven #11 is withdrawn in part.** AdGuard's resolvers send ECS 203.142.82.0/24 for this client over TCP, DoT and DoH, but the evidence that Biznet source-NATs traffic to AdGuard is weak. The reported `ip` changes per query and once named a Biznet mail host. AdGuard may substitute a representative subnet. Not resolved. [T36]
- **Round 1 T18's "853 and 443 took different Cogent next hops".** The T21 traceroutes show the next hop after Biznet varying between 154.18.17.2, 154.18.33.74, 154.54.92.70 and 79.127.194.51 from probe to probe within a single traceroute, for both ports. Each traceroute probe is a new flow, and the next hop changes between probes of one run, which fits per-flow load balancing. A route tied to port 853 is not shown. [T21]
- **What the fan-out means.** Several cache addresses resolving one query fits a front end that forwards each query to more than one backend, or unbound instances that each receive it. The configuration was not seen. [T28]
- **Why two interception hops.** Two routes diverting to one front end is an inference from TTL and latency. Routing tables were not seen. [T37] (Round 3: 8.8.8.8 was caught at hop 7 while staying in the slower latency group, so the hop split and the latency split do not coincide. [T38, T48])
- **Stale ECH configs.** The 3600 s TTL means an ECH config can outlive a rotation. No failure was observed or tested. [T23]
- **First-SYN loss to xvideos.com and xnxx.com.** Seen on three of four connections, cause unknown, connections succeeded. [T32]
- **Query logging or replay by Biznet.** No later queries or unexpected sources appeared within about an hour of each send (T30). That is evidence of absence only for replays that hit the authoritative server within the hour. Passive collection or longer-delayed replay cannot be seen with this method.
- **Rate limiting** above 50 queries in 2 ms was not tested, to keep traffic light. [T26]
- **Not tested this round:** IPv6 (none at home), source ports below 1024 (need root), HTTP/3 requests (no client, so only handshakes were tested), an outside vantage point (no Mullvad this round, so the T21 results have no simultaneous outside control).
