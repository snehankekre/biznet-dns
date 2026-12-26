# Biznet DNS interception: evidence log, 17 Dec 2026

> In this repo: this file and its logs, scripts and block page were in `round1/` of my working folder and now live in `evidence/round1/`. Paths below are relative to this folder. The Python `venv/` is not included (`python3 -m venv venv && venv/bin/pip install dnspython==2.7.0` recreates it). Local paths in the logs are shortened to `~`, the router SSH key path to `~/.ssh/<router-key>`, and the router's SSH key fingerprint and the Mac's Tailscale details are masked.

All times are WITA (UTC+8). Vantage point: MacBook (192.168.50.205) behind an Asus RT-AX52 (192.168.50.1, WAN 192.168.18.79), behind a Biznet ONT (192.168.18.1, PPPoE, WAN 10.109.x.x) and Biznet's carrier-grade NAT, Biznet Home, AS17451, public NAT address 112.78.x.x (masked), Denpasar. The CGNAT detail was found on 18 Dec, after these tests. Outside vantage point for comparison: Mullvad WireGuard relay my-kul-wg-002, Kuala Lumpur.

Every test below has a raw log in `logs/`, named by test number. Each log entry carries its own timestamp, the exact command, and full output. Scripts used by the tests are in this folder: `scope.sh`, `fp.sh`, `tamper.sh`, `cap.sh`, `cap2.sh`, `q.py` (dnspython 2.7.0 client for UDP/TCP/DoT), `matrix.py`, `sni.py`, `repeat.py`, `ttlprobe.py`. In the logs, the last two octets of the public NAT address and all MAC addresses are masked.

Tools: macOS `dig` 9.10.6, curl 8.7.1, LibreSSL 3.3.6, `tcpdump` (the user is in `access_bpf`, so capture runs without root), Python 3.14 with dnspython 2.7.0 in `venv/`. The router has no `tcpdump`, so every packet capture is from the Mac's en0, after three layers of NAT (Biznet's carrier-grade NAT, the ONT and the Asus).

Home IPv6: none. `ipv6_service` on the router is `disabled` and `/proc/sys/net/ipv6/conf/eth1/disable_ipv6` is 1 (log 00). Every test below is IPv4. The interceptor's upstream side uses IPv6 (T02).

Prior findings from the earlier session (about 21:00 to 22:10) are restated in the brief and are not repeated here, except where a test below confirms or contradicts them.

---

## T01. Which destinations answer UDP and TCP port 53

22:11:35. `scope.sh` (log 01). For each IP: `dig +time=2 +tries=1 [+tcp] example.com A @IP`.

Trimmed output (UDP rows first, then the TCP row for the same IP):

```
8.8.8.8         Google-DNS            udp NOERROR flags=[qr rd ra]    ans=3600/104.20.23.154 ...
8.8.8.8         Google-DNS            tcp NOERROR flags=[qr rd ra ad] ans=300/104.20.23.154 ...
1.1.1.1         Cloudflare-DNS        udp NOERROR flags=[qr rd ra]    ans=3600/...
1.1.1.1         Cloudflare-DNS        tcp NOERROR flags=[qr rd ra ad] ans=53/...
198.41.0.4      a.root-servers.net    udp NOERROR flags=[qr rd ra]    ans=3595/104.20.23.154 ...
198.41.0.4      a.root-servers.net    tcp NOERROR flags=[qr rd]       ans=            (referral, no RA)
216.239.32.10   ns1.google.com        udp NOERROR flags=[qr rd ra]    ans=3594/...
216.239.32.10   ns1.google.com        tcp REFUSED flags=[qr rd]
192.5.6.30      a.gtld-servers.net    udp NOERROR flags=[qr rd ra]    ans=3594/...
151.101.1.140   Fastly-web            udp NOERROR ans=3593/...   tcp timed out
17.253.144.10   Apple-web             udp NOERROR ans=3591/...   tcp timed out
23.192.228.80   Akamai-web            udp NOERROR ans=3589/...   tcp timed out
140.82.112.3    GitHub-web            udp NOERROR ans=3587/...   tcp timed out
13.107.42.14    Microsoft-web         udp NOERROR ans=3585/...   tcp refused
182.253.187.117 Biznet-router-hop     udp NOERROR ans=3581/...   tcp timed out
85.214.132.117  Germany-Strato        udp NOERROR ans=3579/...   tcp timed out
133.130.96.1    Japan-GMO             udp NOERROR ans=3577/...   tcp refused
200.160.2.3     Brazil-NICbr          udp NOERROR ans=3576/...   tcp timed out
192.0.2.1       TEST-NET-1 (bogon)    udp NOERROR ans=3570/...   tcp timed out
1.2.3.4, 198.51.100.1, 203.0.113.1, 10.255.255.1, 100.64.0.1, 240.0.0.1: no reply on UDP or TCP
112.78.100.100  Biznet customer range: no reply on UDP or TCP
(Correction, round 3 T42: 112.78.100.100 is PT Cyber Network Indonesia's, not Biznet's, and is not announced in BGP.)
194.242.2.2     Mullvad DNS: no reply on UDP or TCP
192.168.18.1    Biznet ONT            udp NOERROR ans=30/...     tcp NOERROR ans=30/...
```

Finding: a recursive answer comes back for UDP/53 sent to any of 20 public destinations, including hosts that run no DNS service (Fastly, Apple, Akamai, GitHub, Microsoft), authoritative-only servers that never recurse (a.root-servers.net, a.gtld-servers.net, ns1.google.com), and the reserved documentation address 192.0.2.1. All of them carry the RA flag and one TTL that falls by about one second per second across different destination IPs (3600, 3599, 3595, ..., 3570 over 25 seconds). That is one shared cache answering for every address. TCP/53 is untouched: the root server returns its real referral without RA, ns1.google.com returns its real REFUSED, and web servers time out or refuse. Interception is UDP only.

## T02. Fingerprint of the interceptor, UDP vs TCP to the same IPs

22:12:40. `fp.sh` (log 02). Queries: `dig [+tcp] +short CH TXT version.bind|hostname.bind|id.server @IP`, `TXT o-o.myaddr.l.google.com`, `A whoami.akamai.net`, `CH TXT whoami.cloudflare`, `+nsid`.

```
@1.1.1.1 udp     version.bind "unbound 1.19.2"   hostname.bind "dns-btv-redirect"   id.server "dns-btv-redirect"
                 o-o.myaddr "2404:8000:11:2:250:56ff:fe88:859e"   whoami.akamai 203.142.84.212   no NSID
@1.1.1.1 tcp     id.server "cgk02"   NSID "cgk01"   whoami.cloudflare "112.78.x.x"   o-o.myaddr "172.68.208.140"
@8.8.8.8 udp     identical to @1.1.1.1 udp (unbound 1.19.2 / dns-btv-redirect / same IPv6 / 203.142.84.212)
@8.8.8.8 tcp     NSID "gpdns-sin"   o-o.myaddr "172.217.43.158" "edns0-client-subnet 112.78.x.0/24"
@94.140.14.14 udp  identical to @1.1.1.1 udp
@94.140.14.14 tcp  CHAOS queries: "malformed message packet" (AdGuard behaviour)
                   o-o.myaddr "edns0-client-subnet 203.142.82.0/24" "2a02:6ea0:d16a::8"
@192.0.2.1 udp   identical to @1.1.1.1 udp;  tcp: timed out
@192.168.18.1 udp  no CHAOS answer;  o-o.myaddr "203.142.72.98";  whoami.akamai 182.253.196.238
```

Finding: UDP/53 to Cloudflare, Google, AdGuard and a bogon all reach the same server, which identifies itself as `unbound 1.19.2` with hostname `dns-btv-redirect`. Over TCP the real operators answer with their own identifiers (Cloudflare `cgk01`/`cgk02` = Jakarta, Google `gpdns-sin`). The interceptor resolves upstream from `2404:8000:11:2:250:56ff:fe88:859e` (and `...fe88:d741` in T03), inside Biznet's 2404:8000::/32. Both addresses are EUI-64 with the OUI 00:50:56, which is VMware's. The ONT's DNS forwarder is a different system: it uses Biznet resolvers 203.142.72.98 and 182.253.196.238 and gives no CHAOS answer.

## T03. Whois, PTR, and who AdGuard sees as the client

22:13:14 and 22:25:34 (log 03), PTRs via verified DoT to 1.1.1.1 in log 04.

```
203.142.84.212  BIZNET-ID, Biznet Networks, Jakarta.  PTR dns-cache2i.biz.net.id.
2404:8000:11:2::/..  BIZNET-AP-IDNIC-ID-20081114, Biznet ISP, Jakarta (no PTR, NXDOMAIN under jktns1.biz.net.id)
202.169.44.80   BIZNET-AP, Biznet Networks, route 202.169.32.0/19
149.102.250.14  Cogent range, PTR dns.adguard-dns.com.  (AdGuard's resolver egress)

$ dig +tcp +short TXT whoami.ds.akahelp.net @94.140.14.14
"ip" "203.142.82.225"   "ecs" "203.142.82.0/24/24"   "ns" "149.102.250.14"
$ dig +tcp +short TXT whoami.ds.akahelp.net @8.8.8.8
"ns" "2404:6800:4003:c1a::12e"   "ecs" "112.78.x.0/24/24"
$ dig +tcp +short TXT whoami.ds.akahelp.net @1.1.1.1
"ns" "172.68.153.90"   "ecs" "112.78.x.0/24/24"
$ dig +short TXT whoami.ds.akahelp.net @8.8.8.8          (UDP, intercepted)
"ns" "2404:8000:11:2:250:56ff:fe88:d741"
```

Finding: the interceptor recurses over IPv4 from 203.142.84.212 (the `whoami.akamai.net` answer in T02), and that address has the PTR `dns-cache2i.biz.net.id`. Separately, AdGuard sees this connection arriving from 203.142.82.0/24 (Biznet), while Google and Cloudflare see the /24 of the line's public NAT address (112.78.x.0/24). Traffic to AdGuard's addresses leaves Biznet with a different source address from traffic to Cloudflare or Google.

## T04. Ground truth over verified DoT

22:13:41 (log 04). `q.py dot 1.1.1.1 ...` (TLS to 1.1.1.1:853). Also TCP/53 to AdGuard.

```
dot 1.1.1.1 id.server TXT/CH: NOERROR ans=[0 TXT "cgk02"]
dot 1.1.1.1 version.bind TXT/CH: REFUSED
$ dig +tcp doubleclick.net @94.140.14.14 +short   ->  0.0.0.0
$ dig doubleclick.net @94.140.14.14 +short        ->  142.250.4.113 ... (six Google IPs)
```

Finding: Cloudflare over DoT identifies as `cgk02` and refuses `version.bind`, so `unbound 1.19.2` is not Cloudflare. TCP/53 to 94.140.14.14 reaches real AdGuard, which blocks `doubleclick.net` with 0.0.0.0. UDP/53 to the same IP gets the interceptor's unfiltered answer. AdGuard's IPs are reachable on TCP/53 from Biznet.

## T05. Answer tampering, 24 domains

22:14:07 (log 05). `tamper.sh`: UDP to 8.8.8.8 (intercepted), UDP to the ONT, TCP to 8.8.8.8, and Cloudflare DoH JSON at `https://1.1.1.1/dns-query`.

```
vimeo.com        udp@8.8.8.8: 202.169.44.80  ONT: 202.169.44.80  tcp@8.8.8.8: 162.159.138.60 162.159.128.61  DoH: same as tcp
pornhub.com      udp: 202.169.44.80   ONT: 202.169.44.80   tcp/DoH: 66.254.114.41
xvideos.com      udp: 202.169.44.80   ONT: 202.169.44.80   tcp/DoH: 89.222.127.1-15
bet365.com       udp: 202.169.44.80   ONT: 202.169.44.80   tcp/DoH: 5.226.179.10
1xbet.com        udp: 202.169.44.80   ONT: 202.169.44.80   tcp/DoH: 104.18.41.64 172.64.146.192
stake.com        udp: 202.169.44.80   ONT: 202.169.44.80   tcp/DoH: 104.18.37.229 172.64.150.27
thepiratebay.org udp: 202.169.44.80   ONT: 202.169.44.80   tcp/DoH: 162.159.136.6 162.159.137.6
reddit.com, archive.org, tumblr.com: same answers on all four paths
adguard-dns.io, adguard.com, nextdns.io, dns.nextdns.io, controld.com, mullvad.net, protonvpn.com,
nordvpn.com, dns.google, cloudflare-dns.com, dns.quad9.net, example.com: same answers on all four paths
dns.adguard-dns.com  udp, ONT, tcp@8.8.8.8: 185.113.30.30    DoH 1.1.1.1: 94.140.15.15 94.140.14.14
nx-1797516847-qzv.com  NXDOMAIN on all four paths
```

Finding: the interceptor and the ONT's resolver return the same block address, 202.169.44.80 (Biznet), for seven domains. Plain TCP/53 to 8.8.8.8 matches DoH for every name, so the TCP path is unmodified. No VPN or DNS-provider domain is DNS-blocked, the resolver hostnames resolve correctly, and NXDOMAIN is passed through without rewriting. The `dns.adguard-dns.com` difference comes from AdGuard, see T11.

## T06. The block page

22:14:24 (log 06, HTML in `blockpage/`).

```
$ curl -s -D - -H 'Host: vimeo.com' http://202.169.44.80/
HTTP/1.1 302 Moved Temporarily
Server: nginx
Location: https://www.biznetnetworks.com/safesurf
$ curl -s -m 10 --connect-to vimeo.com:443:202.169.44.80:443 https://vimeo.com/   -> exit 7 (connection refused)
$ curl -sL https://www.biznetnetworks.com/safesurf  -> 200, <title>Safesurf Source - Biznet Networks
  "Situs Terlarang / Forbidden Site ... terindikasi mengandung pornografi, judi, phising/malware, SARA ataupun Proxy.
   Sesuai dengan Peraturan Pemerintah ... Undang-Undang Nomor 36 Tahun 1999 tentang Telekomunikasi Pasal 21"
```

Finding: 202.169.44.80 runs nginx on port 80 only and redirects every Host to Biznet's "Safesurf" page, which cites Law 36/1999 on Telecommunications, Article 21. HTTPS to a blocked name therefore fails with connection refused, with no page shown.

## T07. DNSSEC

22:14:37 (log 07).

```
$ dig +dnssec dnssec-failed.org A @8.8.8.8          -> SERVFAIL           (intercepted UDP)
$ dig +dnssec +cd dnssec-failed.org A @8.8.8.8      -> SERVFAIL, flags qr rd ra cd
$ dig +dnssec rhybar.cz A @8.8.8.8                  -> SERVFAIL
$ dig +dnssec dnssec-failed.org A @192.168.18.1     -> NOERROR 96.99.227.255 + RRSIG   (ONT resolver)
$ dig +dnssec cloudflare.com A @1.1.1.1             -> NOERROR, flags qr rd ra (no ad), A 3600 + RRSIG A 13 2 300 ...
$ dig +tcp +dnssec cloudflare.com A @1.1.1.1        -> NOERROR, flags qr rd ra ad, A 28 + RRSIG
$ dig +adflag cloudflare.com A @1.1.1.1             -> flags qr rd ra (no ad)
```

Finding: the interceptor validates DNSSEC (bogus zones return SERVFAIL) and ignores the CD bit. It never sets the AD flag, even when asked with `+adflag`, while the real 1.1.1.1 over TCP does. It passes RRSIG records through. The ONT's resolver does not validate and hands out the bogus answer. The RRSIG for cloudflare.com carries an original TTL of 300 while the interceptor serves the A record with TTL 3600, so the interceptor rewrites TTLs upward (T08).

## T08. TTL floor, source port, destination port, EDNS

22:14:56 (log 08).

```
google.com   udp@8.8.8.8 TTL 1558   tcp@8.8.8.8 TTL 300
github.com   udp@8.8.8.8 TTL 3588   tcp@8.8.8.8 TTL 60
ttl-<epoch>.example.org (NOERROR/NODATA)  udp SOA TTL 3600   tcp SOA TTL 1800
dig -b 192.168.50.205#5353|#40000|#61000 CH TXT hostname.bind @8.8.8.8  -> "dns-btv-redirect" each time
dig -b ...#53 / #123  -> isc_socket_bind: permission denied (not testable without root)
dig -p 5353|54|443|853 CH TXT hostname.bind @8.8.8.8  -> timed out each time
+noedns: answered, no OPT.   +bufsize=4096: reply advertises udp 1232.   +edns=1: BADVERS.
+subnet=1.2.3.0/24 TXT o-o.myaddr.l.google.com: only "2404:8000:11:2:250:56ff:fe88:859e", no ECS echoed
```

Finding: positive and negative answers come back with TTLs up to 3600 where the authoritative TTL is 60 to 1800, which matches unbound's `cache-min-ttl: 3600` (the setting itself is an inference). Every unprivileged source port tested is intercepted. Only destination port 53 is caught. The EDNS behaviour (1232-byte buffer, BADVERS on version 1) is stock unbound. Client ECS is not forwarded.

## T09. Encrypted DNS matrix over Biznet

22:15:23 (log 09). `matrix.py`: TCP connect (4 s timeout) then a verified TLS handshake with the provider's hostname as SNI.

```
AdGuard  94.140.14.14   853 TCP TIMEOUT        443 TCP ok 33ms, TLS ok, CN=dns.adguard-dns.com
AdGuard  94.140.15.15   853 TCP RST 32ms       443 ok
AdGuard  94.140.14.140  853 TCP TIMEOUT        443 ok
AdGuard  94.140.14.15   853 TCP TIMEOUT        443 ok
AdGuard  185.113.30.30  853 TCP RST 2034ms     443 ok
ControlD 76.76.2.0 / 76.76.2.2 / 76.76.10.0   853 TCP RST 33ms    443 ok
NextDNS  45.90.28.0, 45.90.30.0               853 ok, 443 ok
Cloudflare 1.1.1.1, 1.0.0.1, 1.1.1.2, 1.1.1.3 853 ok 22ms, 443 ok
Google   8.8.8.8, 8.8.4.4                     853 ok, 443 ok
Quad9    9.9.9.9, 149.112.112.112             853 ok, 443 ok
Mullvad  194.242.2.2                          853 TIMEOUT, 443 TIMEOUT
OpenDNS  208.67.222.222                       853 ok, 443 ok
```

Finding: at 22:15, port 853 failed on all five AdGuard addresses while port 443 on the same addresses completed TLS with AdGuard's certificate. Every other provider except ControlD and Mullvad worked on both ports. DoQ (UDP/853) was not tested because no QUIC client was available on the Mac or router.

## T10. Packet capture: intercepted replies and SYN outcomes

22:16:06 (`cap.sh`, logs 10 and 10-capture.pcap.txt).

```
8.8.8.8.53       > 192.168.50.205: UDP, ttl 57, id 23043   (intercepted)
192.0.2.1.53     > 192.168.50.205: UDP, ttl 57, id 23055   (intercepted)
151.101.1.140.53 > 192.168.50.205: UDP, ttl 57, id 23073   (intercepted)
8.8.8.8.53       > ...: TCP SYN-ACK, tos 0x88, ttl 108, id 0       (real Google over TCP)
1.1.1.1.853      > ...: SYN-ACK ttl 55
94.140.15.15.853 : 5 SYNs sent 22:16:13-22:16:17, no reply
94.140.15.15.443 > ...: SYN-ACK ttl 54 (34 ms)
94.140.14.14.853 : 4 SYNs, no reply
94.140.14.14.443 > ...: SYN-ACK ttl 54
76.76.2.0.853    > ...: RST, ttl 54, id 0 (33 ms)
76.76.2.0.443    > ...: SYN-ACK ttl 54
185.113.30.30.853: 5 SYNs, no reply
```

Finding: the three spoofed replies, claiming three unrelated source addresses, have the same IP TTL (57) and consecutive IP ID values from one counter (23043, 23055, 23073 within 70 ms). One host forged all three. A TTL of 57 is consistent with a Linux sender (initial TTL 64) seven hops from the Mac. The real Google reply has TTL 108 and DSCP 0x88. The AdGuard 853 failures in this window were silent SYN drops. ControlD's 853 RST has the same TTL as its 443 SYN-ACK, which points to the ControlD host itself.

## T11. The same matrix through Mullvad (Kuala Lumpur)

22:16:53 to 22:17:25 (log 11). Mullvad disconnected at 22:17:25.

```
AdGuard all five IPs: 853 ok (45 ms, one 1045 ms), 443 ok, TLS CN=dns.adguard-dns.com
ControlD 76.76.2.0 / .2.2 / .10.0: 853 TCP RST 47 ms, 443 ok
Mullvad 194.242.2.2: 853 and 443 TIMEOUT
All other providers: ok on both ports
dot 94.140.14.14 doubleclick.net (SNI dns.adguard-dns.com): 0.0.0.0
dot 94.140.14.14 whoami.ds.akahelp.net: "ecs" "217.198.191.0/24/24"
curl 'https://dns.google/resolve?name=dns.adguard-dns.com&type=A'                              -> 94.140.14.14, 94.140.15.15
curl 'https://dns.google/resolve?name=dns.adguard-dns.com&type=A&edns_client_subnet=112.78.x.0/24' -> 185.113.30.30
```

Finding: AdGuard DoT and DoH work from Kuala Lumpur at the same minute they failed from Biznet, so the AdGuard servers were up. ControlD refuses 853 on its bare anycast IPs from both vantage points, so that RST is ControlD's and has nothing to do with Biznet. AdGuard's authoritative DNS answers `dns.adguard-dns.com` with 185.113.30.30 (AS212772, AdGuard Software Ltd) when the client subnet is Indonesian, which explains the T05 difference. 194.242.2.2 failed from both vantage points and is inconclusive here (see T18). The IPv6 AdGuard test (2a10:50c0::ad1:ff) did not run because of a shell quoting error in the command, and the home line has no IPv6 to test from.

## T12. SNI vs IP

22:17:47 (log 12). `sni.py IP:PORT:SNI` (certificate verification off; this only checks whether the handshake completes).

```
1.1.1.1:853  SNI=dns.adguard-dns.com: TLS handshake completed, cert CN=cloudflare-dns.com
1.1.1.1:443  SNI=dns.adguard-dns.com: TLS handshake completed, cert CN=adguard-dns.com
1.1.1.1:443  SNI=pornhub.com:         completed
1.1.1.1:443  SNI=vimeo.com:           completed, cert CN=vimeo.com
94.140.14.14:443 SNI=cloudflare-dns.com: TLS alert internal error (AdGuard rejecting an unknown name)
94.140.14.14:853 SNI=cloudflare-dns.com: TCP fail TimeoutError
8.8.8.8:443  SNI=dns.adguard-dns.com: completed, cert CN=dns.google
66.254.114.41:443 (pornhub's real IP), any SNI: TCP fail TimeoutError
162.159.138.60:443 SNI=vimeo.com: completed;  curl https://vimeo.com/ via that IP: HTTP 302
https://adguard.com/ 302, https://adguard-dns.io/ 302
ping 94.140.14.14 / 94.140.15.15: 3/3 replies, 34 ms;  ping 194.242.2.2: 0/3
```

Finding: the AdGuard hostname in the SNI field triggers nothing on an allowed IP, and a harmless SNI on AdGuard's IP does not help, because 94.140.14.14:853 fails at the SYN, before any TLS is sent. Whatever stopped AdGuard DoT in this window acted on IP and port. No SNI filtering was seen for pornhub.com or vimeo.com on this path. AdGuard's websites and ICMP to its resolvers work.

## T13. Repeat test, every ~70 s

22:17:47 to 22:29 (log 13). `repeat.py`: plain TCP connect, 3 s timeout. `okN` = connected in N ms, `RSTN` = refused after N ms.

```
time      14.14:853 14.14:443 15.15:853 15.15:443 14.140:853 14.140:443 185.113:853 185.113:443 1.1.1.1:853 1.1.1.1:443
22:17:47  RST34     ok34      RST2039   ok34      RST1034    ok34       TIMEOUT     ok32        ok22        ok22
22:18:54  TIMEOUT   ok34      TIMEOUT   ok34      TIMEOUT    ok33       TIMEOUT     ok35        ok22        ok22
22:20:06  TIMEOUT   ok1590    ok170     ok126     ok73       ok1039     ok1798      ok35        ok22        ok22
22:21:14  ok517     ok1709    TIMEOUT   ok802     ok488      ok590      ok702       TIMEOUT     ok27        ok23
22:22:25  ok1410    ok537     ok2612    TIMEOUT   ok837      ok1636     ok1847      ok2535      ok23        ok22
22:23:39  TIMEOUT   ok1200    ok1142    ok2144    ok582      ok1024     ok305       ok1564      ok22        ok22
22:24:50  ok1467    ok1536    ok1536    ok97      ok1041     ok141      ok207       ok493       ok22        ok23
22:27:16  ok1112    ok577     ok1040    ok125     ok35       ok37       ok34        ok1602      ok23        ok22
22:28:20  ok36      ok34      ok1036    ok33      ok35       ok35       ok35        ok36        ok22        ok22
22:29:22  ok37      ok33      ok34      ok34      ok34       ok33       ok34        ok34        ok23        ok22
```

Finding: the AdGuard results went through three phases. Until 22:19, port 853 on every AdGuard address failed and port 443 connected in 33 to 35 ms, a clean split by port. From 22:20 to about 22:27 both ports on AdGuard connected after 0.1 to 2.6 s, which is the 1 s SYN retransmit timer firing once or twice, with occasional timeouts on either port. By 22:29 every AdGuard address connected on both ports in 33 to 37 ms. Cloudflare stayed at 22 to 27 ms throughout. Router-side tests agree with the first phase (T15).

## T14. Router syslog, 19:00 to 22:00

22:18 (logs 14-*). `grep -E '^Dec 17 (19|20|21):' /jffs/syslog.log`, excluding Wi-Fi driver lines.

```
Dec 17 16:48:12 ntp: start NTP update
(no non-Wi-Fi lines between 16:48:12 and 21:31:33)
Dec 17 21:31:33 aaews[1979]: Tunnel built successfully.
Dec 17 21:33:45 AUTO_UPGRADE: To download fw/rsa, Start ... RT-AX52_3004_388_34314
(358 lines stamped "May  5" 2018, the pre-NTP boot clock, including
 May  5 13:05:35 dhcp client: bound 192.168.18.79/255.255.255.0 via 192.168.18.1 for 3600 seconds.
 May  5 13:05:41 WAN(0) Connection: WAN(0) was restored (1000).)
Dec 17 21:35:15 rc_service: ntp 1903:notify_rc restart_stubby
Dec 17 21:35:31 crond[1362]: time disparity of 4533630 minutes detected
Dec 17 21:59:24 rc_service: service 4696:notify_rc restart_dnsmasq
Dec 17 22:00:08 / 22:09:32 rc_service: notify_rc restart_stubby
```

Finding: the router logged no WAN, DHCP, dnsmasq or stubby event between 16:48 and the firmware upgrade at 21:33. Stubby on this firmware does not write to syslog, so the log cannot show when AdGuard DoT began to fail. The current stubby config (log 15) is `tls_authentication: GETDNS_AUTHENTICATION_NONE` with transport order TLS, UDP, TCP. If DoT to Cloudflare fails, stubby falls back to plain UDP/53 to 1.1.1.1, which the interceptor answers with filtered, TTL-inflated replies.

## T15. Same tests from the router

22:18:50 (log 15). `echo | openssl s_client -connect IP:PORT -servername dns.adguard-dns.com`, killed after 5 s. (The first attempt in this log used `curl -w`, which prints nothing on the router's curl, and is void.)

```
router 94.140.14.14:853  -> no TCP connection within 5s
router 94.140.14.14:443  -> CONNECTED
router 94.140.15.15:853  -> no TCP connection within 5s
router 94.140.15.15:443  -> CONNECTED
router 94.140.14.140:853 -> no TCP connection within 5s
router 185.113.30.30:853 -> no TCP connection within 5s
router 1.1.1.1:853       -> CONNECTED
router 8.8.8.8:853       -> CONNECTED
```

Finding: the router, one NAT closer to Biznet, saw the same split as the laptop at 22:18. The Asus is not causing it.

## T16. Hop distance of whatever answers

22:19:43 (log 16). `ttlprobe.py`: send a real DNS query over UDP, or a TCP SYN, with IP TTL set to 1, 2, 3 ... and record the first TTL that gets an answer.

```
udp 8.8.8.8:53       first answer at IP TTL 8
udp 1.1.1.1:53       first answer at IP TTL 7
udp 192.0.2.1:53     first answer at IP TTL 7
udp 151.101.1.140:53 first answer at IP TTL 7
udp 192.168.18.1:53  first answer at IP TTL 2
tcp 8.8.8.8:53       open at TTL 11
tcp 1.1.1.1:53 / :853  open at TTL 10
tcp 94.140.14.14:53  open at TTL 13
tcp 94.140.14.14:443 open at TTL 14
tcp 94.140.14.14:853 open at TTL 14   (this window, 853 worked)
tcp 94.140.15.15:853 open at TTL 15
```

Finding: UDP/53 queries are answered once they travel 7 hops (Mac, Asus, ONT, then four or five Biznet hops). The real resolvers sit 10 to 15 hops away. This agrees with the reply TTL of 57 in T10. In the traceroute from the brief, hop 7 is 182.253.187.117, so the interceptor sits in Biznet's core near there, five hops past the ONT. The ONT is excluded as the interceptor because it answers at TTL 2 with a different identity (T02).

## T17. Capture of RSTs from AdGuard

22:21:49 to 22:23:55 (`cap2.sh`, logs 17 and 17-capture-rst.pcap.txt; `repeat.py` traffic is also in this capture).

```
22:21:55 94.140.15.15.853  S.  ttl 54
22:21:57 94.140.15.15.853  R.  ttl 54 id 18317
22:22:07 185.113.30.30.853 R   ttl 55 id 0
22:22:28 94.140.14.14.853  R   ttl 55 id 0
22:23:22 94.140.15.15.853  R   ttl 54 id 0
22:23:43 94.140.14.14.443  R.  ttl 54 id 25801
(every SYN-ACK and RST from 94.140.0.0/23 and 185.113.30.30 in the capture has ttl 54 or 55; no ICMP)
```

Finding: every RST from AdGuard addresses arrived with the same IP TTL as that address's SYN-ACKs (54 or 55). No RST carried the TTL 57 of the in-path interceptor, and no ICMP unreachable appeared. Several of these RSTs follow client-side aborts (curl gave up at 3 s and a late SYN-ACK then met a closed socket), so they are normal TCP teardown. Nothing here shows a forged RST.

## T18. Traceroutes

22:24:24 (log 18). `traceroute -n -w 1 -q 1 -P tcp -p PORT` and `-I` for ICMP.

```
tcp 853 -> 94.140.14.14: 192.168.50.1, 192.168.18.1, 10.109.64.1, * x6, 154.18.17.2 (Cogent), 154.18.17.2, 79.127.170.11, 79.127.170.13 (CDN77 SG), 94.140.14.14 (hop 14)
tcp 443 -> 94.140.14.14: ..., 10.109.64.1, * x6, 154.54.92.70 (Cogent), 79.127.194.51, *, 79.127.170.13, *, 94.140.14.14 (hop 15)
udp 53 -> 8.8.8.8: ..., 10.109.64.1, *, 172.20.3.121, 182.253.187.244, 142.250.174.104 (Google) ...
icmp -> 194.242.2.2: ..., 10.109.64.1, *, 202.169.59.77, *, *, 202.169.59.78, 202.169.59.77, * ...
icmp -> 192.0.2.1: ..., 10.109.64.1, *, *, 172.20.2.93, * ...
icmp -> 198.51.100.1: ..., 10.109.64.1, * ...
```

Finding: AdGuard is reached through Cogent and CDN77 Singapore, and the 853 and 443 probes took different Cogent next hops (154.18.17.2 and 154.54.92.70), so the path to AdGuard is load-balanced and varies with port. Mullvad DNS 194.242.2.2 bounces between two Biznet routers (202.169.59.77 appears at hops 5 and 9, .78 at hop 8), a routing loop inside Biznet. That explains the timeouts to 194.242.2.2 on every port in T01 and T09. 192.0.2.1 is carried at least to a 172.20.x core router, which is far enough to reach the interceptor, while 198.51.100.1 dies earlier.

## T19. The ONT

22:25:51 (log 19).

```
$ curl -s -D - http://192.168.18.1/    -> 200, <title></title>, loads Cuscss/login.css, multilingual login strings
$ curl -sk https://192.168.18.1/       -> connection refused
$ dig CH TXT version.bind @192.168.18.1 -> timed out
```

Finding: the ONT serves a login page on port 80 only, with a stylesheet path (`Cuscss/login.css`) used by Huawei ONTs. That model attribution is an inference. Its DNS forwarder caps TTLs at 30 (T01), does not validate DNSSEC (T07), and forwards to Biznet resolvers 203.142.72.98 and 182.253.196.238 (T02).

## T20. IP blocking for some blocked domains

22:26:18 to 22:27:04 (log 20). `curl -m 4 telnet://IP:PORT`, via Biznet and then via Mullvad. Mullvad disconnected at 22:27:04.

```
                     Biznet          Mullvad
66.254.114.41:443    no connect      1.29 s   (pornhub.com)
66.254.114.41:80     no connect      1.29 s
5.226.179.10:443     no connect      1.04 s   (bet365.com)
89.222.127.7:443     0.19 s          1.28 s   (xvideos.com)
162.159.138.60:443   0.02 s          1.05 s   (vimeo.com)
```

Finding: for pornhub.com and bet365.com, Biznet also drops traffic to the real IPs, which are reachable from Kuala Lumpur. For xvideos.com and vimeo.com the DNS answer is the only block.

---

## Proven

1. Biznet answers every UDP/53 query sent to any routed destination, using one shared resolver that impersonates the destination address. [T01, T02, T10, T16]
2. The interceptor identifies itself as `unbound 1.19.2`, hostname `dns-btv-redirect`, and recurses from Biznet IPv6 addresses in 2404:8000:11:2::/64 and the Biznet IPv4 address 203.142.84.212, whose PTR is `dns-cache2i.biz.net.id`. [T02, T03]
3. One host forges all intercepted replies: identical IP TTL 57 and one IP ID counter across three spoofed sources. It sits about seven hops from the Mac, five past the ONT, inside Biznet. [T10, T16]
4. Only UDP with destination port 53 is intercepted. TCP/53 reaches the real servers unmodified, and other UDP ports to 8.8.8.8 are untouched. [T01, T04, T05, T08]
5. The interceptor rewrites answers for blocked domains to 202.169.44.80, which redirects to Biznet's Safesurf page citing Law 36/1999 Article 21. The ONT's resolver returns the same block address. [T05, T06]
6. The interceptor overrides the resolver a user picked. AdGuard's filtering (doubleclick.net = 0.0.0.0) disappears on UDP/53 and returns on TCP/53 and DoT. [T04, T11]
7. The interceptor validates DNSSEC but never sets AD, ignores CD (corrected in round 3 T43: a query on its own is handled as CD asks, but a second query for the same name within one to two seconds gets the first one's result; T07's +cd query followed a query without CD), and serves TTLs up to 3600 where the authoritative TTL is 60 to 1800. [T07, T08]
8. NXDOMAIN is not rewritten, and none of the tested DNS-provider or VPN-provider domains are DNS-blocked. [T05]
9. Between 22:15 and 22:19, TCP/853 to all five AdGuard addresses failed from both the laptop and the router while TCP/443 to the same addresses worked, and AdGuard DoT worked from Kuala Lumpur in the same minutes. [T09, T10, T11, T13, T15]
10. The 853 failures in that window were silent SYN drops or RSTs carrying the far end's TTL. No forged RST, no ICMP, and no SNI-based filtering were observed. [T10, T12, T17]
11. Traffic to AdGuard leaves Biznet from 203.142.82.0/24 and crosses Cogent, while traffic to Cloudflare and Google leaves from the /24 of the line's public NAT address. [T03, T18] Withdrawn in part in round 2 (EVIDENCE2.md, T36). What holds is that AdGuard's resolvers send ECS 203.142.82.0/24 for this line.
12. ControlD refuses 853 on its anycast IPs from both Biznet and Mullvad, so ControlD's DoT result is unrelated to Biznet. [T09, T10, T11]
13. Mullvad DNS 194.242.2.2 is unreachable from Biznet because of a routing loop between 202.169.59.77 and 202.169.59.78. [T01, T09, T12, T18]
14. Biznet drops traffic to the real IPs of pornhub.com and bet365.com, in addition to the DNS block. [T12, T20]
15. The ONT is not the interceptor. [T02, T16, T19]

## Not proven, inferred, or contradictory

- **Whether Biznet blocks AdGuard DoT on purpose.** The 22:15 to 22:19 window shows a clean port split, which a pure congestion problem would not produce. From 22:20 both 853 and 443 to AdGuard became lossy (0.1 to 2.6 s connects, occasional timeouts) while Cloudflare stayed at 22 ms, and by 22:29 both ports were clean at 34 ms. A block that lifts by itself 14 minutes into testing is unusual for a policy filter. That pattern fits a degraded, load-balanced path through Cogent to CDN77 Singapore, where each port can hash onto a different link (T18), as well as it fits a deliberate port filter. The data does not decide between them.
- **When the AdGuard failure started.** Stubby in Strict mode answered until about 21:00, which implies AdGuard DoT worked from the router before then. Stubby does not log, and the router logged nothing between 16:48 and 21:31 (T14). The brief's single successful `nc` to 94.140.14.14:853 at about 21:40 and the router's 443 CONNECTED at 22:05 fit the intermittent pattern in T13.
- **The cause of the 21:00 outage.** Strict DoT to AdGuard with no fallback, while AdGuard 853 was unreachable, explains it. That is an inference from the behaviour at 22:15, an hour later.
- **The interceptor runs on VMware.** Based on the 00:50:56 OUI inside its EUI-64 IPv6 addresses. Strong inference.
- **unbound `cache-min-ttl: 3600`.** Inferred from served TTLs. The config itself was not seen.
- **Why some unrouted destinations get intercepted and others do not.** 192.0.2.1 is answered, 198.51.100.1, 203.0.113.1 and 1.2.3.4 are not. T18 shows 192.0.2.1 reaching a 172.20.x core router and 198.51.100.1 dying earlier, which suggests interception happens only for packets routed to the interceptor's hop. The routing tables were not seen.
- **Why a Biznet customer IP (112.78.100.100) is not intercepted.** Probably routed internally before reaching the interceptor. Not tested further. (Round 3 T42: the address is not Biznet's and is not announced; packets to it loop between 202.169.59.77 and .78 from hop 5.)
- **The `dns-btv-redirect` name.** Its meaning is unknown.
- **The ONT model.** Huawei, inferred from `Cuscss/login.css`.
- **Not tested:** DoQ on UDP/853 (no QUIC client), AdGuard over IPv6 2a10:50c0::ad1:ff (home has no IPv6, and the Mullvad attempt failed on shell quoting), source ports below 1024 (need root), and whether interception existed before tonight.
- **Brief inconsistency on AdGuard 443.** The laptop's curl failure at about 22:10 and the router's success at 22:05 both fit T13, where 443 also timed out at times after 22:20.

## Context (background only)

- Community lists say Kominfo (now Komdigi) has required home and mobile ISPs to redirect port 53 since 2015, and the bebasid table lists Biznet Home as redirecting port 53 for international and local destinations: https://github.com/bebasid/KominFudge/blob/main/README.en.md (26 Dec 2026: the 2015 order is ministry letter 283/KOMINFO/AI.02.02/03/2015, see ../regulation/README.md)
- net4people issue #319 (opened 30 Dec 2023) reports DoH/DoT blocking by some Indonesian ISPs: Netciti port-blocking 443/853 to Cloudflare, Google, Quad9 and AdGuard; Mora blackholing 8.8.8.8/8.8.4.4 by BGP; Lintasarta blocking AdGuard and others and redirecting port 53 at IP transit. Biznet is not mentioned: https://github.com/net4people/bbs/issues/319
- Komdigi's blocklist checker is trustpositif.komdigi.go.id, and some ISP resolvers mark blocks with Extended DNS Error 15: https://github.com/H0llyW00dzZ/nawala-checker
- In November 2025 Komdigi threatened to block Cloudflare over PSE registration. I found no report that the block was carried out: https://medium.com/@nadasophiaa/indonesia-wants-to-block-cloudflare-heres-why-that-s-a-problem-for-all-of-us-27ce03128023
- Background overview: https://en.wikipedia.org/wiki/Internet_censorship_in_Indonesia

These are community sources and press, not ministry regulations. I did not find the text of a regulation that mandates port 53 redirection or bans DoT/DoH.
