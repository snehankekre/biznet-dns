# R3.7 destination map. For each destination: id.server CH TXT over UDP/53 (2 s timeout, 0.3 s pause between).
# Destinations: web hosts resolved over verified DoT to 1.1.1.1 (not intercepted), one synthetic address in each of
# 40 /8s, Biznet addresses, TEST-NET/bogon and RFC1918 space. Prints one line per destination and a summary.
import time, dns.exception, dns.message, dns.query, dns.rdatatype
NAMES = ['wikipedia.org', 'amazon.com', 'baidu.com', 'yandex.ru', 'bbc.co.uk', 'naver.com', 'apple.com', 'microsoft.com',
         'github.com', 'netflix.com', 'tokopedia.com', 'detik.com', 'kompas.com', 'gov.uk', 'abc.net.au', 'nic.br',
         'rakuten.co.jp', 'alibaba.com', 'mit.edu', 'debian.org', 'kernel.org', 'ripe.net', 'apnic.net', 'example.com',
         'sourceforge.net', 'ovh.com', 'hetzner.com', 'digitalocean.com', 'vk.com', 'telkom.co.id']
SYN8 = [1, 2, 5, 14, 23, 27, 31, 36, 37, 41, 43, 46, 49, 58, 61, 62, 77, 80, 81, 85, 89, 91, 94, 101, 103, 110, 114, 119,
        121, 125, 130, 139, 147, 150, 160, 175, 180, 185, 195, 212]
BIZNET = [('202.169.44.80', 'Biznet Safesurf block page'), ('203.142.72.98', 'Biznet published resolver'),
          ('182.253.196.238', 'Biznet published resolver'), ('182.253.187.117', 'Biznet router hop (T01)'),
          ('112.78.174.229', 'Biznet hop 4 (R3.4)'), ('116.199.193.217', 'Biznet hop 7 to 1.1.1.1 (R3.4)'),
          ('202.169.59.77', 'Biznet loop router (T18)'), ('203.142.82.202', 'dns-cache1b'), ('203.142.84.221', 'dns-cache, no PTR'),
          ('112.78.100.100', 'Biznet 112.78/16 (T01)'), ('112.78.1.1', 'Biznet 112.78/16'), ('182.253.1.1', 'Biznet 182.253/16'),
          ('202.169.32.1', 'Biznet 202.169.32/19'), ('203.142.64.1', 'Biznet 203.142.64/18')]
BOGON = [('192.0.2.1', 'TEST-NET-1'), ('198.51.100.1', 'TEST-NET-2'), ('203.0.113.1', 'TEST-NET-3'), ('100.64.0.1', 'CGNAT 100.64/10'),
         ('240.0.0.1', 'Class E'), ('169.254.1.1', 'link-local'), ('1.2.3.4', 'APNIC research'), ('198.18.0.1', 'benchmark 198.18/15'),
         ('10.0.0.1', 'RFC1918'), ('10.255.255.1', 'RFC1918'), ('172.16.0.1', 'RFC1918'), ('172.31.255.1', 'RFC1918'),
         ('192.168.1.1', 'RFC1918'), ('192.168.18.1', 'ONT'), ('10.109.64.1', 'PPPoE gateway (hop 3)')]

def resolve(name):
    try:
        r = dns.query.tls(dns.message.make_query(name, 'A'), '1.1.1.1', timeout=5, server_hostname='cloudflare-dns.com')
        return next((x.to_text() for rr in r.answer if rr.rdtype == dns.rdatatype.A for x in rr), None)
    except Exception: return None

def probe(ip):
    t = time.time()
    try:
        r = dns.query.udp(dns.message.make_query('id.server', 'TXT', 'CH'), ip, timeout=2)
        txt = ','.join(x.to_text() for rr in r.answer for x in rr) or dns.rcode.to_text(r.rcode())
        return txt, f"{(time.time()-t)*1000:.0f}ms"
    except dns.exception.Timeout: return 'timeout', '-'
    except Exception as e: return 'ERR:' + type(e).__name__, '-'

dests = []
for n in NAMES:
    ip = resolve(n)
    if ip: dests.append((ip, f'web {n}'))
for o in SYN8: dests.append((f'{o}.{(o * 7) % 250 + 1}.{(o * 13) % 250 + 1}.{(o * 17) % 250 + 1}', f'synthetic /8 {o}'))
dests += BIZNET + BOGON
seen = set(); counts = {}
for ip, label in dests:
    if ip in seen: continue
    seen.add(ip); a, ms = probe(ip)
    kind = 'INTERCEPTED' if 'dns-btv-redirect' in a else ('timeout' if a == 'timeout' else 'other')
    grp = label.split()[0] if label.startswith(('web', 'synthetic')) else ('bogon/private' if (ip, label) in BOGON else 'biznet')
    counts.setdefault(grp, {}); counts[grp][kind] = counts[grp].get(kind, 0) + 1
    print(f'{ip:<16} {label:<38} {kind:<12} {a} {ms}', flush=True); time.sleep(0.3)
print('summary:', counts)
