# R3.2 weekend sampler. Every 15 min (wall-clock slots) appends one line to ../sampler.log:
#   id.server CH TXT over UDP to 8.8.8.8 and 1.1.1.1; example.org A over UDP and TCP to 8.8.8.8 compared;
#   a verified DoT query to AdGuard 94.140.14.14:853 and Cloudflare 1.1.1.1:853.
# Also (added 18:58, R3.6 follow-up): dnssec-failed.org A with CD and DO over UDP and TCP to 8.8.8.8, rcode and answer count.
# Every second run (30 min) it also polls the R3.3 canary (canary3.py), ciphertext stored first.
# Every fourth run (hourly, R3.12) it fetches the egress address from api.ipify.org: masked in sampler.log with
# same/CHANGED against the first fetch; the unmasked value goes to ../private-egress.log (do not publish).
# Stops by itself at Mon 21 Dec 2026 08:00 WITA. Stop early: kill $(cat ../sampler.pid)
import os, sys, time, datetime, traceback
import dns.message, dns.query, dns.flags, dns.rcode, requests
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canary3

HERE = os.path.dirname(os.path.abspath(__file__)); OUT = os.path.join(HERE, '..', 'sampler.log')
WITA = datetime.timezone(datetime.timedelta(hours=8))
STOP = datetime.datetime(2026, 12, 21, 8, 0, tzinfo=WITA).timestamp()
EVERY = 900
FIRST_EGRESS = None

def egress():
    global FIRST_EGRESS
    try: ip = requests.get('https://api.ipify.org', timeout=10).text.strip()
    except Exception as e: return 'ERR:' + type(e).__name__
    FIRST_EGRESS = FIRST_EGRESS or ip
    with open(os.path.join(HERE, '..', 'private-egress.log'), 'a') as f: f.write(f"{datetime.datetime.now(WITA):%Y-%m-%d %H:%M:%S} WITA {ip}\n")
    return f"{ip}/{'same' if ip == FIRST_EGRESS else 'CHANGED'}"

def chaos(srv):
    try:
        r = dns.query.udp(dns.message.make_query('id.server', 'TXT', 'CH'), srv, timeout=3)
        return ','.join(x.to_text() for rr in r.answer for x in rr) or dns.rcode.to_text(r.rcode())
    except Exception as e: return 'ERR:' + type(e).__name__

def a_query(how):
    try:
        q = dns.message.make_query('example.org', 'A', want_dnssec=True); t = time.time()
        r = (dns.query.udp if how == 'udp' else dns.query.tcp)(q, '8.8.8.8', timeout=3)
        a = [rr for rr in r.answer if rr.rdtype == 1]
        ips = sorted(x.to_text() for rr in a for x in rr); ttl = a[0].ttl if a else '-'
        return ips, f"{dns.rcode.to_text(r.rcode())}/ttl{ttl}/{'ad' if r.flags & dns.flags.AD else 'noad'}/{(time.time()-t)*1000:.0f}ms"
    except Exception as e: return None, 'ERR:' + type(e).__name__

def cd(how):
    try:
        q = dns.message.make_query('dnssec-failed.org', 'A', want_dnssec=True); q.flags |= dns.flags.CD
        r = (dns.query.udp if how == 'udp' else dns.query.tcp)(q, '8.8.8.8', timeout=3)
        return f"{dns.rcode.to_text(r.rcode())}/ans{sum(len(rr) for rr in r.answer if rr.rdtype == 1)}"
    except Exception as e: return 'ERR:' + type(e).__name__

def dot(ip, sni):
    t = time.time()
    try:
        r = dns.query.tls(dns.message.make_query('example.com', 'A'), ip, timeout=5, server_hostname=sni)
        return f"ok/{dns.rcode.to_text(r.rcode())}/{(time.time()-t)*1000:.0f}ms"
    except Exception as e: return f"FAIL:{type(e).__name__}/{(time.time()-t)*1000:.0f}ms"

def run(n):
    ts = datetime.datetime.now(WITA).strftime('%Y-%m-%d %H:%M:%S')
    u_ips, u = a_query('udp'); t_ips, t = a_query('tcp')
    same = 'same' if u_ips is not None and u_ips == t_ips else 'DIFF'
    line = (f"{ts} WITA run={n} id.server udp 8.8.8.8={chaos('8.8.8.8')} 1.1.1.1={chaos('1.1.1.1')} | "
            f"example.org A udp={u} tcp={t} ips={same} | cd dnssec-failed.org udp={cd('udp')} tcp={cd('tcp')} | dot 94.140.14.14={dot('94.140.14.14', 'dns.adguard-dns.com')} "
            f"1.1.1.1={dot('1.1.1.1', 'cloudflare-dns.com')}")
    if n % 2 == 0:
        try:
            hits = canary3.poll(); late = canary3.late_hits(hits)
            line += f" | canary polled={len(hits)} late_or_unknown={len(late)}" + (f" {late}" if late else '')
        except Exception as e: line += f" | canary poll ERR:{type(e).__name__}"
    if n % 4 == 0: line += f" | egress={egress()}"
    with open(OUT, 'a') as f: f.write(canary3.mask(line) + '\n')

try: os.setsid()  # own session, so the end of the launching shell does not take it down
except OSError: pass
open(OUT, 'a').write(datetime.datetime.now(WITA).strftime('%Y-%m-%d %H:%M:%S') + ' WITA sampler (re)started, pid %d\n' % os.getpid())
n = 0
while time.time() < STOP:
    try: run(n)
    except Exception: open(OUT, 'a').write(f"run={n} crashed: {traceback.format_exc()!r}\n")
    n += 1
    nxt = (time.time() // EVERY + 1) * EVERY  # next quarter-hour; a sleep/wake gap shows as missing slots
    while time.time() < nxt and time.time() < STOP: time.sleep(min(30, nxt - time.time()))
open(OUT, 'a').write(datetime.datetime.now(WITA).strftime('%Y-%m-%d %H:%M:%S') + ' WITA sampler stopped (reached Mon 21 Dec 08:00 WITA)\n')
