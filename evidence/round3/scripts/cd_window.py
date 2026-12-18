# R3.6 follow-up 2: how long does the first query's outcome carry over? Send query A, wait d seconds, send query B
# (both dnssec-failed.org A with DO, UDP to 8.8.8.8), then rest 25 s so the state resets (R3.6 series showed < 20 s).
import time, dns.message, dns.query, dns.flags, dns.rcode
def q(cd):
    m = dns.message.make_query('dnssec-failed.org', 'A', want_dnssec=True)
    if cd: m.flags |= dns.flags.CD
    try:
        r = dns.query.udp(m, '8.8.8.8', timeout=3); a = [rr for rr in r.answer if rr.rdtype == 1]
        return f"{dns.rcode.to_text(r.rcode())}/ttl{a[0].ttl if a else '-'}"
    except Exception as e: return 'ERR:' + type(e).__name__
for first, d in [(True, 1), (True, 3), (True, 6), (True, 10), (True, 15), (False, 1), (False, 6), (False, 15)]:
    t = time.strftime('%H:%M:%S'); a = q(first); time.sleep(d); b = q(not first)
    print(t, f"first={'cd' if first else 'nocd'}:{a} wait={d}s then={'nocd' if first else 'cd'}:{b}", flush=True)
    time.sleep(25)
