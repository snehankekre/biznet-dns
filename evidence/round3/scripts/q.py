# q.py MODE SERVER QNAME [TYPE] [CLASS] [dnssec]  MODE: udp|tcp|dot|doh. Prints rcode, flags, answers with TTL, time.
import sys, time, dns.message, dns.query, dns.rdataclass, dns.flags
mode, srv, name = sys.argv[1:4]; typ = sys.argv[4] if len(sys.argv) > 4 else 'A'; cls = sys.argv[5] if len(sys.argv) > 5 else 'IN'
q = dns.message.make_query(name, typ, cls, want_dnssec='dnssec' in sys.argv, use_edns=0)
t = time.time()
try:
    if mode == 'udp': r = dns.query.udp(q, srv, timeout=3)
    elif mode == 'tcp': r = dns.query.tcp(q, srv, timeout=3)
    elif mode == 'dot': r = dns.query.tls(q, srv, timeout=5, server_hostname=sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] != 'dnssec' else None)
    elif mode == 'doh': r = dns.query.https(q, srv, timeout=5)
except Exception as e:
    print(f"{mode} {srv} {name} {typ}/{cls}: ERROR {type(e).__name__}: {e} ({(time.time()-t)*1000:.0f}ms)"); sys.exit(1)
ans = '; '.join(f"{rr.ttl} {dns.rdatatype.to_text(rr.rdtype)} {' | '.join(x.to_text() for x in rr)}" for rr in r.answer)
print(f"{mode} {srv} {name} {typ}/{cls}: {dns.rcode.to_text(r.rcode())} flags={dns.flags.to_text(r.flags)} {(time.time()-t)*1000:.0f}ms ans=[{ans}]" + (f" auth=[{'; '.join(x.to_text() for x in r.authority)[:200]}]" if not r.answer and r.authority else ''))
