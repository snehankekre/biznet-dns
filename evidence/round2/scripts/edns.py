# T35/T36: DNS cookie handling and a small burst test against the interceptor.
#   edns.py cookie IP            -> send a client cookie (RFC 7873) over UDP and TCP, print the OPT options in the reply
#   edns.py burst IP N NAME      -> send N UDP queries back to back from one socket, count replies within 3 s
import sys, os, time, socket, dns.message, dns.query, dns.edns, dns.rcode, dns.flags
mode, ip = sys.argv[1], sys.argv[2]
if mode == 'cookie':
    cc = os.urandom(8)
    for proto in ('udp', 'tcp'):
        q = dns.message.make_query('example.com', 'A', use_edns=0, options=[dns.edns.GenericOption(10, cc)])
        try:
            r = (dns.query.udp if proto == 'udp' else dns.query.tcp)(q, ip, timeout=3)
            opts = [(o.otype, o.to_wire().hex() if hasattr(o, 'to_wire') else '') for o in r.options]
            print(f"{proto} {ip}: {dns.rcode.to_text(r.rcode())} flags={dns.flags.to_text(r.flags)} client_cookie={cc.hex()} reply_options={opts}")
        except Exception as e: print(f"{proto} {ip}: ERROR {type(e).__name__} {e}")
elif mode == 'burst':
    n, name = int(sys.argv[3]), sys.argv[4]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.2)
    ids = set(); t0 = time.time()
    for i in range(n):
        q = dns.message.make_query(name, 'A'); q.id = i; s.sendto(q.to_wire(), (ip, 53))
    sent = time.time() - t0; got = {}; end = time.time() + 3
    while time.time() < end:
        try:
            d, _ = s.recvfrom(4096); r = dns.message.from_wire(d); got[r.id] = (round((time.time() - t0) * 1000), dns.rcode.to_text(r.rcode()))
        except socket.timeout: pass
    rc = {}
    for v in got.values(): rc[v[1]] = rc.get(v[1], 0) + 1
    lat = sorted(v[0] for v in got.values())
    print(f"burst {ip} {name}: sent {n} in {sent*1000:.0f} ms, replies {len(got)} {rc}, first/median/last reply at {lat[0] if lat else '-'}/{lat[len(lat)//2] if lat else '-'}/{lat[-1] if lat else '-'} ms after first send, missing ids {sorted(set(range(n)) - set(got))[:20]}")
