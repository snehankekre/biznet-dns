# R3.11: RTT of the interceptor (id.server CH TXT over UDP, answered locally, no recursion) vs TCP connect RTT to the
# real hosts. 7 samples each, 0.3 s apart; prints min/median/max in ms.
import socket, statistics, time, dns.message, dns.query
def udp(ip):
    t = time.time(); dns.query.udp(dns.message.make_query('id.server', 'TXT', 'CH'), ip, timeout=2); return (time.time() - t) * 1000
def tcp(ip, port):
    s = socket.socket(); s.settimeout(3); t = time.time(); s.connect((ip, port)); d = (time.time() - t) * 1000; s.close(); return d
def row(label, f):
    xs = []
    for _ in range(7):
        try: xs.append(f())
        except Exception: pass
        time.sleep(0.3)
    print(f"{label:<34} n={len(xs)} min/med/max {min(xs):.1f}/{statistics.median(xs):.1f}/{max(xs):.1f} ms" if xs else f"{label:<34} no answer", flush=True)
for ip in ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '9.9.9.9', '192.0.2.1', '151.101.1.140', '2.15.27.35', '125.126.126.126']:
    row(f'udp/53 id.server {ip}', lambda: udp(ip))
for ip, port in [('8.8.8.8', 53), ('8.8.4.4', 53), ('1.1.1.1', 53), ('1.0.0.1', 53), ('9.9.9.9', 53), ('151.101.1.140', 443)]:
    row(f'tcp connect {ip}:{port}', lambda: tcp(ip, port))
