# T21 sampler: every 120 s for ROUNDS rounds, TCP connect (3 s timeout) from the Mac to DoT/443 targets,
# a verified DoT query to AdGuard when 853 connects, the same connects from the router (openssl s_client in
# background, killed after 3 s), and traceroutes to 94.140.14.14 on tcp/853 and tcp/443 every 3rd round
# and in any round where 94.140.14.14 fails. Output: logs/21-sampler-laptop.csv, 21-sampler-router.csv, 21-traceroutes.log
import socket, ssl, subprocess, sys, time, threading, csv, os, errno
import dns.message, dns.query
ROUNDS = int(sys.argv[1]) if len(sys.argv) > 1 else 30
OUT = os.path.join(os.path.dirname(__file__), '..', 'logs')
T = [('adguard', '94.140.14.14', 853), ('adguard', '94.140.14.14', 443), ('adguard', '94.140.15.15', 853), ('adguard', '94.140.15.15', 443),
     ('adguard', '94.140.14.140', 853), ('adguard', '94.140.14.140', 443), ('adguard', '185.113.30.30', 853), ('adguard', '185.113.30.30', 443),
     ('cloudflare', '1.1.1.1', 853), ('quad9', '9.9.9.9', 853), ('nextdns', '45.90.28.0', 853), ('google', '8.8.8.8', 853), ('mullvad', '194.242.2.2', 853)]
ROUTER_T = [t for t in T]  # same set from the router
now = lambda: time.strftime('%Y-%m-%d %H:%M:%S')

def connect(ip, port):
    s = socket.socket(); s.settimeout(3); t = time.time()
    try: s.connect((ip, port)); return 'ok', round((time.time() - t) * 1000)
    except ConnectionRefusedError: return 'RST', round((time.time() - t) * 1000)
    except socket.timeout: return 'TIMEOUT', 3000
    except OSError as e: return f'ERR-{errno.errorcode.get(e.errno, e.errno)}', round((time.time() - t) * 1000)
    finally: s.close()

def dot():
    q = dns.message.make_query('doubleclick.net', 'A'); t = time.time()
    try:
        r = dns.query.tls(q, '94.140.14.14', timeout=5, server_hostname='dns.adguard-dns.com')  # verifies cert against SNI
        return 'ok:' + ','.join(x.to_text() for rr in r.answer for x in rr), round((time.time() - t) * 1000)
    except Exception as e: return f'ERR-{type(e).__name__}', round((time.time() - t) * 1000)

ROUTER_SH = r'''
cd /tmp; i=0
for t in %s; do openssl s_client -connect $t -servername dns.adguard-dns.com </dev/null >/tmp/r2s.$i 2>&1 & eval p$i=$!; i=$((i+1)); done
n=$i; k=0
while [ $k -lt 30 ]; do usleep 100000; k=$((k+1)); j=0
  while [ $j -lt $n ]; do eval d=\$d$j; if [ -z "$d" ] && grep -q CONNECTED /tmp/r2s.$j; then eval d$j=$((k*100)); fi; j=$((j+1)); done
done
j=0; for t in %s; do eval kill \$p$j 2>/dev/null; eval d=\$d$j
  if [ -n "$d" ]; then echo "$t ok <=$d"; elif grep -q 'errno=111' /tmp/r2s.$j; then echo "$t RST"; elif grep -q errno /tmp/r2s.$j; then echo "$t ERR $(grep -o 'errno=[0-9]*' /tmp/r2s.$j|head -1)"; else echo "$t TIMEOUT"; fi
  rm -f /tmp/r2s.$j; j=$((j+1)); done
''' % ((' '.join(f'{ip}:{p}' for _, ip, p in ROUTER_T),) * 2)

def router(ts):
    try:
        out = subprocess.run(['ssh', '-o', 'ConnectTimeout=5', '-i', os.path.expanduser('~/.ssh/<router-key>'), 'admin@192.168.50.1', 'sh -s'],
                             input=ROUTER_SH, capture_output=True, text=True, timeout=30).stdout
    except Exception as e: out = f'SSHERR {e}\n'
    rows = []
    for line in out.strip().splitlines():
        parts = line.split(' ', 2); ipport = parts[0]; res = parts[1] if len(parts) > 1 else '?'; extra = parts[2] if len(parts) > 2 else ''
        ip, _, port = ipport.rpartition(':'); rows.append([ts, ip, port, res, extra.replace('<=', '')])
    return rows

def traceroute(ts, why):
    with open(os.path.join(OUT, '21-traceroutes.log'), 'a') as f:
        for port in (853, 443):
            cmd = ['traceroute', '-n', '-w', '1', '-q', '1', '-m', '18', '-P', 'tcp', '-p', str(port), '94.140.14.14']
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            f.write(f'=== {now()} ({why}, round started {ts}) $ {" ".join(cmd)}\n{r.stdout}{r.stderr}\n'); f.flush()

lap = open(os.path.join(OUT, '21-sampler-laptop.csv'), 'a', newline=''); rou = open(os.path.join(OUT, '21-sampler-router.csv'), 'a', newline='')
lw, rw = csv.writer(lap), csv.writer(rou)
if lap.tell() == 0: lw.writerow(['ts_wita', 'provider', 'ip', 'port', 'result', 'ms'])
if rou.tell() == 0: rw.writerow(['ts_wita', 'ip', 'port', 'result', 'ms_upper_bound_100ms_poll'])
start = time.time()
for rnd in range(ROUNDS):
    time.sleep(max(0, start + rnd * 120 - time.time()))
    ts = now(); res = {}
    th = [threading.Thread(target=lambda t=t: res.__setitem__(t, connect(t[1], t[2]))) for t in T]
    [x.start() for x in th]; [x.join() for x in th]
    for t in T: lw.writerow([ts, t[0], t[1], t[2], *res[t]])
    if res[T[0]][0] == 'ok': lw.writerow([ts, 'adguard-dot-query', '94.140.14.14', 853, *dot()])
    lap.flush()
    for row in router(ts): rw.writerow(row)
    rou.flush()
    fail14 = res[T[0]][0] != 'ok' or res[T[1]][0] != 'ok'
    if rnd % 3 == 0 or fail14: traceroute(ts, 'failure on 94.140.14.14' if fail14 else 'scheduled')
    print(ts, 'round', rnd, 'done', flush=True)
