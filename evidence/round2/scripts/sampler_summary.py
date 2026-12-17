# Summarise the T21 sampler: per target, rounds / ok / failures by kind / connect-time median and max, for laptop and router;
# then failing rounds listed with timestamps; then the Cogent next hop seen in each traceroute.
import csv, os, re, statistics, collections
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logs')
def summ(path, ipcol, portcol, rescol, mscol, label):
    rows = list(csv.DictReader(open(os.path.join(D, path)))); by = collections.defaultdict(list)
    for r in rows: by[(r.get('provider', ''), r[ipcol], r[portcol])].append(r)
    print(f"## {label}: {len(set(r['ts_wita'] for r in rows))} rounds, {rows[0]['ts_wita']} to {rows[-1]['ts_wita']}")
    print(f"{'target':<34} {'n':>3} {'ok':>3} {'fail':>4}  failure kinds        connect ms median/max")
    fails = []
    for k, v in by.items():
        ok = [r for r in v if r[rescol].startswith('ok')]; bad = [r for r in v if not r[rescol].startswith('ok')]
        ms = [int(r[mscol]) for r in ok if r[mscol].strip().lstrip('-').isdigit()]
        kinds = dict(collections.Counter(r[rescol] for r in bad))
        print(f"{(k[0] + ' ' + k[1] + ':' + k[2]).strip():<34} {len(v):>3} {len(ok):>3} {len(bad):>4}  {str(kinds or ''):<20} {statistics.median(ms) if ms else '-'}/{max(ms) if ms else '-'}")
        fails += [(r['ts_wita'], k[1] + ':' + k[2], r[rescol], r[mscol]) for r in bad]
    slow = [(r['ts_wita'], r[ipcol] + ':' + r[portcol], r[mscol]) for r in rows if r[rescol].startswith('ok') and r[mscol].strip().isdigit() and int(r[mscol]) >= 900]
    print('failures (excluding 194.242.2.2):', [f for f in fails if not f[1].startswith('194.242.2.2')] or 'none')
    print('slow connects >= 900 ms:', slow or 'none'); print()
summ('21-sampler-laptop.csv', 'ip', 'port', 'result', 'ms', 'Laptop (Python connect, 3 s timeout)')
summ('21-sampler-router.csv', 'ip', 'port', 'result', 'ms_upper_bound_100ms_poll', 'Router (openssl s_client, killed at 3 s; ms = 100 ms poll bound)')
print('## Traceroutes to 94.140.14.14 (hop 10 = first hop outside Biznet)')
for block in open(os.path.join(D, '21-traceroutes.log')).read().split('=== ')[1:]:
    head = block.split('\n')[0]; port = re.search(r'-p (\d+)', head).group(1)
    hops = re.findall(r'^\s*(\d+)\s+(\S+)', block, re.M); path = ' '.join(h[1] for h in hops if h[1] != '*' and not h[1].startswith(('192.168.', '10.')))
    print(f"{head[:19]} tcp/{port}: {path}  ({head.split('(')[1].split(',')[0]})")
