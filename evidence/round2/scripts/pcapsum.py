# Summarise a `tcpdump -n -v -tttt` text file: per remote IP:port, outbound SYNs, inbound packets by TCP flag, inbound IP TTLs and IP ID kinds.
import re, sys, collections
lines = open(sys.argv[1]).read().split('\n'); S = collections.defaultdict(lambda: {'syn': 0, 'in': collections.Counter(), 'ttl': collections.Counter(), 'id0': 0, 'idnz': 0})
for hdr, body in zip(lines, lines[1:]):
    m = re.search(r'ttl (\d+), id (\d+)', hdr); b = re.search(r'^\s+(\S+) > (\S+): Flags \[([^\]]*)\]', body)
    if not (m and b): continue
    src, dst, fl = b.groups()
    if src.startswith('MAC_LAN'):
        if fl == 'S': S[dst.rsplit('.', 1)[0] + ':' + dst.rsplit('.', 1)[1].rstrip(':')]['syn'] += 1
    else:
        k = src.rsplit('.', 1)[0] + ':' + src.rsplit('.', 1)[1]; S[k]['in'][fl] += 1; S[k]['ttl'][int(m.group(1))] += 1
        S[k]['id0' if m.group(2) == '0' else 'idnz'] += 1
for k in sorted(S): v = S[k]; print(f"{k:<22} SYN out {v['syn']:>3}  inbound {dict(v['in'])}  inbound TTLs {dict(v['ttl'])}  IP id=0: {v['id0']} nonzero: {v['idnz']}")
