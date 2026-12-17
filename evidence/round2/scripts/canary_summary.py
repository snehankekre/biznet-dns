# Summarise logs/30-canary-hits.jsonl: one line per authoritative hit, with the tag (path) parsed from the name.
import json, os, re, sys, collections
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logs')
st = json.load(open(os.path.join(D, '30-canary-state.json'))); cid = st['cid']
sent = {}
for f in ('30-canary-sent-batch0-lost.log', '30-canary-sent.log'):
    for m in re.finditer(r'^(\S+ \S+) (\w\d) (.+?) (\S+\.oast\.live)$', open(os.path.join(D, f)).read(), re.M | re.I):
        sent[next(l for l in m.group(4).lower().split('.') if cid in l)] = (m.group(1), m.group(2), m.group(3), 'batch0' if 'lost' in f else 'batch1')
by = collections.defaultdict(list)
for line in open(os.path.join(D, '30-canary-hits.jsonl')):
    h = json.loads(line); req = h.get('raw-request', '')
    qn = re.search(r';; QUESTION SECTION:\n;(\S+)\s', req); qn = qn.group(1) if qn else '?'
    lab = next((l for l in qn.lower().split('.') if cid in l), ''); s = sent.get(lab, ('?', '?', 'not sent by us / partial name', '?'))
    flags = re.search(r';; flags:([^;]*);', req); edns = re.search(r'; EDNS: (.*)', req); ecs = re.search(r'; SUBNET: (.*)', req); ck = re.search(r'; COOKIE: (.*)', req)
    mixed = 'MIXED-CASE' if qn != qn.lower() else 'lower'
    t = h['timestamp'][:19].replace('T', ' ') + 'Z'
    print(f"{t} {h['remote-address']:<40} {h.get('q-type','?'):<5} {s[1]} {s[3]} sent={s[0][11:]} {mixed} flags=[{flags.group(1).strip() if flags else ''}] edns=[{edns.group(1) if edns else 'none'}] ecs=[{ecs.group(1) if ecs else ''}] cookie={'yes' if ck else 'no'} qname={qn.replace(cid, '<cid>')}")
