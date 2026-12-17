# T30: for every canary hit, delay between our send and the authoritative server's timestamp, and source network.
# Flags hits more than 60 s after the send, and sources outside the networks expected for that path.
import json, os, re, datetime, collections
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logs')
cid = json.load(open(os.path.join(D, '30-canary-state.json')))['cid']
sent = {}
for f in ('30-canary-sent-batch0-lost.log', '30-canary-sent.log'):
    for m in re.finditer(r'^(\S+ \S+) (\w\d) (.+?) (\S+\.oast\.live)$', open(os.path.join(D, f)).read(), re.M | re.I):
        lab = next(l for l in m.group(4).lower().split('.') if cid in l)
        sent[lab] = (datetime.datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S'), m.group(2)[0], f)
EXPECT = {'a': ('203.142.',), 'f': ('203.142.',), 'g': ('203.142.',), 'h': ('203.142.',), 'k': ('203.142.',), 'n': ('203.142.',), 'l': (),
          'b': ('74.114.', '172.217.', '172.253.', '173.194.', '74.125.', '108.177.', '142.250.', '2404:6800:'), 'i': ('74.114.', '172.217.', '172.253.', '173.194.', '74.125.', '108.177.', '142.250.', '2404:6800:'),
          'c': ('172.68.', '172.69.', '162.158.', '104.23.', '2400:cb00:', '2a06:98c'), 'j': ('172.68.', '172.69.', '162.158.', '104.23.', '2400:cb00:', '2a06:98c'),
          'd': ('203.142.72.98', '182.253.196.238'), 'e': ('79.127.', '149.102.'), 'm': ('112.78.',)}
late, odd, total, unsent = [], [], 0, 0
for line in open(os.path.join(D, '30-canary-hits.jsonl')):
    h = json.loads(line); total += 1
    q = re.search(r';; QUESTION SECTION:\n;(\S+)', h['raw-request']).group(1).lower()
    lab = next((l for l in q.split('.') if cid in l), None)
    t = datetime.datetime.fromisoformat(h['timestamp'][:19]) + datetime.timedelta(hours=8)
    if lab not in sent: unsent += 1; odd.append((str(t), h['remote-address'], q.replace(cid, '<cid>'), 'name not in send logs')); continue
    s, tag, f = sent[lab]; dt = (t - s).total_seconds()
    if dt > 60: late.append((str(t), h['remote-address'], tag, f'{dt:.0f}s after send', q.replace(cid, '<cid>')))
    if not h['remote-address'].startswith(EXPECT.get(tag, ())): odd.append((str(t), h['remote-address'], tag, q.replace(cid, '<cid>')))
print(f'hits: {total}; names sent: {len(sent)}; hits for names not in send logs: {unsent}')
print('hits more than 60 s after their send:', late or 'none')
print('hits from a source outside the expected networks for the path:', odd or 'none')
