# R3.9 (labels must be 33 chars: 20-char cid + 13, or interactsh ignores them; the first 18:53:38 send used 32 and got no hits): send mixed-case canary names over UDP (intercepted) and TCP (control) to 8.8.8.8, with a client ECS option,
# and record them in 10-canary-sent.jsonl so the sampler's replay check knows them. The hits show the case and EDNS
# options the authoritative server received.
import json, os, random, subprocess, time
import canary3
st = json.load(open(canary3.ST)); out = []
for tag, base in [('9u0', ['dig', '+time=3', '+tries=1', '+subnet=1.2.3.0/24', '@8.8.8.8']),
                  ('9t0', ['dig', '+tcp', '+time=3', '+tries=1', '+subnet=1.2.3.0/24', '@8.8.8.8'])]:
    lower = f"{st['cid']}{tag}{''.join(random.choice('abcdefghjkmnpqrstuvwxyz') for _ in range(10))}"
    mixed = ''.join(c.upper() if i % 2 else c for i, c in enumerate(lower)) + '.OaSt.LiVe'
    t = time.time(); r = subprocess.run(base + ['+short', mixed, 'A'], capture_output=True, text=True, timeout=20)
    with open(os.path.join(canary3.D, '10-canary-sent.jsonl'), 'a') as j:
        j.write(json.dumps({'name': (lower + '.oast.live'), 'tag': tag, 'desc': ' '.join(base), 'sent': t}) + '\n')
    print(time.strftime('%H:%M:%S'), tag, ' '.join(base), mixed, '->', r.stdout.strip())
