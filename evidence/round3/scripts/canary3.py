# R3.3 canary: round 3 copy of round2-local/scripts/canary.py (interactsh client for oast.live, no signup).
#   canary3.py register   -> logs/10-canary-state.json (private key; scrub before publishing)
#   canary3.py send       -> unique names per path, logs/10-canary-sent.log (human) + 10-canary-sent.jsonl (name, epoch)
#   canary3.py poll       -> one poll; ciphertext to 10-canary-raw-encrypted.jsonl first, then decrypted to 10-canary-hits.jsonl
# The sampler (sampler3.py) imports poll() and late_hits() and polls every 30 min.
import sys, os, json, time, calendar, base64, uuid, random, subprocess, re, requests
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
HERE = os.path.dirname(os.path.abspath(__file__)); D = os.path.join(HERE, '..', 'logs')
ST = os.path.join(D, '10-canary-state.json'); SERVER = 'oast.live'
VENV = os.path.join(HERE, '..', '..', 'round2-local', 'venv', 'bin', 'python')
now = lambda: time.strftime('%Y-%m-%d %H:%M:%S')
# Real values from MASK_EGRESS24 (first three octets of the NAT address) and MASK_ONT_WAN, or from ../private-mask.env
# (not published). Environment wins. mask() raises KeyError without them rather than write an unmasked log.
_MF = os.path.join(HERE, '..', 'private-mask.env')
_MV = {**(dict(l.strip().split('=', 1) for l in open(_MF) if '=' in l and not l.startswith('#')) if os.path.exists(_MF) else {}), **os.environ}
def mask(s):
    e, w = re.escape(_MV['MASK_EGRESS24']), re.escape(_MV['MASK_ONT_WAN'])
    return re.sub(w, '10.109.x.x', re.sub(e + r'\.\d+', '112.78.x.x', re.sub(e + r'\.0/', '112.78.x.0/', s)))
PATHS = [('a', 'udp-8.8.8.8 (intercepted)', ['dig', '+time=3', '+tries=1', '@8.8.8.8']),
         ('b', 'udp-1.1.1.1 (intercepted)', ['dig', '+time=3', '+tries=1', '@1.1.1.1']),
         ('c', 'tcp-8.8.8.8 (control)', ['dig', '+tcp', '+time=3', '+tries=1', '@8.8.8.8']),
         ('d', 'tcp-1.1.1.1 (control)', ['dig', '+tcp', '+time=3', '+tries=1', '@1.1.1.1']),
         ('e', 'dot-1.1.1.1 (control)', None)]

def register():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    cid = ''.join(random.choice('0123456789abcdefghijklmnopqrstuv') for _ in range(20)); sec = str(uuid.uuid4())
    r = requests.post(f'https://{SERVER}/register', json={'public-key': base64.b64encode(pub).decode(), 'secret-key': sec, 'correlation-id': cid}, timeout=15)
    print(now(), r.status_code, r.text)
    json.dump({'cid': cid, 'secret': sec, 'key': k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()}, open(ST, 'w'))

def send(batch):
    st = json.load(open(ST))
    with open(os.path.join(D, '10-canary-sent.log'), 'a') as f, open(os.path.join(D, '10-canary-sent.jsonl'), 'a') as j:
        for rep in range(3):
            for tag, desc, base in PATHS:
                name = f"{st['cid']}{batch}{tag}{rep}{''.join(random.choice('abcdefghjkmnpqrstuvwxyz23456789') for _ in range(10))}.{SERVER}"
                c = (base + ['+short', name, 'A']) if base else [VENV, os.path.join(HERE, 'q.py'), 'dot', '1.1.1.1', name, 'A', 'IN', 'cloudflare-dns.com']
                t = time.time(); out = subprocess.run(c, capture_output=True, text=True, timeout=20)
                f.write(mask(f"{now()} {batch}{tag}{rep} {desc} {name}\n  $ {' '.join(c)}\n  {(out.stdout + out.stderr).strip()}\n")); f.flush()
                j.write(json.dumps({'name': name.lower(), 'tag': batch + tag, 'desc': desc, 'sent': t}) + '\n'); j.flush()
            time.sleep(2)

def poll():
    st = json.load(open(ST))
    r = requests.get(f'https://{SERVER}/poll', params={'id': st['cid'], 'secret': st['secret']}, timeout=20).json()
    if not r.get('data'): return []
    open(os.path.join(D, '10-canary-raw-encrypted.jsonl'), 'a').write(json.dumps({'polled': now(), **r}) + '\n')  # ciphertext first: server deletes on poll
    k = serialization.load_pem_private_key(st['key'].encode(), None)
    aes = k.decrypt(base64.b64decode(r['aes_key']), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    out = []
    with open(os.path.join(D, '10-canary-hits.jsonl'), 'a') as f:
        for item in r['data']:
            raw = base64.b64decode(item); dec = Cipher(algorithms.AES(aes), modes.CTR(raw[:16])).decryptor()
            h = json.loads(dec.update(raw[16:]) + dec.finalize()); h['_polled_wita'] = now(); out.append(h)
            f.write(mask(json.dumps(h)) + '\n')
    return out

def late_hits(hits, slack=60, sent=None):
    """Hits whose first label matches a sent name and arrive more than `slack` s after its send, or match no sent name."""
    if sent is None: sent = {}
    p = os.path.join(D, '10-canary-sent.jsonl')
    if not sent and os.path.exists(p):
        for line in open(p): s = json.loads(line); sent[s['name'].split('.')[0]] = s['sent']
    late = []
    for h in hits:
        label = h.get('full-id', '').lower().split('.')[-1] if h.get('full-id') else ''
        ts = h.get('timestamp', '')
        try: t = calendar.timegm(time.strptime(ts[:19], '%Y-%m-%dT%H:%M:%S'))  # interactsh timestamp is UTC
        except ValueError: t = None
        if label not in sent or t is None or t - sent[label] > slack: late.append((label, ts, h.get('remote-address')))
    return late

if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'register': register()
    elif cmd == 'send': send(sys.argv[2] if len(sys.argv) > 2 else '1')
    elif cmd == 'selftest':
        t0 = calendar.timegm((2026, 12, 18, 10, 0, 0, 0, 0, 0)); sent = {'abc': t0}
        mk = lambda fid, sec: {'full-id': fid, 'timestamp': f'2026-12-18T10:{sec // 60:02d}:{sec % 60:02d}.123Z', 'remote-address': '1.2.3.4'}
        assert late_hits([mk('abc', 5)], sent=sent) == []
        assert late_hits([mk('abc', 125)], sent=sent)[0][0] == 'abc'
        assert late_hits([mk('zzz', 5)], sent=sent)[0][0] == 'zzz'
        print('selftest ok')
    elif cmd == 'poll':
        hs = poll(); print(now(), 'polled', len(hs), 'late/unknown', late_hits(hs))
