# T30 canary: minimal interactsh client (public server, no signup) + query sender.
#   canary.py register            -> logs/30-canary-state.json (keys stay local; not published)
#   canary.py send                -> sends unique names per path, logs/30-canary-sent.log
#   canary.py poll [secs] [every] -> appends decrypted interactions to logs/30-canary-hits.jsonl
#   canary.py deregister
import sys, os, json, time, base64, uuid, random, subprocess, requests
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logs'); ST = os.path.join(D, '30-canary-state.json')
SERVER = 'oast.live'
now = lambda: time.strftime('%Y-%m-%d %H:%M:%S')
cmd = sys.argv[1]

if cmd == 'register':
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    cid = ''.join(random.choice('0123456789abcdefghijklmnopqrstuv') for _ in range(20)); sec = str(uuid.uuid4())
    r = requests.post(f'https://{SERVER}/register', json={'public-key': base64.b64encode(pub).decode(), 'secret-key': sec, 'correlation-id': cid}, timeout=15)
    print(now(), r.status_code, r.text)
    json.dump({'cid': cid, 'secret': sec, 'key': k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()}, open(ST, 'w'))
    sys.exit(0)

st = json.load(open(ST))
if cmd == 'send':
    VENV = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'venv', 'bin', 'python')
    paths = [('a1', 'udp-8.8.8.8 (intercepted)', ['dig', '+time=3', '+tries=1', '@8.8.8.8']),
             ('a2', 'udp-1.1.1.1 (intercepted)', ['dig', '+time=3', '+tries=1', '@1.1.1.1']),
             ('b1', 'tcp-8.8.8.8', ['dig', '+tcp', '+time=3', '+tries=1', '@8.8.8.8']),
             ('c1', 'dot-1.1.1.1 (control)', None),
             ('d1', 'udp-ONT 192.168.18.1 (Biznet resolvers)', ['dig', '+time=3', '+tries=1', '@192.168.18.1']),
             ('e1', 'tcp-94.140.14.14 (AdGuard)', ['dig', '+tcp', '+time=3', '+tries=1', '@94.140.14.14'])]
    with open(os.path.join(D, '30-canary-sent.log'), 'a') as f:
        for rep in range(3):
            for tag, desc, base in paths:
                name = f"{st['cid']}{tag}{rep}{''.join(random.choice('abcdefghjkmnpqrstuvwxyz23456789') for _ in range(10))}.{SERVER}"
                c = (base + ['+short', name, 'A']) if base else [VENV, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'q.py'), 'dot', '1.1.1.1', name, 'A', 'IN', 'cloudflare-dns.com']
                out = subprocess.run(c, capture_output=True, text=True, timeout=20)
                f.write(f"{now()} {tag} {desc} {name}\n  $ {' '.join(c)}\n  {(out.stdout + out.stderr).strip()}\n"); f.flush()
            time.sleep(2)
    sys.exit(0)

def poll():
    r = requests.get(f'https://{SERVER}/poll', params={'id': st['cid'], 'secret': st['secret']}, timeout=20).json()
    if not r.get('data'): return []
    open(os.path.join(D, '30-canary-raw-encrypted.jsonl'), 'a').write(json.dumps({'polled': now(), **r}) + '\n')  # keep ciphertext: server deletes on poll
    k = serialization.load_pem_private_key(st['key'].encode(), None)
    aes = k.decrypt(base64.b64decode(r['aes_key']), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
    out = []
    for item in r['data']:
        raw = base64.b64decode(item); dec = Cipher(algorithms.AES(aes), modes.CTR(raw[:16])).decryptor()  # server 1.4.1 uses AES-256-CTR, iv prefixed (CFB failed after block 1)
        out.append(json.loads(dec.update(raw[16:]) + dec.finalize()))
    return out

if cmd == 'decode-saved':
    k = serialization.load_pem_private_key(st['key'].encode(), None)
    with open(os.path.join(D, '30-canary-hits.jsonl'), 'a') as f:
        for line in open(os.path.join(D, '30-canary-raw-encrypted.jsonl')):
            r = json.loads(line); aes = k.decrypt(base64.b64decode(r['aes_key']), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
            for item in r['data']:
                raw = base64.b64decode(item); dec = Cipher(algorithms.AES(aes), modes.CTR(raw[:16])).decryptor()
                h = json.loads(dec.update(raw[16:]) + dec.finalize()); h['_polled_wita'] = r['polled']; f.write(json.dumps(h) + '\n')
    sys.exit(0)
if cmd == 'poll':
    dur = int(sys.argv[2]) if len(sys.argv) > 2 else 0; every = int(sys.argv[3]) if len(sys.argv) > 3 else 60; end = time.time() + dur
    while True:
        try: hits = poll()
        except Exception as e: hits = []; print(now(), 'poll error', e, flush=True)
        with open(os.path.join(D, '30-canary-hits.jsonl'), 'a') as f:
            for h in hits: h['_polled_wita'] = now(); f.write(json.dumps(h) + '\n')
        print(now(), 'polled', len(hits), flush=True)
        if time.time() >= end: break
        time.sleep(every)
if cmd == 'deregister':
    print(requests.post(f'https://{SERVER}/deregister', json={'correlation-id': st['cid'], 'secret-key': st['secret']}, timeout=15).text)
