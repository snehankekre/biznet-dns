# R3.6 follow-up: dnssec-failed.org A (DO set) over UDP to 8.8.8.8, with and without CD, every 20 s for 30 rounds.
# The order alternates per round (CD first on odd rounds) to show whether a CD query changes the next non-CD answer.
# TCP to 8.8.8.8 without CD every round as the control. One line per round: time, order, then rcode/TTL per query.
import time, dns.message, dns.query, dns.flags, dns.rcode
def q(cd, tcp=False):
    m = dns.message.make_query('dnssec-failed.org', 'A', want_dnssec=True)
    if cd: m.flags |= dns.flags.CD
    try:
        r = (dns.query.tcp if tcp else dns.query.udp)(m, '8.8.8.8', timeout=3)
        a = [rr for rr in r.answer if rr.rdtype == 1]
        return f"{dns.rcode.to_text(r.rcode())}/ttl{a[0].ttl if a else '-'}"
    except Exception as e: return 'ERR:' + type(e).__name__
for i in range(1, 31):
    order = [True, False] if i % 2 else [False, True]
    res = [(('cd' if c else 'nocd'), q(c)) for c in order]
    print(time.strftime('%H:%M:%S'), f'r{i:02d}', ' '.join(f'udp-{k}={v}' for k, v in res), f'| tcp-nocd={q(False, True)}', flush=True)
    if i < 30: time.sleep(20)
