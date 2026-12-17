"""Decode cached Atlas DNS results (abuf, base64 wire format) with dnspython.
decode(path) yields one dict per result: prb_id, ts, from, rcode, aa, ra, txt (CHAOS TXT strings joined), soa_mname, rt, err."""
import base64, json, dns.message, dns.rcode, dns.flags, dns.rdatatype

def decode_one(r):
    row = {'msm': r['msm_id'], 'prb_id': r['prb_id'], 'ts': r['timestamp'], 'from': r.get('from', ''),
           'proto': r.get('proto', ''), 'rcode': '', 'aa': '', 'ra': '', 'txt': '', 'soa': '', 'rt': '', 'err': ''}
    res = r.get('result')
    if not res or 'abuf' not in res:
        row['err'] = json.dumps(r.get('error') or (res or {}).get('error') or 'no-result')[:80]
        return row
    try:
        m = dns.message.from_wire(base64.b64decode(res['abuf']))
    except Exception as e:
        row['err'] = f'undecodable:{type(e).__name__}'
        return row
    row.update(rcode=dns.rcode.to_text(m.rcode()), aa=int(bool(m.flags & dns.flags.AA)),
               ra=int(bool(m.flags & dns.flags.RA)), rt=res.get('rt', ''))
    for rr in m.answer:
        for rd in rr:
            if rr.rdtype == dns.rdatatype.TXT:
                row['txt'] += '|'.join(s.decode('latin-1') for s in rd.strings)
            elif rr.rdtype == dns.rdatatype.SOA:
                row['soa'] = f'{rd.mname} {rd.serial}'
    return row

def decode(path):
    for r in json.load(open(path)):
        yield decode_one(r)

if __name__ == '__main__':
    import sys, collections
    c = collections.Counter()
    for row in decode(sys.argv[1]):
        c[(row['prb_id'], row['rcode'], row['aa'], row['ra'], row['txt'] or row['soa'] or row['err'])] += 1
    for k, v in sorted(c.items()):
        print(v, *k, sep='\t')
