"""Classify every cached result for one measurement into per-probe per-sample rows.
Usage: classify.py MSM > csv. ISP on each date comes from that day's probe archive (fallback: probe's current asn_v4).
Per result: genuine = NOERROR, RA=0, answer matches the root's instance naming; intercepted = RA=1 or any other answer
(a root server never sets RA); noanswer = timeout or error."""
import csv, datetime, glob, os, json, pathlib, re, sys, collections
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from decode import decode
ROOT = pathlib.Path(__file__).resolve().parent.parent
GENUINE = {  # what the real root answers, per built-in measurement family (checked against the data, see ATLAS.md)
    10301: re.compile(r'\.k\.ripe\.net$'),
    10309: re.compile(r'^(nnn\d|rootns)-[a-z0-9]+$'),  # a-root (Verisign) instance names
    10312: re.compile(r'droot'),  # d-root (UMD) instance names
    10201: None,  # version.bind: genuine judged by RA=0 only
}
cur = {p['id']: p for f in ('probes_country_ID.json', 'probes_country_ID_p2.json', 'probes_as17451.json')
       for p in json.load(open(ROOT / 'raw' / f))['results']}
arch = {pathlib.Path(f).stem: json.load(open(f)) for f in glob.glob(str(ROOT / 'raw' / 'probe_archive' / '*.json'))}

def classify(row, pat):
    if row['err'] or row['rcode'] == '':
        return 'noanswer'
    if row['ra'] == 1:
        return 'intercepted'
    if row['msm'] in (10001, 10101):  # root SOA: the real root answers authoritatively (AA=1); a recursive resolver does not
        return 'genuine' if row['rcode'] == 'NOERROR' and row['aa'] == 1 else 'intercepted'
    if row['rcode'] == 'NOERROR' and not row['txt'] and row['msm'] not in (10201,):
        return 'empty'  # NOERROR, RA=0, no TXT: no root answers like this, but no resolver is proven either
    if pat is None or (row['rcode'] == 'NOERROR' and pat.search(row['txt'].lower())):
        return 'genuine'
    return 'intercepted'

def rows(msm):
    pat = GENUINE.get(msm)
    sufs = os.environ.get('SUFFIXES', ',_extra').split(',')  # '' = all-Indonesia monthly files, _extra = probes that left ID
    for f in sorted(f for f in glob.glob(str(ROOT / 'raw' / 'results' / f'{msm}_*.json'))
                    if pathlib.Path(f).stem.split('T', 1)[1][4:] in sufs):
        date = pathlib.Path(f).stem.split('_')[1][:10]
        per = collections.defaultdict(list)
        for r in decode(f):
            per[r['prb_id']].append(r)
        for prb, rs in sorted(per.items()):
            # shortcut: nearest monthly archive when that day's dump is missing (2019-02-01, early 2014)
            near = min(arch, key=lambda k: abs(datetime.date.fromisoformat(k) - datetime.date.fromisoformat(date)))
            a = arch[near].get(str(prb)) or {}
            asn = a['asn_v4'] if a else cur.get(prb, {}).get('asn_v4')
            asn_src = f'archive {near}' if a else 'current probe record'
            cls = collections.Counter(classify(r, pat) for r in rs)
            answers = collections.Counter(f"{r['rcode']} aa={r['aa']} ra={r['ra']} {r['txt']}".strip() for r in rs if not r['err'] and r['rcode'])
            if cls['intercepted'] and not cls['genuine']: label = 'intercepted'
            elif cls['intercepted']: label = 'mixed'
            elif cls['genuine']: label = 'genuine'
            elif cls['empty']: label = 'empty'
            else: label = 'noanswer'
            rts = [r['rt'] for r in rs if r['rt'] != '']
            yield dict(sample_set=pathlib.Path(f).stem.split('T', 1)[1][4:] or 'all-ID', msm=msm, date=date, prb_id=prb, asn_v4_that_day=asn, asn_source=asn_src, label=label,
                       n_results=len(rs), n_genuine=cls['genuine'], n_intercepted=cls['intercepted'], n_noanswer=cls['noanswer'], n_empty=cls['empty'],
                       median_rt_ms=round(sorted(rts)[len(rts) // 2], 1) if rts else '',
                       answers='; '.join(f'{k} x{v}' for k, v in answers.most_common()))

if __name__ == '__main__':
    out = None
    for msm in map(int, sys.argv[1:]):
        for row in rows(msm):
            if out is None:
                out = csv.DictWriter(sys.stdout, fieldnames=list(row)); out.writeheader()
            out.writerow(row)
