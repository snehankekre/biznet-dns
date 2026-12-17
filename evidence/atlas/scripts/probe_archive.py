"""Download RIPE Atlas daily probe archive dumps (ftp.ripe.net) for the 1st of each month and keep only
probes that were in Indonesia or in AS17451 that day: raw/probe_archive/<date>.json = {id: {asn_v4, country_code, status, prefix_v4, tags}}."""
import bz2, json, pathlib, sys, time, requests
ROOT = pathlib.Path(__file__).resolve().parent.parent
outdir = ROOT / 'raw' / 'probe_archive'; outdir.mkdir(exist_ok=True)
for line in open(ROOT / 'scripts' / 'dates_monthly.txt'):
    d = line[:10]; y, m, _ = d.split('-')
    out = outdir / f'{d}.json'
    if out.exists():
        continue
    url = f'https://ftp.ripe.net/ripe/atlas/probes/archive/{y}/{m}/{y}{m}{d[8:10]}.json.bz2'
    r = requests.get(url, timeout=120)
    if r.status_code != 200:
        print(d, r.status_code); continue
    data = json.loads(bz2.decompress(r.content))
    probes = data['objects'] if isinstance(data, dict) and 'objects' in data else data
    keep = {p['id']: {k: p.get(k) for k in ('asn_v4', 'country_code', 'status_name', 'status', 'prefix_v4', 'tags')}
            for p in probes if p.get('country_code') == 'ID' or p.get('asn_v4') == 17451}
    out.write_text(json.dumps(keep))
    with open(ROOT / 'raw' / 'urls.log', 'a') as f:
        f.write(f'probe_archive/{d}.json\t{len(keep)} ID/AS17451 probes\t{url}\n')
    print(d, len(keep), flush=True)
    time.sleep(1)
