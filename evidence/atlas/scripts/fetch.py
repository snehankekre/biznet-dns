"""Fetch RIPE Atlas built-in results for all Indonesian probes, one window per sample date.
Usage: fetch.py MSM WINDOW_SECONDS YYYY-MM-DDTHH:MM [...]
Caches raw/results/<msm>_<date>.json and logs every URL to raw/urls.log. Read-only, sleeps between calls."""
import json, os, sys, time, datetime, pathlib, requests
ROOT = pathlib.Path(__file__).resolve().parent.parent
probes = sorted({p['id'] for f in ('probes_country_ID.json', 'probes_country_ID_p2.json', 'probes_as17451.json')
                 for p in json.load(open(ROOT / 'raw' / f))['results']})
if os.environ.get('PROBES'):  # supplementary run for probes that left Indonesia, e.g. PROBES=25828 SUFFIX=_extra
    probes = [int(x) for x in os.environ['PROBES'].split(',')]
msm, win = int(sys.argv[1]), int(sys.argv[2])
for d in sys.argv[3:]:
    out = ROOT / 'raw' / 'results' / f'{msm}_{d.replace(":", "")}{os.environ.get("SUFFIX", "")}.json'
    if out.exists():
        continue
    start = int(datetime.datetime.fromisoformat(d).replace(tzinfo=datetime.timezone.utc).timestamp())
    url = (f'https://atlas.ripe.net/api/v2/measurements/{msm}/results/'
           f'?start={start}&stop={start + win}&probe_ids={",".join(map(str, probes))}&format=json')
    for attempt in range(3):
        r = requests.get(url, timeout=120)
        if r.status_code == 200:
            break
        time.sleep(10)
    r.raise_for_status()
    out.write_text(r.text)
    with open(ROOT / 'raw' / 'urls.log', 'a') as f:
        f.write(f'{out.name}\t{len(r.json())} results\t{url}\n')
    print(out.name, len(r.json()), flush=True)
    time.sleep(1.5)
