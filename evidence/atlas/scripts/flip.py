"""Every individual result for the 25-hour window around Biznet's switch-on (2025-01-21 00:00 to 2025-01-22 01:00 UTC)."""
import csv, datetime, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from decode import decode
ROOT = pathlib.Path(__file__).resolve().parent.parent
w = None
for r in sorted(decode(ROOT / 'raw/results/10301_2025-01-21T0000_flip.json'), key=lambda r: (r['prb_id'], r['ts'])):
    r['utc'] = datetime.datetime.fromtimestamp(r['ts'], datetime.UTC).strftime('%Y-%m-%d %H:%M:%S')
    r.pop('from'); r.pop('soa')
    if w is None:
        w = csv.DictWriter(sys.stdout, fieldnames=list(r)); w.writeheader()
    w.writerow(r)
