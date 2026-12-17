"""Summaries from classifications.csv: per-ISP per-year probe counts and Biznet per-probe timeline.
Usage: summarize.py classifications.csv MSM"""
import csv, sys, collections
ISP = {'17451': 'Biznet', '7713': 'Telkom', '17974': 'Telkom (IndiHome)', '23693': 'Telkomsel', '4761': 'Indosat',
       '24203': 'XL Axiata', '139994': 'XL Axiata FTTH', '23700': 'Link Net (First Media)', '63859': 'MyRepublic',
       '4787': 'CBN', '135478': 'CBN Broadband', '23947': 'Moratelindo', '55666': 'GMedia', '45725': 'Kings Network',
       '133800': 'Biznet Gio (datacentre)', '136119': 'Bali Fiber', '24523': 'Orion', '64300': 'JSN', '141067': 'TMD'}
rows = [r for r in csv.DictReader(open(sys.argv[1])) if r['msm'] == sys.argv[2] and r['sample_set'] in ('all-ID', '_extra')]
# per ISP per year: a probe counts once per year; label = intercepted if any sample that year was intercepted
yr = collections.defaultdict(lambda: collections.defaultdict(set))
ident = collections.defaultdict(collections.Counter)
for r in rows:
    isp = ISP.get(r['asn_v4_that_day'], 'other')
    yr[(isp, r['date'][:4])][r['label']].add(r['prb_id'])
    if r['label'] in ('intercepted', 'mixed'):
        for a in r['answers'].split('; '):
            if 'ra=1' in a or 'k.ripe.net' not in a:
                ident[isp][a.rsplit(' x', 1)[0]] += 1
fast = {(r['date'][:4], r['prb_id']) for r in rows
        if r['label'] in ('intercepted', 'mixed') and r['median_rt_ms'] and float(r['median_rt_ms']) < 2}
print('isp\tyear\tprobes_answered\tintercepted_any\tof_which_rt_under_2ms\tgenuine_only\tempty_only\tnoanswer_only')
for (isp, y), d in sorted(yr.items()):
    inter = d['intercepted'] | d['mixed']
    gen = d['genuine'] - inter
    emp = d['empty'] - inter - gen
    ans = inter | gen | emp
    noans = d['noanswer'] - ans
    print(f'{isp}\t{y}\t{len(ans)}\t{len(inter)}\t{sum((y, p) in fast for p in inter)}\t{len(gen)}\t{len(emp)}\t{len(noans)}')
print('\nidentity strings of interceptor answers (count = probe-samples):')
for isp, c in sorted(ident.items()):
    print(isp, dict(c.most_common(12)))
