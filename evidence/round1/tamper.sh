#!/bin/zsh
# T5 answer tampering: intercepted UDP vs ONT resolver vs TCP-53 vs Cloudflare DoH (ground truth)
s(){ dig +time=3 +tries=1 "$@" 2>&1 | awk '/status:/{for(i=1;i<=NF;i++) if($i=="status:") st=$(i+1)} /^[^;].*\tIN\t(A|CNAME)\t/{a=a" "$NF} END{sub(",","",st); print st":"a}'; }
doh(){ curl -s -m 6 -H 'accept: application/dns-json' "https://1.1.1.1/dns-query?name=$1&type=A" | python3 -c 'import sys,json;j=json.load(sys.stdin);print({0:"NOERROR",2:"SERVFAIL",3:"NXDOMAIN"}.get(j["Status"],j["Status"])+": "+" ".join(a["data"] for a in j.get("Answer",[])))'; }
R=nx-$(date +%s)-qzv.com
for d in reddit.com vimeo.com pornhub.com xvideos.com bet365.com 1xbet.com stake.com thepiratebay.org archive.org tumblr.com adguard-dns.io adguard.com dns.adguard-dns.com nextdns.io dns.nextdns.io controld.com mullvad.net protonvpn.com nordvpn.com dns.google cloudflare-dns.com dns.quad9.net example.com $R; do
  echo "## $d"
  echo "  udp@8.8.8.8 (intercepted): $(s $d A @8.8.8.8)"
  echo "  udp@192.168.18.1 (ONT)   : $(s $d A @192.168.18.1)"
  echo "  tcp@8.8.8.8              : $(s +tcp $d A @8.8.8.8)"
  echo "  DoH 1.1.1.1 (truth)      : $(doh $d)"
done
