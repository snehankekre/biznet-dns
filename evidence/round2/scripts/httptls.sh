#!/bin/zsh
# T41-T43: blocking beyond DNS. Real IPs come from Cloudflare DoH (log 40). Run under r.sh; tcpdump runs alongside (log 41 pcap).
W='%{http_code} redirect=%{redirect_url} connect=%{time_connect}s total=%{time_total}s'
REAL=(vimeo.com:162.159.138.60 pornhub.com:66.254.114.41 xvideos.com:89.222.127.7 bet365.com:5.226.179.10 thepiratebay.org:162.159.136.6
      xnxx.com:152.233.100.1 1337x.to:172.67.188.67 nyaa.si:186.2.163.20 stake.com:172.64.150.27)
echo "## (a) plain HTTP to the real IP with the real Host"
for p in $REAL; do n=${p%%:*}; ip=${p#*:}
  printf '%-17s %-15s ' $n $ip; curl -s -m 8 -o /dev/null -w "$W" --resolve $n:80:$ip http://$n/; echo " [curl exit $?]"; done
echo "## (a2) HTTPS to the real IP with the real SNI"
for p in $REAL; do n=${p%%:*}; ip=${p#*:}
  printf '%-17s %-15s ' $n $ip; curl -s -m 8 -o /dev/null -w "$W" --resolve $n:443:$ip https://$n/; echo " [curl exit $?]"; done
echo "## (b) plain HTTP, blocked Host header, sent to unrelated allowed IPs (example.com on Cloudflare 104.20.23.154; Akamai 23.192.228.80)"
for ip in 104.20.23.154 23.192.228.80; do for n in example.org vimeo.com pornhub.com xvideos.com bet365.com thepiratebay.org xnxx.com 1337x.to; do
  printf '%-15s Host:%-17s ' $ip $n; curl -s -m 8 -D - -o /dev/null -w "$W" -H "Host: $n" http://$ip/ | grep -iE '^(HTTP/|location|server)|redirect=' | tr '\r\n' '  '; echo " [exit $pipestatus[1]]"; done; done
echo "## (c) TLS ClientHello with blocked SNI to unrelated allowed IPs (handshake completion only, no cert verification)"
for ip in 104.20.23.154 23.192.228.80; do
  ${0:A:h}/../venv/bin/python ${0:A:h}/sni.py $ip:443:example.org $ip:443:vimeo.com $ip:443:pornhub.com $ip:443:xvideos.com $ip:443:bet365.com $ip:443:thepiratebay.org $ip:443:xnxx.com $ip:443:1337x.to $ip:443:nyaa.si; done
