#!/bin/zsh
# T2 fingerprint: same probes over UDP (intercepted) vs TCP (passes through) to the same IPs
for ip in 1.1.1.1 8.8.8.8 94.140.14.14 192.0.2.1 192.168.18.1; do for p in udp tcp; do
  [ $p = tcp ] && X=+tcp || X=+notcp
  echo "##### @$ip $p"
  for q in "CH TXT version.bind" "CH TXT hostname.bind" "CH TXT id.server" "TXT o-o.myaddr.l.google.com" "A whoami.akamai.net" "TXT whoami.cloudflare CH" ; do
    set -- ${=q}
    echo "--- $q: $(dig +time=2 +tries=1 $X +short $@ @$ip 2>&1 | tr '\n' ' ')"
  done
  echo "--- +nsid example.com:"; dig +time=2 +tries=1 $X +nsid example.com @$ip 2>&1 | grep -E 'status|flags|NSID|EDNS|udp:|ANSWER SECTION' -A0
done; done
