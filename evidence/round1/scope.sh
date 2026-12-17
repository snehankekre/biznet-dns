#!/bin/zsh
# T1 scope sweep: which destination IPs answer DNS on port 53 (UDP and TCP)
T=(
 "8.8.8.8 Google-DNS" "1.1.1.1 Cloudflare-DNS" "9.9.9.9 Quad9" "94.140.14.14 AdGuard" "208.67.222.222 OpenDNS" "76.76.2.0 ControlD" "45.90.28.0 NextDNS" "194.242.2.2 Mullvad-DNS"
 "198.41.0.4 a.root-servers.net(authoritative-only)" "216.239.32.10 ns1.google.com(authoritative-only)" "192.5.6.30 a.gtld-servers.net(authoritative-only)"
 "151.101.1.140 Fastly-web" "17.253.144.10 Apple-web" "23.192.228.80 Akamai-web" "140.82.112.3 GitHub-web" "13.107.42.14 Microsoft-web"
 "112.78.100.100 Biznet-customer-range" "182.253.187.117 Biznet-router-hop" "85.214.132.117 Germany-Strato" "133.130.96.1 Japan-GMO" "200.160.2.3 Brazil-NICbr"
 "1.2.3.4 APNIC-research(unannounced)" "192.0.2.1 TEST-NET-1(bogon)" "198.51.100.1 TEST-NET-2(bogon)" "203.0.113.1 TEST-NET-3(bogon)" "10.255.255.1 RFC1918(bogon)" "100.64.0.1 CGNAT(bogon)" "240.0.0.1 Class-E(bogon)" "192.168.18.1 Biznet-ONT"
)
for t in $T; do ip=${t%% *}; n=${t#* }
  for proto in udp tcp; do
    o=$(dig +time=2 +tries=1 $([ $proto = tcp ] && echo +tcp) example.com A @$ip 2>&1)
    st=$(echo "$o" | grep -o 'status: [A-Z]*' | cut -d' ' -f2); fl=$(echo "$o" | grep -o 'flags: [a-z ]*;' | head -1 | sed 's/flags: //;s/;//')
    an=$(echo "$o" | awk '/ANSWER SECTION/{f=1;next} f&&NF==0{f=0} f{print $2"/"$5}' | tr '\n' ' '); qt=$(echo "$o" | grep -o 'Query time: [0-9]* msec' | grep -o '[0-9]*')
    [ -z "$st" ] && st="NO-REPLY($(echo "$o" | grep -m1 -oE 'timed out|refused|unreachable|reset' ))"
    printf "%-17s %-44s %-3s %-9s flags=[%s] ans=%s t=%sms\n" $ip "$n" $proto "$st" "$fl" "$an" "$qt"
  done
done
