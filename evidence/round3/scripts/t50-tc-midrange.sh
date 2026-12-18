#!/bin/bash
# UDP/53 with bufsize 4096 to the interceptor; answers 1029..3739 bytes (TCP size measured 19:25 WITA)
for r in 1 2 3; do
 for n in google.com:1029 slack.com:1053 paypal.com:1237 github.com:1991 apple.com:2149 stripe.com:3124 ibm.com:3666 zoom.us:3694 oracle.com:3715 salesforce.com:3739; do
  name=${n%%:*}; tcp=${n##*:}
  for s in 8.8.8.8 1.1.1.1; do
   o=$(dig +notcp +ignore +dnssec +bufsize=4096 +time=4 +tries=1 @$s $name TXT)
   size=$(echo "$o" | sed -n 's/.*MSG SIZE  rcvd: //p')
   flags=$(echo "$o" | sed -n 's/^;; flags: \([a-z ]*\);.*/\1/p')
   ans=$(echo "$o" | sed -n 's/.*ANSWER: \([0-9]*\),.*/\1/p')
   echo "$(date +%H:%M:%S) r$r $s $name tcp_size=$tcp udp_size=$size ans=$ans flags=[$flags]"
  done
 done; sleep 5
done
