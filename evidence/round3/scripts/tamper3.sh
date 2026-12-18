#!/bin/sh
# R3.10: UDP/53 to 8.8.8.8 (intercepted) vs DoT to 1.1.1.1 vs Google DoH JSON, A records, one name at a time.
P=$(dirname "$0")/../../round2-local/venv/bin/python
for n in vimeo.com reddit.com pornhub.com xvideos.com bet365.com 1xbet.com stake.com thepiratebay.org 1337x.to nyaa.si \
         archive.org telegram.org tumblr.com imgur.com \
         example.com wikipedia.org google.com detik.com github.com biznetnetworks.com; do
  u=$(dig +short +time=3 +tries=1 $n A @8.8.8.8 | grep -E '^[0-9.]+$' | sort | tr '\n' ' ')
  us=$(dig +time=3 +tries=1 $n A @8.8.8.8 | sed -n 's/.*status: \([A-Z]*\).*/\1/p')
  d=$($P $(dirname "$0")/q.py dot 1.1.1.1 $n A IN cloudflare-dns.com | sed 's/.*ans=//' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | sort -u | tr '\n' ' ')
  h=$(curl -s -m 8 "https://dns.google/resolve?name=$n&type=A" | grep -oE '"data":"[0-9.]+"' | sed 's/"data":"//; s/"//' | sort | tr '\n' ' ')
  case "$u" in *202.169.44.80*) v=BLOCKPAGE ;; *) if [ "$u" = "$d" ] || [ "$u" = "$h" ]; then v=same; else v=differs; fi ;; esac
  printf '%-18s %-9s udp[%s] %s| dot[%s] | doh[%s]\n' $n "$v" "$us" "$u" "$d" "$h"
  sleep 0.5
done
