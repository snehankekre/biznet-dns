#!/bin/sh
# R3.6: 10 rounds, 40 s apart, of dnssec-failed.org A with and without CD, UDP (intercepted) and TCP (control), to 8.8.8.8 and 1.1.1.1.
# One line per query: round, time, proto, server, cd, status, flags, answer count, first A.
for r in 1 2 3 4 5 6 7 8 9 10; do
  for s in 8.8.8.8 1.1.1.1; do for p in udp tcp; do for cd in nocd cd; do
    t=""; [ $p = tcp ] && t=+tcp; c=""; [ $cd = cd ] && c=+cd
    o=$(dig $t $c +dnssec +time=3 +tries=1 dnssec-failed.org A @$s 2>&1)
    st=$(printf '%s\n' "$o" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1)
    fl=$(printf '%s\n' "$o" | sed -n 's/^;; flags: \([a-z ]*\);.*/\1/p' | head -1)
    an=$(printf '%s\n' "$o" | sed -n 's/.*ANSWER: \([0-9]*\),.*/\1/p' | head -1)
    a=$(printf '%s\n' "$o" | awk '$4=="A"{print $5; exit}')
    printf '%s %s %s %-7s %-4s %-8s [%s] ans=%s %s\n' "$r" "$(TZ=Asia/Makassar date +%H:%M:%S)" $p $s $cd "${st:-noreply}" "$fl" "${an:--}" "$a"
  done; done; done
  [ $r -lt 10 ] && sleep 40
done
