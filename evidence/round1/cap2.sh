#!/bin/zsh
# T17 capture SYN-ACK / RST / ICMP from AdGuard IPs while repeatedly connecting to :853 and :443
D=${0:A:h}
tcpdump -i en0 -n -v -l '(icmp or (tcp and tcp[tcpflags] & (tcp-syn|tcp-rst) != 0)) and (net 94.140.14.0/23 or host 185.113.30.30 or host 1.1.1.1)' > $D/logs/17-capture-rst.pcap.txt 2>&1 &
P=$!; sleep 2
for i in 1 2 3 4 5 6; do
  for hp in 94.140.14.14:853 94.140.15.15:853 94.140.14.140:853 94.140.14.14:443 185.113.30.30:853 1.1.1.1:853; do
    echo "$(TZ=Asia/Makassar date +%T) $hp $(curl -s -m 3 -o /dev/null -w 'tcp_connect=%{time_connect}' telnet://$hp </dev/null; echo " exit=$?")"
  done; sleep 3
done
sleep 1; kill $P
