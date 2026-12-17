#!/bin/zsh
# T10 packet capture on the Mac (en0): IP TTL / IP ID of intercepted vs genuine replies, and of RSTs
D=${0:A:h}
tcpdump -i en0 -n -v -l 'host 8.8.8.8 or host 1.1.1.1 or host 94.140.14.14 or host 94.140.15.15 or host 76.76.2.0 or host 185.113.30.30 or host 192.0.2.1 or host 151.101.1.140' > $D/logs/10-capture.pcap.txt 2>&1 &
P=$!; sleep 2
dig +time=2 +tries=1 +short example.com @8.8.8.8 >/dev/null; echo "udp 8.8.8.8 done"
dig +time=2 +tries=1 +short example.com @192.0.2.1 >/dev/null; echo "udp 192.0.2.1 done"
dig +time=2 +tries=1 +short example.com @151.101.1.140 >/dev/null; echo "udp fastly done"
dig +tcp +time=2 +tries=1 +short example.com @8.8.8.8 >/dev/null; echo "tcp 8.8.8.8 done"
for hp in 1.1.1.1:853 94.140.15.15:853 94.140.15.15:443 94.140.14.14:853 94.140.14.14:443 76.76.2.0:853 76.76.2.0:443 185.113.30.30:853; do
  curl -s -m 4 -o /dev/null -w "$hp connect=%{time_connect} exit=" telnet://$hp </dev/null; echo $?
done
sleep 1; kill $P
