#!/bin/sh
# check.sh: does your network answer plain DNS (UDP port 53) in place of the server you asked?
#
# Read-only. Sends 14 DNS queries (one over HTTPS) and four TCP connects. Needs dig.
# curl and nc are optional. No root, nothing installed, nothing written to disk.
#
# Usage: sh check.sh
#
# Exit status: 0 not intercepted, 1 intercepted, 2 could not run.

T=3   # seconds per query

if ! command -v dig >/dev/null 2>&1; then
  echo "dig not found. Install it first:"
  echo "  macOS: ships with the system (/usr/bin/dig)"
  echo "  Debian/Ubuntu: apt install dnsutils    Fedora: dnf install bind-utils    Alpine: apk add bind-tools"
  exit 2
fi

EVIDENCE=""
INTERCEPTED=0
NAME=""

note() { EVIDENCE="${EVIDENCE}  - $1
"; }

# q PROTO SERVER [dig args...]: sets STATUS, FLAGS, ANSWER (first TXT/A data, quotes kept)
q() {
  proto=$1; server=$2; shift 2
  if [ "$proto" = tcp ]; then tcpflag=+tcp; else tcpflag=+notcp; fi
  out=$(dig $tcpflag +time=$T +tries=1 +noall +comments +answer "@$server" "$@" 2>/dev/null)
  STATUS=$(printf '%s\n' "$out" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -n 1)
  FLAGS=$(printf '%s\n' "$out" | sed -n 's/^;; flags: \([a-z ]*\);.*/\1/p' | head -n 1)
  ANSWER=$(printf '%s\n' "$out" | grep -v '^;' | grep -v '^$' | awk '{ $1=$2=$3=$4=""; sub(/^ +/, ""); print }' | tr '\n' ' ' | sed 's/ *$//')
  [ -z "$STATUS" ] && STATUS="no reply"
}

has_flag() { case " $FLAGS " in *" $1 "*) return 0 ;; esac; return 1; }

show() { printf '  %-4s %-16s %-14s %-9s %s\n' "$1" "$2" "$3" "$STATUS" "${ANSWER:--}"; }

echo "1. Server identity (CHAOS TXT). The same name on UDP for every address means one machine answers for all of them."
for n in hostname.bind id.server version.bind; do
  for s in 1.1.1.1 8.8.8.8 192.0.2.1; do
    q udp "$s" CH TXT "$n"; show udp "$s" "$n"
    [ "$n" = hostname.bind ] && eval "UDP_$(echo "$s" | tr . _)=\"\$ANSWER\"" && eval "UDPST_$(echo "$s" | tr . _)=\"\$STATUS\""
  done
  for s in 1.1.1.1 8.8.8.8; do
    q tcp "$s" CH TXT "$n"; show tcp "$s" "$n"
    [ "$n" = hostname.bind ] && eval "TCP_$(echo "$s" | tr . _)=\"\$ANSWER\""
  done
done

# 192.0.2.1 is reserved for documentation (RFC 5737). No DNS server lives there.
if [ "$UDPST_192_0_2_1" != "no reply" ]; then
  INTERCEPTED=1
  note "UDP/53 to 192.0.2.1, a reserved address with no server, got a reply ($UDPST_192_0_2_1${UDP_192_0_2_1:+, hostname.bind $UDP_192_0_2_1})."
  [ -n "$UDP_192_0_2_1" ] && NAME=$UDP_192_0_2_1
fi
for s in 1.1.1.1 8.8.8.8; do
  k=$(echo "$s" | tr . _)
  eval "u=\$UDP_$k; t=\$TCP_$k"
  if [ -n "$u" ] && [ "$u" != "$t" ]; then
    INTERCEPTED=1
    note "hostname.bind from $s is $u over UDP and ${t:-empty} over TCP."
    [ -z "$NAME" ] && NAME=$u
  fi
done
echo

echo "2. example.com A over UDP to a.root-servers.net (198.41.0.4). A root server never offers recursion, so RA must be off."
q udp 198.41.0.4 example.com A
printf '  udp  198.41.0.4       status %s, flags [%s], answer %s\n' "$STATUS" "$FLAGS" "${ANSWER:--}"
if [ "$STATUS" != "no reply" ] && has_flag ra; then
  INTERCEPTED=1
  note "a.root-servers.net (198.41.0.4) replied over UDP with the RA flag set${ANSWER:+ and an answer ($ANSWER)}. The real root returns a referral without RA."
fi
echo

echo "3. Who reaches Google's authoritative servers when you ask 8.8.8.8 (TXT o-o.myaddr.l.google.com)."
q udp 8.8.8.8 TXT o-o.myaddr.l.google.com; U_MYADDR=$ANSWER
printf '  udp  %s\n' "${U_MYADDR:-no answer}"
q tcp 8.8.8.8 TXT o-o.myaddr.l.google.com; T_MYADDR=$ANSWER
printf '  tcp  %s\n' "${T_MYADDR:-no answer}"
if command -v curl >/dev/null 2>&1; then
  DOH=$(curl -s -m 8 'https://dns.google/resolve?name=o-o.myaddr.l.google.com&type=TXT' 2>/dev/null \
        | sed -n 's/.*"Answer":\[\(.*\)\].*/\1/p' | grep -o '"data":"[^"]*"' | sed 's/"data":"//; s/"$//' | tr '\n' ' ')
  printf '  doh  %s (Google over HTTPS, for comparison)\n' "${DOH:-no answer}"
else
  echo "  doh  skipped (curl not found)"
fi
# Google's resolver adds an edns0-client-subnet line. An answer without one came from something else.
case "$T_MYADDR" in
  *edns0-client-subnet*)
    case "$U_MYADDR" in
      *edns0-client-subnet*|"") ;;
      *) note "Over UDP, Google's authoritative servers were reached from $U_MYADDR. Over TCP, from Google's resolver ($T_MYADDR)." ;;
    esac ;;
esac
echo

echo "4. TCP port 853 (DNS over TLS). Informational: if these connect, encrypted DNS is an option on this line."
if command -v nc >/dev/null 2>&1; then TOOL=nc
elif command -v curl >/dev/null 2>&1; then TOOL=curl
else TOOL=none; fi
for s in 1.1.1.1 9.9.9.9 8.8.8.8 94.140.14.14; do
  case $TOOL in
    nc)   if nc -z -w 3 "$s" 853 >/dev/null 2>&1; then r=open; else r="no connection"; fi ;;
    curl) c=$(curl -s -m 3 -o /dev/null -w '%{time_connect}' "telnet://$s:853" </dev/null 2>/dev/null)
          case "$c" in ""|0|0.0*) r="no connection" ;; *) r=open ;; esac ;;
    none) r="skipped (no nc or curl)" ;;
  esac
  printf '  %-14s 853/tcp %s\n' "$s" "$r"
done
echo

if [ $INTERCEPTED -eq 1 ]; then
  NAME=$(printf "%s" "$NAME" | tr -d "\"")
  if [ -n "$NAME" ]; then echo "VERDICT: INTERCEPTED. The interceptor calls itself $NAME."
  else echo "VERDICT: INTERCEPTED. The interceptor gives no name."; fi
  echo "Evidence:"
  printf '%s' "$EVIDENCE"
  echo "Something on your path (your router, a local DNS filter, or your ISP) answers UDP/53 itself."
  echo "To find out which, run this again from another network or with your router's DNS redirect off."
  exit 1
else
  echo "VERDICT: NOT INTERCEPTED. UDP/53 replies matched the servers they were sent to."
  [ -n "$EVIDENCE" ] && { echo "Notes:"; printf '%s' "$EVIDENCE"; }
  exit 0
fi
