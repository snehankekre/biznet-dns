#!/bin/zsh
# usage: r.sh LOGNAME 'command...' ...  -> appends WITA timestamp, exact command, output and exit code to logs/LOGNAME.log
# Round 3 copy of round2-local/scripts/r.sh. Adds masking of the line's public NAT address and the ONT WAN address.
L=${0:A:h}/../logs/$1.log; shift
# The real values come from MASK_EGRESS24 (first three octets of the NAT address) and MASK_ONT_WAN, or from
# ../private-mask.env (not published). No values, no run: a log written without masking cannot be taken back.
F=${0:A:h}/../private-mask.env
[[ -z $MASK_EGRESS24 || -z $MASK_ONT_WAN ]] && [[ -f $F ]] && source $F
: ${MASK_EGRESS24:?set MASK_EGRESS24 and MASK_ONT_WAN, or create round3-local/private-mask.env}
: ${MASK_ONT_WAN:?set MASK_EGRESS24 and MASK_ONT_WAN, or create round3-local/private-mask.env}
E=${MASK_EGRESS24//./\\.}; W=${MASK_ONT_WAN//./\\.}
M="s/$E\.0\//112.78.x.0\//g; s/$E\.[0-9]+/112.78.x.x/g; s/$W/10.109.x.x/g"
for c in "$@"; do
  { echo "=== $(TZ=Asia/Makassar date '+%Y-%m-%d %H:%M:%S WITA') ==="; echo "\$ $c"; eval "$c" 2>&1; echo "[exit $?]"; echo; } | sed -E "$M" | tee -a $L
done
