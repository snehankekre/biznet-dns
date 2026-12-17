#!/bin/zsh
# usage: r.sh LOGNAME 'command...'  -> appends timestamp, command, output to logs/LOGNAME.log
D=${0:A:h}
L=$D/logs/$1.log; shift
for c in "$@"; do
  { echo "=== $(TZ=Asia/Makassar date '+%Y-%m-%d %H:%M:%S WITA') ==="; echo "\$ $c"; eval "$c" 2>&1; echo "[exit $?]"; echo; } | tee -a $L
done
