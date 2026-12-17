#!/bin/zsh
# usage: r.sh LOGNAME 'command...' ...  -> appends WITA timestamp, exact command, output and exit code to logs/LOGNAME.log
L=${0:A:h}/../logs/$1.log; shift
for c in "$@"; do
  { echo "=== $(TZ=Asia/Makassar date '+%Y-%m-%d %H:%M:%S WITA') ==="; echo "\$ $c"; eval "$c" 2>&1; echo "[exit $?]"; echo; } | tee -a $L
done
