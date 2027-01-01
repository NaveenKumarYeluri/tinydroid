#!/bin/bash
# netblock.sh <tinydroid binary> <image>: an app blocked from the network sees offline, cannot resolve names or connect.
B=$(realpath "$1"); I=$(realpath "$2"); cd "$(dirname "$0")/.."; T=$(mktemp -d); N=0; F=0
ok() { if eval "$2"; then N=$((N + 1)); else F=$((F + 1)); echo "FAILED: $1"; tail -8 $T/log | cut -c1-220; fi; }
A=target/netblock.apk; [ -f $A ] && [ -z "$(find tests/netblock tests/apk.sh -newer $A -type f)" ] || bash tests/apk.sh tests/netblock $A > $T/build 2>&1 || { echo "netblock.apk: not built"; tail -20 $T/build; rm -rf $T; exit 1; }
run() { local d=$1; shift; timeout 40 $B --sys $I --data $T/$d --net --no-adb --log 4 --locale en-US --script "wait 3500" "$@" $A > $T/log 2>&1; }
mkdir -p $T/block/data/system
printf 'netblock.id.tinydroid.netblock=1\n' > $T/block/data/system/prefs
run block
ok "a blocked app reports no network" "grep -q 'NetBlock: online=false' $T/log"
ok "a blocked app cannot resolve a name" "grep -q 'NetBlock: dns=' $T/log && ! grep -q 'NetBlock: dns=ok' $T/log"
ok "a blocked app cannot connect out" "grep -q 'NetBlock: socket=' $T/log && ! grep -q 'NetBlock: socket=connected' $T/log && ! grep -q 'Connection refused' $T/log"
ok "blocked attempts are noted locally" "grep -q 'id.tinydroid.netblock.*dns.*example.com' $T/block/data/system/netlog && grep -q 'id.tinydroid.netblock.*connect.*10.0.2.2:1' $T/block/data/system/netlog"
run open
ok "an unblocked app still reports the network" "grep -q 'NetBlock: online=true' $T/log"
ok "an unblocked app reaches the socket call" "grep -q 'NetBlock: socket=ConnectException' $T/log"
rm -rf $T; echo "$N ok, $F failed"; [ $F = 0 ]
