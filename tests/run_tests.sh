#!/bin/bash
# RuntimeGuard functional tests. Run from the project folder:  bash tests/run_tests.sh
# Needs: make already done, and a Linux VM. Uses only ~/rgtest files (never system files).
cd "$(dirname "$0")/.." || exit 1
PASS=0; FAIL=0
ok()   { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
reset_files() { mkdir -p ~/rgtest; echo v1 > ~/rgtest/secret.txt; echo v1 > ~/rgtest/app.conf; chmod 644 ~/rgtest/app.conf; }

echo "T1: normal run, no changes -> no alerts"
reset_files; rm -rf logs
./runtimeguard --duration 4 --interval 300 --cpu 101 --mem 101 > /tmp/rg_t1.out 2>/dev/null
grep -q '^\[ALERT\]' /tmp/rg_t1.out && bad "alert raised without any change" || ok "no alerts"

echo "T2: modify, chmod, delete a watched file; start a watched process"
reset_files; rm -rf logs
gcc tests/evilproc.c -o /tmp/evilproc
./runtimeguard --duration 7 --interval 300 --cpu 101 --mem 101 > /tmp/rg_t2.out 2>/dev/null &
sleep 1.5; echo tampered >> ~/rgtest/secret.txt
sleep 1.0; chmod 777 ~/rgtest/app.conf
sleep 1.0; /tmp/evilproc 4 &
sleep 1.0; rm -f ~/rgtest/app.conf
wait
grep -q 'FILE_MODIFIED'     /tmp/rg_t2.out && ok "modified file -> HIGH alert"        || bad "modification not detected"
grep -q 'FILE_PERM_CHANGED' /tmp/rg_t2.out && ok "permission change detected"         || bad "permission change not detected"
grep -q 'FILE_DELETED'      /tmp/rg_t2.out && ok "deleted file -> CRITICAL alert"     || bad "deletion not detected"
grep -q 'evilproc (pid'     /tmp/rg_t2.out && ok "watched process alert with PID and name" || bad "process not detected"
[ -s logs/events.csv ] && ok "CSV report written" || bad "no CSV report"

echo "T3: slow consumers, tiny queue -> no loss, no hang"
out=$(timeout 60 ./runtimeguard --bench 3000 --consumers 2 --queue 4 --consumer-delay 2 2>/dev/null)
echo "  $out"
echo "$out" | grep -qE 'generated=3000 counted=3000' && ok "slow consumers: nothing lost" || bad "events lost or hang"

echo "T4: idle run -> consumers block, no busy waiting (CPU time stays low)"
reset_files
./runtimeguard --duration 5 --interval 1000 --cpu 101 --mem 101 > /dev/null 2>&1 &
RG=$!; sleep 4
ticks=$(awk '{print $14+$15}' /proc/$RG/stat 2>/dev/null); wait $RG
echo "  CPU ticks used in 4 s: $ticks (100 ticks = 1 second)"
[ -n "$ticks" ] && [ "$ticks" -lt 40 ] && ok "idle CPU use is low" || bad "busy waiting suspected"

echo "T5: SIGHUP during heavy load -> reload without crash or lost events"
./runtimeguard --bench 1500000 --consumers 4 --queue 64 > /tmp/rg_t5.out 2>/dev/null &
BP=$!
for i in 1 2 3 4 5 6; do sleep 0.3; kill -HUP $BP 2>/dev/null; done
wait $BP; rc=$?
cat /tmp/rg_t5.out
[ $rc -eq 0 ] && grep -qE 'generated=1500000 counted=1500000' /tmp/rg_t5.out \
  && ok "SIGHUP under load: all events counted, clean exit" || bad "SIGHUP under load failed"

echo "T6: SIGINT shutdown -> all threads exit, log complete"
reset_files
./runtimeguard --interval 300 > /tmp/rg_t6.out 2>/tmp/rg_t6.err &
RG=$!; sleep 2; echo x >> ~/rgtest/secret.txt; sleep 1.5
kill -INT $RG; wait $RG; rc=$?
[ $rc -eq 0 ] && grep -q "writer\] stopped" /tmp/rg_t6.err && ok "clean exit after Ctrl+C" || bad "unclean shutdown"

echo; echo "Result: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
