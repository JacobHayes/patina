# 25. Cross-process IPC delay (ipc-delay-ms) on AF_UNIX and pipes, and per-process
# starvation pauses (process-pause-ms / process-pause-gap-ms) within a single-machine
# process tree: deterministic deadline misses and bit-identical replay.
# Expected arm64 time: ~3 s.
#@ tier=quick slots=0.5
. "$(dirname "$0")/lib/common.inc"

replay_identical() {
    dir=$1; label=$2
    st=0
    timeout 60 "$PATINA" replay "$dir" >"$dir.replay.log" 2>&1 || st=$?
    grep -q '^identical: ' "$dir.replay.log" || die "$label replay diverged (exit $st)"
}

# 1. Baseline without faults: both AF_UNIX and pipe complete well within the 20 ms deadline.
run "$RUNS/25/unix-clean" 1 -- /guest/ipc-deadline unix 10 20
[ "$(class "$RUNS/25/unix-clean")" = "ok" ] || die "unix clean failed"
grep -q '^OK rounds=10 ' "$RUNS/25/unix-clean/boot-1/stdout" || die "unix clean stdout"

run "$RUNS/25/pipe-clean" 1 -- /guest/ipc-deadline pipe 10 20
[ "$(class "$RUNS/25/pipe-clean")" = "ok" ] || die "pipe clean failed"
grep -q '^OK rounds=10 ' "$RUNS/25/pipe-clean/boot-1/stdout" || die "pipe clean stdout"

# 2. ipc-delay-ms on AF_UNIX (sendmsg/recvmsg): 25..40 ms delay misses a 10 ms reply deadline.
run "$RUNS/25/unix-delay" 1 --fault ipc-delay-ms=25..40 -- /guest/ipc-deadline unix 10 10
[ "$(class "$RUNS/25/unix-delay")" = "failure" ] || die "unix ipc-delay did not miss deadline"
grep -q '^DEADLINE ' "$RUNS/25/unix-delay/boot-1/stdout" || die "unix ipc-delay stdout"
inj=$(jq -r '.faults.counts["ipc-delay"].injected // 0' "$RUNS/25/unix-delay/result.json")
[ "$inj" -gt 0 ] || die "unix ipc-delay injected=$inj"
replay_identical "$RUNS/25/unix-delay" "unix ipc-delay"

# 3. ipc-delay-ms on pipes (write/read): misses a 10 ms deadline, and under a generous
# deadline completes with virtual time bounded by the configured range (10 rounds = 20 writes).
run "$RUNS/25/pipe-delay-miss" 1 --fault ipc-delay-ms=25..40 -- /guest/ipc-deadline pipe 10 10
[ "$(class "$RUNS/25/pipe-delay-miss")" = "failure" ] || die "pipe ipc-delay did not miss deadline"
grep -q '^DEADLINE ' "$RUNS/25/pipe-delay-miss/boot-1/stdout" || die "pipe ipc-delay stdout"
replay_identical "$RUNS/25/pipe-delay-miss" "pipe ipc-delay"

run "$RUNS/25/pipe-delay-ok" 1 --fault ipc-delay-ms=20..30 -- /guest/ipc-deadline pipe 10 100
[ "$(class "$RUNS/25/pipe-delay-ok")" = "ok" ] || die "pipe ipc-delay generous deadline failed"
ms=$(sed -n 's/^OK rounds=10 total_ms=\([0-9]*\).*/\1/p' "$RUNS/25/pipe-delay-ok/boot-1/stdout")
[ -n "$ms" ] && [ "$ms" -ge 350 ] && [ "$ms" -le 700 ] || die "pipe ipc-delay total_ms=$ms"

# 4. process-pause-ms on a single-machine multi-process tree: search seeds for a child
# starvation pause that trips the 20 ms IPC deadline, then verify bit-identical replay.
found=0
for s in $(seq 1 20); do
    o=$RUNS/25/proc-pause-$s
    run "$o" "$s" --fault process-pause-gap-ms=1..8 --fault process-pause-ms=40..80 -- /guest/ipc-deadline unix 20 20 2
    if [ "$(class "$o")" = "failure" ] && grep -q '^DEADLINE ' "$o/boot-1/stdout"; then
        pinj=$(jq -r '.faults.counts["process-pause"].injected // 0' "$o/result.json")
        pelig=$(jq -r '.faults.counts["process-pause"].eligible // 0' "$o/result.json")
        [ "$pinj" -gt 0 ] && [ "$pelig" -gt 0 ] || die "process-pause counts: elig=$pelig inj=$pinj"
        replay_identical "$o" "process-pause (seed $s)"
        found=$s
        break
    fi
done
[ "$found" -gt 0 ] || die "process-pause-ms did not trigger an IPC deadline miss in seeds 1..20"

# 5. process-pause-ms alone uses default process-pause-gap-ms=10..200 and injects pauses.
run "$RUNS/25/proc-pause-default" 1 --fault process-pause-ms=40..80 -- /guest/ipc-deadline unix 30 200 10
[ "$(class "$RUNS/25/proc-pause-default")" = "ok" ] || die "process-pause default failed"
gap=$(jq -r '.faults.plan["process-pause-gap-ms"] // ""' "$RUNS/25/proc-pause-default/result.json")
[ "$gap" = "10..200" ] || die "unexpected default process-pause-gap-ms=$gap"
pinj=$(jq -r '.faults.counts["process-pause"].injected // 0' "$RUNS/25/proc-pause-default/result.json")
[ "$pinj" -gt 0 ] || die "process-pause default injected=$pinj"
echo "ipc-delay and process-pause ok (deadline race seed $found, replay identical)"
