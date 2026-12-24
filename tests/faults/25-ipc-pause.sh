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

# 6. patina inspect events --types process decodes process pause/resume in single-machine runs.
"$PATINA" inspect events --types process "$RUNS/25/proc-pause-default" >"$RUNS/25/proc-events.jsonl" \
    || die "inspect events --types process failed"
grep -q '"type":"process".*"event":"pause"' "$RUNS/25/proc-events.jsonl" || die "no process pause event"
grep -q '"type":"process".*"event":"resume"' "$RUNS/25/proc-events.jsonl" || die "no process resume event"

# 7. tee(fd_in, fd_out, len, flags) delays on fd_out (arg 1), not len (arg 2).
run "$RUNS/25/tee-delay" 1 --fault ipc-delay-ms=25..40 -- /guest/ipc-deadline tee 4
[ "$(class "$RUNS/25/tee-delay")" = "ok" ] || die "tee ipc-delay failed"
tms=$(sed -n 's/^TEE rounds=4 total_ms=\([0-9]*\).*/\1/p' "$RUNS/25/tee-delay/boot-1/stdout")
[ -n "$tms" ] && [ "$tms" -ge 200 ] || die "tee ipc-delay total_ms=$tms (expected >= 200)"
"$PATINA" inspect events --types fault "$RUNS/25/tee-delay" >"$RUNS/25/tee-events.jsonl" \
    || die "inspect events --types fault failed"
grep -q '"call":"tee"' "$RUNS/25/tee-events.jsonl" || die "tee not recorded as ipc-delay fault"

# 8. Thread creation during process-pause: newly spawned threads of a paused PID must stay frozen
# until the pause ends (no TICK from a paused PID strictly inside its pause window).
total_pauses=0
for s in $(seq 1 8); do
    o=$RUNS/25/threads-$s
    run "$o" "$s" --fault process-pause-gap-ms=1..4 --fault process-pause-ms=10..20 -- /guest/ipc-deadline threads 4
    [ "$(class "$o")" = "ok" ] || die "threads seed $s failed"
    "$PATINA" inspect events --types process "$o" >"$o.events.jsonl" \
        || die "threads inspect events failed (seed $s)"
    pauses=$(python3 - "$o.events.jsonl" "$o/boot-1/stdout" <<'PY'
import json, sys
events_path, stdout_path = sys.argv[1], sys.argv[2]
windows = []
open_p = {}
with open(events_path) as f:
    for line in f:
        e = json.loads(line)
        if e.get("type") != "process":
            continue
        pid = e["pid"]
        t_us = e["t"] // 1000
        if e["event"] == "pause":
            open_p[pid] = t_us
        elif e["event"] == "resume" and pid in open_p:
            windows.append((pid, open_p.pop(pid), t_us))
with open(stdout_path) as f:
    for line in f:
        if not line.startswith("TICK "):
            continue
        _, pid_s, t_s = line.split()
        pid, t_us = int(pid_s), int(t_s)
        for wp, start_us, end_us in windows:
            # Strict interior check: a thread already inside write() at the pause boundary
            # finishes its current call at start_us, and resumes at end_us.
            if pid == wp and start_us + 50 < t_us < end_us:
                sys.stderr.write(f"paused pid {pid} ran at {t_us} inside [{start_us}, {end_us}]\n")
                sys.exit(1)
print(len(windows))
PY
    ) || die "paused process ran a thread during pause (seed $s)"
    total_pauses=$((total_pauses + pauses))
done
[ "$total_pauses" -gt 0 ] || die "no process pauses observed in thread regression test"

# 9. Multi-machine scoping: @main works for both ipc-delay-ms and process-pause-ms.
mcfg=$RUNS/25/multi.toml
cat >"$mcfg" <<'TOML'
[machine.peer]
run = ["/bin/true"]
TOML
run "$RUNS/25/multi-scoped" 1 --config "$mcfg" \
    --fault ipc-delay-ms=25..40@main \
    --fault process-pause-gap-ms=1..8@main \
    --fault process-pause-ms=20..40@main \
    -- /guest/ipc-deadline unix 10 200 5
[ "$(class "$RUNS/25/multi-scoped")" = "ok" ] || die "multi-machine @main scoped run failed"
minj=$(jq -r '.faults.counts["ipc-delay"].injected // 0' "$RUNS/25/multi-scoped/result.json")
mpinj=$(jq -r '.faults.counts["process-pause"].injected // 0' "$RUNS/25/multi-scoped/result.json")
[ "$minj" -gt 0 ] && [ "$mpinj" -gt 0 ] || die "multi-machine scoped counts: ipc=$minj pause=$mpinj"

echo "ipc-delay and process-pause ok (deadline race seed $found, $total_pauses thread pauses verified, tee & @main ok)"
