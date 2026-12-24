# Spin-waits in rebuilt code need neither `pause` nor a spin probe (stall-ms=1000):
#  a. `spinpoints count` (a wait that counts its iterations: no fixed point, so stock it ends
#     compute-stall) ends ok on seeds 1-3 with no spin found;
#  b. the spin table's own spin lock waiting without a spin hint (`spinwait own-spin-nohint`)
#     ends ok on seeds 1-3 with pause points and spin probes off;
#  c. both, with switches off (compute-gap=0), still end ok on seed 1 with no spin found: the
#     cell runs out every 2^22 events and yields;
#  d. a long productive instrumented loop (both load-time points and rebuilt hooks) aborts
#     spin probes as soon as the compute cell moves (low spin_steps, identical digest to
#     probes-off);
#  e. a dark spin starting after a long productive instrumented loop is still detected promptly
#     (cell-aborted probes do not 4x-backoff past stall-ms);
#  f. a lone dark spin still advances virtual time to time-limit rather than hanging until
#     wall-clock --timeout;
#  g. an instrumented loop calling a long uninstrumented inner loop (long-body) backs off 4x
#     instead of re-probing every 20 ms, staying fast and bounded in spin_steps.
#@ tier=quick budget=30 slots=1.5
. "$(dirname "$0")/lib.inc"
o=$RUNS/02-spin
mkdir -p "$o"
# Test inputs (AGENTS.md): stall-ms 1000; the locks also without pause points and spin probes.
export PATINA_TEST_STALL_MS=1000
# --timeout: a run that cannot end by itself ends here, not at the script's budget.
for s in 1 2 3; do
    prun "$o/count-$s" "$s" --timeout 10 -- /guest/compute/spinpoints count &
    PATINA_TEST_PAUSE_POINTS=0 PATINA_TEST_SPIN_PROBES=0 prun "$o/lock-$s" "$s" --timeout 10 -- /guest/compute/spinwait own-spin-nohint &
done
prun "$o/count-0" 1 --timeout 10 --fault compute-gap=0 -- /guest/compute/spinpoints count &
PATINA_TEST_PAUSE_POINTS=0 PATINA_TEST_SPIN_PROBES=0 prun "$o/lock-0" 1 --timeout 10 --fault compute-gap=0 -- /guest/compute/spinwait own-spin-nohint &
prun "$o/prod-lt" 1 --timeout 10 --fault compute-gap=0 -- /guest/spinpoints prod-loop 1500000 &
PATINA_TEST_SPIN_PROBES=0 prun "$o/prod-lt-off" 1 --timeout 10 --fault compute-gap=0 -- /guest/spinpoints prod-loop 1500000 &
prun "$o/prod-rb" 1 --timeout 10 --fault compute-gap=0 -- /guest/compute/spinpoints prod-loop 1500000 &
prun "$o/dark-after" 1 --timeout 10 --fault compute-gap=0 -- /guest/spinpoints dark-after-prod 2500000 &
prun "$o/lone-dark" 1 --config "$("$PATINA_CFG" time-limit=1)" --timeout 10 -- /guest/spinpoints lone-dark &
PATINA_TEST_STALL_MS=3000 prun "$o/long-body" 1 --timeout 15 --fault compute-gap=0 -- /guest/spinpoints long-body 12000 130000 thread &
wait
for s in 1 2 3; do
    [ "$(field "$o/count-$s/result.json" outcome)" = ok ] || die "a. spinpoints count seed $s: $(res "$o/count-$s")"
    [ "$(field "$o/count-$s/result.json" counters.sched.spin_found)" = 0 ] || die "a. seed $s needed a spin probe"
    [ "$(field "$o/lock-$s/result.json" outcome)" = ok ] || die "b. spinwait own-spin-nohint seed $s: $(res "$o/lock-$s")"
done
echo "a. counting spin-wait: ok on seeds 1-3, no spin probe found one; compute switches on seed 1: $(field "$o/count-1/result.json" compute.switches)"
echo "b. spin lock without pause, pause points and probes off: ok on seeds 1-3; compute switches on seed 1: $(field "$o/lock-1/result.json" compute.switches)"
for r in count-0 lock-0; do
    [ "$(field "$o/$r/result.json" outcome)" = ok ] || die "c. $r at compute-gap=0: $(res "$o/$r")"
    [ "$(field "$o/$r/result.json" counters.sched.spin_found)" = 0 ] || die "c. $r at compute-gap=0 needed a spin probe"
done
echo "c. compute-gap=0: both ok, no spin probe found one; yields: $(field "$o/count-0/result.json" compute.switches) and $(field "$o/lock-0/result.json" compute.switches)"

for r in prod-lt prod-lt-off prod-rb; do
    [ "$(field "$o/$r/result.json" outcome)" = ok ] || die "d. $r: $(res "$o/$r")"
done
lhs=$(field "$o/prod-lt/result.json" digest)
rhs=$(field "$o/prod-lt-off/result.json" digest)
[ "$lhs" = "$rhs" ] || die "d. prod-lt digest differed from probes-off"
for r in prod-lt prod-rb; do
    steps=$(field "$o/$r/result.json" counters.sched.spin_steps)
    [ "$steps" -lt 10000 ] || die "d. $r burned $steps spin_steps (expected < 10000 with CELL abort)"
done
echo "d. productive instrumented loop: ok, same digest; spin_steps load-time=$(field "$o/prod-lt/result.json" counters.sched.spin_steps) (probes $(field "$o/prod-lt/result.json" counters.sched.spin_probes)), rebuilt=$(field "$o/prod-rb/result.json" counters.sched.spin_steps) (probes $(field "$o/prod-rb/result.json" counters.sched.spin_probes))"

[ "$(field "$o/dark-after/result.json" outcome)" = ok ] || die "e. dark-after-prod: $(res "$o/dark-after")"
[ "$(field "$o/dark-after/result.json" counters.sched.spin_found)" -ge 1 ] || die "e. dark-after-prod: no spin found"
da_steps=$(field "$o/dark-after/result.json" counters.sched.spin_steps)
[ "$da_steps" -lt 10000 ] || die "e. dark-after-prod burned $da_steps spin_steps"
echo "e. dark spin after productive loop: ok, found=$(field "$o/dark-after/result.json" counters.sched.spin_found), steps=$da_steps, wall=$(field "$o/dark-after/result.json" wall_ms) ms"

[ "$(field "$o/lone-dark/result.json" outcome)/$(field "$o/lone-dark/result.json" stop)" = liveness/time-limit ] ||
    die "f. lone-dark: $(res "$o/lone-dark")"
[ "$(field "$o/lone-dark/result.json" counters.sched.spin_found)" -ge 1 ] || die "f. lone-dark: no spin found"
echo "f. lone dark spin: liveness/time-limit, found=$(field "$o/lone-dark/result.json" counters.sched.spin_found), wall=$(field "$o/lone-dark/result.json" wall_ms) ms"

[ "$(field "$o/long-body/result.json" outcome)" = ok ] || die "g. long-body: $(res "$o/long-body")"
lb_steps=$(field "$o/long-body/result.json" counters.sched.spin_steps)
[ "$lb_steps" -lt 150000 ] || die "g. long-body burned $lb_steps spin_steps (expected < 150000 with 4x backoff)"
echo "g. long-body instrumented+dark loop: ok, probes=$(field "$o/long-body/result.json" counters.sched.spin_probes), steps=$lb_steps, wall=$(field "$o/long-body/result.json" wall_ms) ms"
