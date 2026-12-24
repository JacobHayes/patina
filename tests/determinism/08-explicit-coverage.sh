# 8. Explicit instrumentation coverage & host-dependence summary in result.json, sweep report.json
# and CLI output, plus differential `patina verify --vary zygote,aslr,env,path,cpu`.
# Expected time on the arm64 runner: ~5 s in quick.
#@ tier=quick,release budget=60 slots=1
. "$(dirname "$0")/lib/common.inc"
out=$RUNS/explicit-cov
mkdir -p "$out"

# Small C guest that maps an anonymous RWX (JIT-like) page and exits 0.
cat >"$out/rwx.c" <<'EOF'
#include <stdio.h>
#include <sys/mman.h>
int main(void) {
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    munmap(p, 4096);
    puts("rwx-ok");
    return 0;
}
EOF
cc -O2 -o "$out/rwx" "$out/rwx.c"

# 1. `patina run`: CLI surfaces host-dependence gap & suggested check; result.json has full breakdown.
"$PATINA" run --seed 1 --out "$out/run" -- "$out/rwx" >"$out/run.txt" 2>&1
grep -q '^host-dependence:.*unscanned executable mapping' "$out/run.txt" \
    || die "run CLI missing unscanned mapping warning: $(cat "$out/run.txt")"
grep -q '^host-dependence:.*RWX executable mapping' "$out/run.txt" \
    || die "run CLI missing RWX warning: $(cat "$out/run.txt")"
grep -q 'patina verify --vary cpu,aslr' "$out/run.txt" \
    || die "run CLI missing suggested check: $(cat "$out/run.txt")"

jq -e '
    .instrumentation.scheduling.mode == "points"
    and .instrumentation.scheduling.planned_images >= 1
    and .instrumentation.scheduling.text_bytes > 0
    and (.instrumentation.scheduling.dark_bytes | type == "number")
    and (.instrumentation.scheduling.dark_pct | type == "number")
    and (.rewrite.images | any(.status == "planned" and (.dark_bytes | type == "number")))
    and .instrumentation.host_dependence.tsc_trapped == true
    and .instrumentation.host_dependence.unscanned_exec_mappings >= 1
    and .instrumentation.host_dependence.rwx_exec_mappings >= 1
    and .instrumentation.host_dependence.host_ro_opens >= 1
    and (.instrumentation.host_dependence.suggested_checks | index("patina verify --vary cpu,aslr") != null)
    and .instrumentation.verification.level == "run"
' "$out/run/result.json" >/dev/null || die "run result.json instrumentation check failed: $(jq .instrumentation "$out/run/result.json")"

# 2. `patina replay`: verification level updates to "replay" with matched == true.
"$PATINA" replay --out "$out/replay" "$out/run" >"$out/replay.txt" 2>&1
grep -q '^identical:' "$out/replay.txt" || die "replay did not match: $(cat "$out/replay.txt")"
jq -e '
    .instrumentation.verification.level == "replay"
    and .instrumentation.verification.matched == true
' "$out/replay/result.json" >/dev/null || die "replay verification metadata missing"

# 3. `patina sweep`: aggregates instrumentation gaps across seeds (even 1 seed surfaces).
"$PATINA" sweep --seeds 1..2 -j 1 --out "$out/sweep" --format json -- "$out/rwx" >"$out/sweep.json"
jq -e '
    .instrumentation.host_dependence.runs_with_unscanned_exec == 2
    and .instrumentation.host_dependence.runs_with_rwx_exec == 2
    and .instrumentation.host_dependence.max_rwx_exec >= 1
    and (.instrumentation.host_dependence.suggested_checks | index("patina verify --vary cpu,aslr") != null)
' "$out/sweep.json" >/dev/null || die "sweep instrumentation check failed: $(jq .instrumentation "$out/sweep.json")"

# 4. `patina verify --vary zygote,aslr,env,path,cpu`: differential determinism across cold vs zygote,
# ASLR, launcher env, host paths, and CPUs.
"$PATINA" verify --seed 1 --runs 3 --vary zygote,aslr,env,path,cpu --out "$out/verify" --format json -- "$out/rwx" >"$out/verify.json"
# stdout has per-run progress lines before the JSON block; extract the final JSON object.
python3 - "$out/verify.json" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
idx = text.rfind("\n{")
if idx == -1:
    idx = text.find("{")
v = json.loads(text[idx:])
assert v["outcome"] == "ok", v
assert set(["zygote", "aslr", "env", "path", "cpu"]).issubset(set(v["varied"])), v["varied"]
ver = v["instrumentation"]["verification"]
assert ver["level"] == "verify" and ver["matched"] is True, ver
PY

if [ "${CHECK_TIER:-}" != quick ]; then
    . "$determinism/lib/workloads.inc"
    for w in W1 W4 W6; do
        wl "$w"
        rm -rf "${out:?}/v-$w"
        # shellcheck disable=SC2086
        PATINA_TEST_PARALLEL=1 timeout 300 "$PATINA" verify --seed 1 --runs 3 --vary zygote,aslr,env,path,cpu \
            --out "$out/v-$w" --mount "$GDIR":/guest:copy $EXTRA -- $CMD >"$out/v-$w.txt" 2>&1 \
            || grep -q '^identical: ' "$out/v-$w.txt" \
            || die "$w verify --vary zygote,aslr,env,path,cpu failed: $(tail -5 "$out/v-$w.txt")"
        rm -rf "${out:?}/v-$w"
    done
fi

echo "explicit coverage & verify --vary zygote,aslr,env,path,cpu: ok"
