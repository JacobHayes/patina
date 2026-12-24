# 8. Explicit instrumentation coverage & host-dependence summary in result.json, sweep report.json
# and CLI output, plus differential `patina verify --vary zygote,aslr,env,path,cpu`.
# Expected time on the arm64 runner: ~5 s in quick.
#@ tier=quick,release budget=60 slots=1
. "$(dirname "$0")/lib/common.inc"
out=$RUNS/explicit-cov
mkdir -p "$out"

# Small C guest that maps an anonymous RWX (JIT-like) page, checks pgid/sid, and exits 0.
cat >"$out/rwx.c" <<'EOF'
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>
int main(void) {
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 1;
    munmap(p, 4096);
    printf("rwx-ok pgrp=%d sid=%d\n", (int)getpgrp(), (int)getsid(0));
    return 0;
}
EOF
cc -O2 -o "$out/rwx" "$out/rwx.c"

# 1. `patina run`: CLI surfaces host-dependence gap & suggested check; result.json has full breakdown.
"$PATINA" run --seed 1 --out "$out/run" -- "$out/rwx" >"$out/run.txt" 2>&1
grep -q '^host-dependence:.*unscanned executable mapping event' "$out/run.txt" \
    || die "run CLI missing unscanned mapping warning: $(cat "$out/run.txt")"
grep -q '^host-dependence:.*RWX executable mapping event' "$out/run.txt" \
    || die "run CLI missing RWX warning: $(cat "$out/run.txt")"
grep -q 'patina verify --vary cpu,aslr -- <program>' "$out/run.txt" \
    || die "run CLI missing suggested check: $(cat "$out/run.txt")"

jq -e '
    .instrumentation.scheduling.mode == "points"
    and .instrumentation.scheduling.planned_images >= 1
    and .instrumentation.scheduling.text_bytes > 0
    and (.instrumentation.scheduling.dark_bytes | type == "number")
    and (.instrumentation.scheduling.dark_pct | type == "number")
    and (.rewrite.images | any(.status == "planned" and (.dark_bytes | type == "number")))
    and .instrumentation.host_dependence.unscanned_exec_mappings >= 1
    and .instrumentation.host_dependence.rwx_exec_mappings >= 1
    and (.instrumentation.host_dependence.suggested_vary | index("cpu,aslr") != null)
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
    and (.instrumentation.host_dependence.suggested_vary | index("cpu,aslr") != null)
' "$out/sweep.json" >/dev/null || die "sweep instrumentation check failed: $(jq .instrumentation "$out/sweep.json")"

# 4. `patina verify --vary zygote,aslr,env,path,cpu`: differential determinism across cold vs zygote,
# ASLR, launcher env, host paths, and CPUs. Verify that zygote reuse actually happened on run 2
# (separate from aslr/env on run 1) and that cold vs zygote counters match.
"$PATINA" verify --seed 1 --runs 3 --vary zygote,aslr,env,path,cpu --out "$out/verify" --format json -- "$out/rwx" >"$out/verify.json"
grep -q '^run 0:.* cold ' "$out/verify.json" \
    || die "verify run 0 was not cold: $(cat "$out/verify.json")"
grep -q '^run 2:.* zygote ' "$out/verify.json" \
    || die "verify run 2 did not actually use zygote: $(cat "$out/verify.json")"
python3 - "$out/verify.json" "$out/verify/run-0/result.json" "$out/verify/run-2/result.json" <<'PY'
import json, os, sys
text = open(sys.argv[1]).read()
idx = text.rfind("\n{")
if idx == -1:
    idx = text.find("{")
v = json.loads(text[idx:])
assert v["outcome"] == "ok", v
expected = {"zygote", "aslr", "env", "path"}
if len(os.sched_getaffinity(0)) > 1:
    expected.add("cpu")
assert expected.issubset(set(v["varied"])), (expected, v["varied"])
ver = v["instrumentation"]["verification"]
assert ver["level"] == "verify" and ver["matched"] is True, ver
assert set(ver["varied"]) == set(v["varied"]), (ver, v)
# Cold (run-0) vs zygote (run-2) per-run RWX/unscanned counters must match.
r0 = json.load(open(sys.argv[2]))["instrumentation"]["host_dependence"]
r2 = json.load(open(sys.argv[3]))["instrumentation"]["host_dependence"]
assert r0["rwx_exec_mappings"] == r2["rwx_exec_mappings"] >= 1, (r0, r2)
assert r0["unscanned_exec_mappings"] == r2["unscanned_exec_mappings"] >= 1, (r0, r2)
PY

# 5. `patina verify --runs 1`: single run compares nothing, so varied=[] and matched=null.
"$PATINA" verify --seed 1 --runs 1 --vary cpu,aslr,zygote,path --out "$out/verify1" --format json -- "$out/rwx" >"$out/verify1.json"
python3 - "$out/verify1.json" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
idx = text.rfind("\n{")
if idx == -1:
    idx = text.find("{")
v = json.loads(text[idx:])
assert v["runs"] == 1, v
assert v["varied"] == [], v["varied"]
ver = v["instrumentation"]["verification"]
assert ver["varied"] == [] and ver["matched"] is None, ver
PY

# 6. Real stripped vs unstripped guest: stripping removes symbol/unwind roots so dark_bytes grows.
cat >"$out/strip_test.c" <<'EOF'
#include <stdio.h>
#define FN(n) __attribute__((noinline)) static int f##n(int x) { \
    volatile int a = x + (n); \
    for (int i = 0; i < 4; i++) a = (a * 31) ^ (i + (n)); \
    return a; \
}
FN(0) FN(1) FN(2) FN(3) FN(4) FN(5) FN(6) FN(7)
FN(8) FN(9) FN(10) FN(11) FN(12) FN(13) FN(14) FN(15)
static int (*const tbl[16])(int) = {
    f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15
};
int main(int argc, char **argv) {
    (void)argv;
    volatile int idx = argc & 15;
    printf("%d\n", tbl[idx](argc));
    return 0;
}
EOF
cc -O2 -fno-asynchronous-unwind-tables -fno-unwind-tables -o "$out/unstripped" "$out/strip_test.c"
cp "$out/unstripped" "$out/stripped"
strip --strip-all "$out/stripped"
"$PATINA" run --seed 1 --out "$out/run-unstripped" -- "$out/unstripped" >/dev/null
"$PATINA" run --seed 1 --out "$out/run-stripped" -- "$out/stripped" >/dev/null
python3 - "$out/run-unstripped/result.json" "$out/run-stripped/result.json" <<'PY'
import json, sys
def guest_dark(path, suffix):
    r = json.load(open(path))
    for img in r["rewrite"]["images"]:
        if img.get("path", "").endswith(suffix) and img.get("status") == "planned":
            return img["dark_bytes"]
    raise AssertionError(f"missing planned image {suffix} in {r['rewrite']['images']}")
du = guest_dark(sys.argv[1], "/unstripped")
ds = guest_dark(sys.argv[2], "/stripped")
assert ds > du, f"expected stripped dark_bytes ({ds}) > unstripped ({du})"
PY

# 7. x86_64: small guest with `cpuid` in unreached .text (below DARK_WARN_BYTES) still surfaces
# `host-dependence:` on CLI stdout and suggests `--vary cpu`.
if [ "$(uname -m)" = x86_64 ]; then
    cat >"$out/cpuid_dark.c" <<'EOF'
#include <stdio.h>
#define CPUID_FN(n) __attribute__((noinline)) static unsigned int do_cpuid_##n(unsigned int leaf) { \
    unsigned int eax = leaf, ebx = 0, ecx = 0, edx = 0; \
    __asm__ volatile("cpuid" : "+a"(eax), "=b"(ebx), "+c"(ecx), "=d"(edx)); \
    volatile unsigned int acc = eax ^ ebx ^ ecx ^ edx ^ (n); \
    for (int i = 0; i < 8; i++) acc = (acc * 33u) ^ (unsigned int)(i + (n)); \
    return acc; \
}
CPUID_FN(0)
CPUID_FN(1)
static unsigned int (*const fn_tbl[2])(unsigned int) = { do_cpuid_0, do_cpuid_1 };
int main(int argc, char **argv) {
    (void)argv;
    volatile int idx = argc & 1;
    printf("%u\n", fn_tbl[idx](0) & 0u);
    return 0;
}
EOF
    cc -O2 -no-pie -fno-asynchronous-unwind-tables -fno-unwind-tables -o "$out/cpuid_dark" "$out/cpuid_dark.c"
    strip --strip-all "$out/cpuid_dark"
    "$PATINA" run --seed 1 --out "$out/run-cpuid" -- "$out/cpuid_dark" >"$out/run-cpuid.txt" 2>&1
    grep -q '^host-dependence:.*unpatched cpuid candidate' "$out/run-cpuid.txt" \
        || die "x86_64 small dark cpuid guest missing host-dependence warning: $(cat "$out/run-cpuid.txt")"
    grep -q 'patina verify --vary cpu -- <program>' "$out/run-cpuid.txt" \
        || die "x86_64 small dark cpuid guest missing --vary cpu hint: $(cat "$out/run-cpuid.txt")"
    jq -e '
        .instrumentation.host_dependence.cpuid_unpatched >= 1
        and (.instrumentation.host_dependence.suggested_vary | index("cpu") != null)
    ' "$out/run-cpuid/result.json" >/dev/null \
        || die "x86_64 small dark cpuid result.json check failed: $(jq .instrumentation "$out/run-cpuid/result.json")"
fi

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
