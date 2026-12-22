# 8. Stripped Go ELF: the plan still covers startup (#29), the guest prints
# its native output, and the same seed repeats across host CPUs.
#@ tier=area budget=30 slots=2
: "${PATINA:?}" "${PATINA_GUESTS:?}" "${RUNS:?}"
die() { echo "FAIL: $*"; exit 1; }
o=$RUNS/08-go
mkdir -p "$o"
f=$PATINA_GUESTS/rw-go-stripped
if [ "$(uname -m)" = x86_64 ]; then
    # Detect a missed CPUID even on a one-CPU runner or when no preemption
    # samples the register holding the APIC id.
    objdump -d --disassemble=runtime.rt0_go.abi0 "$PATINA_GUESTS/rw-go-external" |
        awk '/[[:space:]]cpuid$/ {sub(/:$/, "", $1); print "0x" $1}' >"$o/cpuid"
    [ -s "$o/cpuid" ] || die "no startup CPUID in unstripped guest"
    "$PATINA" __rewrite "$f" --plan "$o/plan" >"$o/report"
    "$PATINA" __rewrite --sites "$o/plan" >"$o/sites"
    while read -r pc; do
        printf -v site 'site\t%s\t2' "$pc"
        grep -Fxq "$site" "$o/sites" || die "unpatched startup CPUID at $pc"
    done <"$o/cpuid"
fi
"$f" >"$o/want"
"$PATINA" verify --vary cpu --runs 3 --out "$o/run" -- "$f" >"$o/verify" 2>&1 || die "$(head -5 "$o/verify")"
r=$o/run/run-0
jq -e '.outcome == "ok" and any(.rewrite.images[]; (.path | endswith("/rw-go-stripped")) and .go_anchors > 0)' \
    "$r/result.json" >/dev/null || die "missing Go starts or unsuccessful guest"
cmp "$o/want" "$r/boot-1/stdout"
