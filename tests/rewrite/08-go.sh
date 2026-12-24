# 8. Stripped Go ELF (.gopclntab function-start recovery, #29): covers stripped
# CGO_ENABLED=0 and CGO_ENABLED=1 executables, Go 1.26-style zeroed pcHeader.textStart
# (bounded slice-header resolution), explicit diagnostics on unresolvable .gopclntab,
# x86_64 startup CPUID patching, and cross-CPU replay.
#@ tier=quick budget=45 slots=2
: "${PATINA:?}" "${PATINA_GUESTS:?}" "${RUNS:?}"
die() { echo "FAIL: $*"; exit 1; }
o=$RUNS/08-go
mkdir -p "$o"

nocgo=$PATINA_GUESTS/rw-go-stripped
cgo=$PATINA_GUESTS/rw-go-cgo-stripped
cgo_sym=$PATINA_GUESTS/rw-go-cgo

# 1. On x86_64, verify every startup CPUID in runtime.rt0_go.abi0 is patched in the stripped cgo plan.
if [ "$(uname -m)" = x86_64 ]; then
    objdump -d --disassemble=runtime.rt0_go.abi0 "$cgo_sym" |
        awk '/[[:space:]]cpuid$/ {sub(/:$/, "", $1); print "0x" $1}' >"$o/cpuid"
    [ -s "$o/cpuid" ] || die "no startup CPUID in unstripped guest"
    "$PATINA" __rewrite "$cgo" --plan "$o/cgo.plan" >"$o/cgo.report"
    "$PATINA" __rewrite --sites "$o/cgo.plan" >"$o/cgo.sites"
    while read -r pc; do
        printf -v site 'site\t%s\t2' "$pc"
        grep -Fxq "$site" "$o/cgo.sites" || die "unpatched startup CPUID at $pc"
    done <"$o/cpuid"
fi

# 2. Stripped CGO_ENABLED=0: recovers Go anchors, dark_pct near 0%, no warnings.
"$nocgo" >"$o/nocgo.want"
"$PATINA" run --config /dev/null --seed 1 --out "$o/nocgo-run" -- "$nocgo" >"$o/nocgo.log" 2>&1 \
    || die "nocgo run failed: $(head -5 "$o/nocgo.log")"
jq -e '
    .outcome == "ok" and
    any(.rewrite.images[];
        (.path | endswith("/rw-go-stripped")) and
        .go_anchors > 0 and
        .dark_pct < 5.0 and
        .cpuid_unpatched == 0 and
        (has("go_pclntab_warning") | not))
' "$o/nocgo-run/result.json" >/dev/null || die "nocgo result.json check failed: $(jq '.rewrite.images' "$o/nocgo-run/result.json")"
cmp "$o/nocgo.want" "$o/nocgo-run/boot-1/stdout"

# 3. Stripped CGO_ENABLED=1: cross-CPU replay, dark_pct near 0%, cpuid_unpatched == 0, no warnings.
"$cgo" >"$o/cgo.want"
"$PATINA" verify --vary cpu --runs 3 --out "$o/cgo-verify" -- "$cgo" >"$o/cgo-verify.log" 2>&1 \
    || die "cgo verify failed: $(head -5 "$o/cgo-verify.log")"
r=$o/cgo-verify/run-0
jq -e '
    .outcome == "ok" and
    any(.rewrite.images[];
        (.path | endswith("/rw-go-cgo-stripped")) and
        .go_anchors > 0 and
        .dark_pct < 5.0 and
        .cpuid_unpatched == 0 and
        (has("go_pclntab_warning") | not))
' "$r/result.json" >/dev/null || die "cgo result.json check failed: $(jq '.rewrite.images' "$r/result.json")"
cmp "$o/cgo.want" "$r/boot-1/stdout"

# 4. Simulated Go 1.26 (pcHeader.textStart == 0): verify bounded slice-header resolution
# recovers the same Go anchors without hardcoded moduledata offsets.
python3 - "$cgo" "$o/rw-go-cgo-zero-textstart" "$o/rw-go-cgo-bad-pcln" <<'PY'
import os, shutil, subprocess, sys

src, zero_dst, bad_dst = sys.argv[1], sys.argv[2], sys.argv[3]
res = subprocess.check_output(["readelf", "-WS", src], text=True)
pcln_off = None
for line in res.splitlines():
    parts = line.split()
    for i, p in enumerate(parts):
        if p == ".gopclntab":
            pcln_off = int(parts[i + 3], 16)
assert pcln_off is not None, ".gopclntab section not found"

# Variant A: zero pcHeader.textStart (offset +24, 8 bytes) to exercise Go 1.26+ path.
shutil.copyfile(src, zero_dst)
with open(zero_dst, "r+b") as f:
    f.seek(pcln_off + 24)
    f.write(b"\x00" * 8)
os.chmod(zero_dst, 0o755)

# Variant B: keep valid 0xfffffff1 magic but corrupt nfunc so parsing emits go_pclntab_warning.
shutil.copyfile(src, bad_dst)
with open(bad_dst, "r+b") as f:
    f.seek(pcln_off + 8)
    f.write(b"\xff" * 8)
os.chmod(bad_dst, 0o755)
PY

"$PATINA" run --config /dev/null --seed 1 --out "$o/go126-run" -- "$o/rw-go-cgo-zero-textstart" >"$o/go126.log" 2>&1 \
    || die "go126-sim run failed: $(head -5 "$o/go126.log")"
jq -e '
    .outcome == "ok" and
    any(.rewrite.images[];
        (.path | endswith("/rw-go-cgo-zero-textstart")) and
        .go_anchors > 0 and
        .dark_pct < 5.0 and
        .cpuid_unpatched == 0 and
        (has("go_pclntab_warning") | not))
' "$o/go126-run/result.json" >/dev/null || die "go126-sim result.json check failed: $(jq '.rewrite.images' "$o/go126-run/result.json")"

# 5. Never fail silently: corrupted .gopclntab with valid Go magic emits go_pclntab_warning.
"$PATINA" __rewrite "$o/rw-go-cgo-bad-pcln" >"$o/bad.report" 2>&1 \
    || die "bad-pcln __rewrite failed: $(head -5 "$o/bad.report")"
grep -q '^warning	go \.gopclntab:' "$o/bad.report" || die "expected warning in __rewrite report: $(cat "$o/bad.report")"
"$PATINA" run --config /dev/null --seed 1 --out "$o/bad-run" -- "$o/rw-go-cgo-bad-pcln" >"$o/bad.log" 2>&1 || true
jq -e '
    any(.rewrite.images[];
        (.path | endswith("/rw-go-cgo-bad-pcln")) and
        (.go_pclntab_warning | type == "string") and
        (.go_pclntab_warning | startswith("go .gopclntab:")))
' "$o/bad-run/result.json" >/dev/null || die "expected go_pclntab_warning in result.json: $(jq '.rewrite.images' "$o/bad-run/result.json")"
