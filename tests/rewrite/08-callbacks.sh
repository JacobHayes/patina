# 8. Generic callback ABI function-start recovery (Option A, issue #29):
#    A stripped non-PIE C binary built without unwind tables (`-no-pie
#    -fno-asynchronous-unwind-tables -fno-unwind-tables`, then `strip --strip-all`) has neither
#    `.symtab`, `.eh_frame`, nor relative relocations for `main` or `pthread_create`'s worker.
#    The rewriter recovers both via `.rela.plt`/`.rela.dyn` callback ABI sites (`__libc_start_main`
#    and `pthread_create`), passes the independent verifier and objdump disassembly check, runs
#    identically standalone and under `patina run`, and reports `callback_anchors >= 2`.
#@ tier=quick budget=30 slots=1.0
: "${PATINA:?}" "${PATINA_GUESTS:?}" "${RUNS:?}"
die() { echo "FAIL: $*"; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
G=$(realpath "$PATINA_GUESTS")
o=$RUNS/08-callbacks
rm -rf "${o:?}" && mkdir -p "$o"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-$o/cache}"

for g in rw-c-noeh rw-c-noeh-stripped; do
    f=$G/$g
    [ -x "$f" ] || die "missing guest $f"
    "$PATINA" __rewrite "$f" --plan "$o/$g.plan" >"$o/$g.report"
    "$PATINA" __rewrite --verify "$f" "$o/$g.plan" >"$o/$g.verify" 2>&1 \
        || die "$g: verifier rejected plan: $(head -3 "$o/$g.verify")"
    "$PATINA" __rewrite --sites "$o/$g.plan" >"$o/$g.sites"
    objdump -d -w "$f" | python3 -I "$HERE/lib/objdump_sites.py" "$o/$g.sites" >"$o/$g.check"
    grep -q ' disagree=0$' "$o/$g.check" \
        || die "$g: patched instructions objdump decodes otherwise: $(head -3 "$o/$g.check")"
done

"$G/rw-c-noeh" >"$o/noeh.want"
"$PATINA" __rewrite --standalone "$G/rw-c-noeh-stripped" "$o/noeh.rw" >/dev/null
"$o/noeh.rw" >"$o/noeh.rw.got" || die "rw-c-noeh-stripped standalone failed: exit $?"
cmp -s "$o/noeh.want" "$o/noeh.rw.got" || die "rw-c-noeh-stripped standalone output differs"

"$PATINA" run --seed 1 --out "$o/run-c-noeh" -- "$G/rw-c-noeh-stripped" >"$o/run-c-noeh.txt" 2>&1 \
    || die "rw-c-noeh-stripped patina run failed: $(tail -5 "$o/run-c-noeh.txt")"
cmp -s "$o/noeh.want" "$o/run-c-noeh/boot-1/stdout" \
    || die "rw-c-noeh-stripped patina run stdout differs from native"

python3 -I - "$o/run-c-noeh/result.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["outcome"] == "ok", f"outcome={r['outcome']}"
imgs = [i for i in r["rewrite"]["images"] if i["path"].endswith("/rw-c-noeh-stripped")]
assert len(imgs) == 1, f"expected 1 image entry, got {imgs}"
img = imgs[0]
assert img["status"] == "planned", img
assert img.get("callback_anchors", 0) >= 2, f"expected >=2 callback_anchors (main + worker), got {img}"
assert img["patches"] >= 10, f"expected >=10 patches in stripped no-eh C binary, got {img}"
print(f"rw-c-noeh-stripped: dark_pct={img['dark_pct']} patches={img['patches']} callback_anchors={img['callback_anchors']}")
PY
