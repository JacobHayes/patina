# 15. Per-target / per-suite rule scoping ([sweep.<target>], --target, --require):
#     multi-binary repos enforce 100% reachability for each target's own rule subset without
#     globally suppressing assertions exercised by another binary.
#@ tier=quick budget=20
. "$(dirname "$0")/lib.inc"
root=$(cd "$(dirname "$0")/../.." && pwd)
d=$RUNS/targets
mkdir -p "$d"

cat >"$d/known.txt" <<'EOF'
known-exit failure exit: exit 7
EOF

cat >"$d/patina.toml" <<'EOF'
[sweep]
allow-unmet = ["lib-*"]

[sweep.service]
require = ["service-*", "shared-*"]

[sweep.sandbox]
allow-unmet = ["service-*"]

[sweep.known-fail]
require = ["shared-*"]
known = "known.txt"
EOF

# Helper script simulating a shared ruleset across two binaries (`service` and `sandbox`), a
# regressed `broken` binary that drops `service-sync`, and a `fail` binary with a known exit.
cat >"$d/sim.py" <<'PY'
import sys
sys.path.insert(0, "/sdk")
import patina

mode = sys.argv[1]
patina.Sometimes("lib-rare").check(False)
patina.Sometimes("shared-codec").check(True)
patina.Sometimes("service-sync").check(mode == "service")
patina.Sometimes("sandbox-seccomp").check(mode == "sandbox")
if mode == "fail":
    sys.exit(int(sys.argv[2]) if len(sys.argv) > 2 else 7)
PY

# 1. `service` target: passes with 100% reachability for service-* and shared-* while
#    sandbox-seccomp is out of scope and lib-rare is allowed globally.
st=0
timeout 60 "$PATINA" sweep --config "$d/patina.toml" --target service --seeds 1..2 -j 2 \
    --mount "$root/sdk/python:/sdk" --mount "$d:/app" --out "$d/out-service" \
    -- /usr/bin/python3 -I /app/sim.py service >"$d/service.txt" 2>&1 || st=$?
[ "$st" = 0 ] || die "service sweep: exit $st: $(tail -5 "$d/service.txt")"
[ "$(field "$d/out-service/report.json" target)" = "service" ] || die "service target missing in report.json"
python3 -I - "$d/out-service/report.json" <<'PY' || die "service report.json mismatch"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["vacuous"] is False, r
assert r["sdk"]["sometimes_never_held"] == [], r["sdk"]
assert set(r["out_of_scope_unmet"]) == {"sandbox-seccomp", "lib-rare"}, r
PY

# 2. `sandbox` target: uses per-target allow-unmet merged with global [sweep].
st=0
timeout 60 "$PATINA" sweep --config "$d/patina.toml" --target sandbox --seeds 1..2 -j 2 \
    --mount "$root/sdk/python:/sdk" --mount "$d:/app" --out "$d/out-sandbox" \
    -- /usr/bin/python3 -I /app/sim.py sandbox >"$d/sandbox.txt" 2>&1 || st=$?
[ "$st" = 0 ] || die "sandbox sweep: exit $st: $(tail -5 "$d/sandbox.txt")"
[ "$(field "$d/out-sandbox/report.json" target)" = "sandbox" ] || die "sandbox target missing in report.json"

# 3. Regression in `service` (`service-sync` unmet): caught as vacuous (exit 2).
st=0
timeout 60 "$PATINA" sweep --config "$d/patina.toml" --target service --seeds 1..2 -j 2 \
    --mount "$root/sdk/python:/sdk" --mount "$d:/app" --out "$d/out-broken" \
    -- /usr/bin/python3 -I /app/sim.py broken >"$d/broken.txt" 2>&1 || st=$?
[ "$st" = "$(exit_of vacuous)" ] || die "broken service sweep: expected vacuous, got exit $st"
python3 -I - "$d/out-broken/report.json" <<'PY' || die "broken service report.json mismatch"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["vacuous"] is True, r
assert r["sdk"]["sometimes_never_held"] == ["service-sync"], r["sdk"]
PY

# 4. Unmatched `--require` pattern (typo) MUST fail as vacuous, even alongside a met pattern.
st=0
"$PATINA" inspect summary --require 'shared-*' --require 'servce-*' --format json "$d/out-broken" >"$d/sum-typo.json" 2>&1 || st=$?
[ "$st" = "$(exit_of vacuous)" ] || die "unmatched --require: expected vacuous, got exit $st"
python3 -I - "$d/sum-typo.json" <<'PY' || die "unmatched --require report mismatch"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["vacuous"] is True, r
assert r["require_unmatched"] == ["servce-*"], r
PY

# 5. Scope inheritance via owning sweep.json: single dir, seed-1 subdir, and two dirs of one target.
cp -a "$d/out-service" "$d/out-service-copy"
for args in "$d/out-service" "$d/out-service/seed-1"; do
    st=0
    "$PATINA" inspect summary --format json "$args" >"$d/sum-inh.json" 2>&1 || st=$?
    [ "$st" = 0 ] || die "inspect summary inherited ($args): exit $st"
    [ "$(field "$d/sum-inh.json" target)" = "service" ] || die "inherited target missing ($args)"
done
st=0
"$PATINA" inspect summary --format json "$d/out-service" "$d/out-service-copy" >"$d/sum-two.json" 2>&1 || st=$?
[ "$st" = 0 ] || die "inspect summary two dirs of same target: exit $st"

# 6. Two dirs with differing recorded scopes error and ask for --target.
st=0
"$PATINA" inspect summary "$d/out-service" "$d/out-sandbox" >"$d/sum-diff.txt" 2>&1 || st=$?
[ "$st" = "$(exit_of error)" ] || die "differing scopes: expected error, got exit $st"
grep -q -- '--target' "$d/sum-diff.txt" || die "differing scopes did not mention --target: $(cat "$d/sum-diff.txt")"

# 7. CLI `--allow-unmet` passed to `patina sweep` is recorded in sweep.json and inherited by summary.
st=0
timeout 60 "$PATINA" sweep --seeds 1..2 -j 2 --allow-unmet 'lib-*' --allow-unmet 'sandbox-*' \
    --mount "$root/sdk/python:/sdk" --mount "$d:/app" --out "$d/out-cli-allow" \
    -- /usr/bin/python3 -I /app/sim.py service >"$d/cli-allow.txt" 2>&1 || st=$?
[ "$st" = 0 ] || die "sweep with CLI --allow-unmet: exit $st"
st=0
"$PATINA" inspect summary --format json "$d/out-cli-allow" >"$d/sum-cli-allow.json" 2>&1 || st=$?
[ "$st" = 0 ] || die "inspect summary inheriting CLI --allow-unmet: exit $st"

# 8. Target `known` file is recorded as an absolute path in sweep.json and inherited by summary.
st=0
timeout 60 "$PATINA" sweep --config "$d/patina.toml" --target known-fail --seeds 1..2 -j 2 \
    --mount "$root/sdk/python:/sdk" --mount "$d:/app" --out "$d/out-known" \
    -- /usr/bin/python3 -I /app/sim.py fail 7 >"$d/known-sweep.txt" 2>&1 || st=$?
[ "$st" = 0 ] || die "sweep with target known: exit $st: $(tail -5 "$d/known-sweep.txt")"
st=0
(cd / && "$PATINA" inspect summary --format json "$d/out-known") >"$d/sum-known.json" 2>&1 || st=$?
[ "$st" = 0 ] || die "inspect summary inheriting target known: exit $st"

# 8b. Printed `(a group in full: ...)` hint from sweep and inspect summary works from `/` without
#     dropping inherited scope (no spurious `--target` in the hint).
for code in 11 12 13 14 15 16; do
    echo "/usr/bin/python3 -I /app/sim.py fail $code"
done >"$d/cases.txt"
st=0
timeout 60 "$PATINA" sweep --config "$d/patina.toml" --target sandbox --allow-unmet 'sandbox-*' \
    --seeds 1 -j 2 --cases "$d/cases.txt" --mount "$root/sdk/python:/sdk" --mount "$d:/app" \
    --out "$d/out-groups" >"$d/groups-sweep.txt" 2>&1 || st=$?
[ "$st" = "$(exit_of failure)" ] || die "groups sweep: expected failure, got exit $st"
st=0
(cd / && "$PATINA" inspect summary "$d/out-groups") >"$d/sum-groups.txt" 2>&1 || st=$?
[ "$st" = "$(exit_of failure)" ] || die "groups summary from /: expected failure, got exit $st"
for f in "$d/groups-sweep.txt" "$d/sum-groups.txt"; do
    hint=$(sed -n 's/^(a group in full: \(.*\))$/\1/p' "$f" | head -1)
    [ -n "$hint" ] || die "no group hint in $f: $(cat "$f")"
    case "$hint" in *--target*) die "hint in $f should not include --target: $hint" ;; esac
    cmd=${hint#patina }
    cmd=$(printf '%s' "$cmd" | sed 's/--group N/--group 1/')
    st=0
    (cd / && eval "\"\$PATINA\" $cmd") >"$d/sum-group1.txt" 2>&1 || st=$?
    [ "$st" = "$(exit_of failure)" ] || die "printed --group hint from $f failed from /: exit $st: $(cat "$d/sum-group1.txt")"
done

# 9. Cross-target `inspect summary` overrides scope and catches sandbox-seccomp unmet.
st=0
"$PATINA" inspect summary --config "$d/patina.toml" --target sandbox --format json "$d/out-service" >"$d/sum-cross.json" 2>&1 || st=$?
[ "$st" = "$(exit_of vacuous)" ] || die "cross-target summary: expected vacuous, got exit $st"
python3 -I - "$d/sum-cross.json" <<'PY' || die "cross-target summary mismatch"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["sdk"]["sometimes_never_held"] == ["sandbox-seccomp"], r["sdk"]
PY

# 10. CLI `--require` directly on `inspect summary` without patina.toml.
st=0
"$PATINA" inspect summary --require 'shared-*' --format json "$d/out-broken" >"$d/sum-cli-req.json" 2>&1 || st=$?
[ "$st" = 0 ] || die "inspect summary --require 'shared-*': exit $st"

# 11. Unknown target errors clearly and names available targets.
st=0
"$PATINA" sweep --config "$d/patina.toml" --target bogus --seeds 1 -- /bin/true >"$d/bad-target.txt" 2>&1 || st=$?
[ "$st" = "$(exit_of error)" ] || die "unknown target: expected error, got exit $st"
grep -q 'service' "$d/bad-target.txt" || die "unknown target did not list available targets: $(cat "$d/bad-target.txt")"

echo "sweep targets: require/allow-unmet/known scoping, unmatched-require vacuous, and sweep.json inheritance ok"
