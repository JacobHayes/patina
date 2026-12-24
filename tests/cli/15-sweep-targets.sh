# 15. Per-target / per-suite rule scoping ([sweep.<target>], --target / --suite, --rules):
#     multi-binary repos enforce 100% reachability for each target's own rule subset without
#     globally suppressing assertions exercised by another binary.
#@ tier=quick budget=15
. "$(dirname "$0")/lib.inc"
root=$(cd "$(dirname "$0")/../.." && pwd)
d=$RUNS/targets
mkdir -p "$d"

cat >"$d/patina.toml" <<'EOF'
[sweep]
allow-unmet = ["lib-*"]

[sweep.service]
rules = ["service-*", "shared-*"]

[sweep.sandbox]
allow-unmet = ["service-*"]
EOF

# Helper script simulating a shared ruleset across two binaries (`service` and `sandbox`) plus a
# regressed `service-broken` binary that drops `service-sync`.
cat >"$d/sim.py" <<'PY'
import sys
sys.path.insert(0, "/sdk")
import patina

mode = sys.argv[1]
patina.Sometimes("lib-rare").check(False)
patina.Sometimes("shared-codec").check(True)
patina.Sometimes("service-sync").check(mode == "service")
patina.Sometimes("sandbox-seccomp").check(mode == "sandbox")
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
assert r["out_of_scope_unmet"] == ["sandbox-seccomp", "lib-rare"] or set(r["out_of_scope_unmet"]) == {"sandbox-seccomp", "lib-rare"}, r
PY

# 2. `sandbox` target via `--suite` alias: uses per-target allow-unmet merged with global [sweep].
st=0
timeout 60 "$PATINA" sweep --config "$d/patina.toml" --suite sandbox --seeds 1..2 -j 2 \
    --mount "$root/sdk/python:/sdk" --mount "$d:/app" --out "$d/out-sandbox" \
    -- /usr/bin/python3 -I /app/sim.py sandbox >"$d/sandbox.txt" 2>&1 || st=$?
[ "$st" = 0 ] || die "sandbox sweep: exit $st: $(tail -5 "$d/sandbox.txt")"
[ "$(field "$d/out-sandbox/report.json" target)" = "sandbox" ] || die "sandbox target missing in report.json"

# 3. Regression in `service` (`service-sync` unmet): caught as vacuous (exit 2)!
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

# 4. `patina inspect summary` without --target inherits recorded scope from sweep.json.
st=0
"$PATINA" inspect summary --format json "$d/out-service" >"$d/sum-inherited.json" 2>&1 || st=$?
[ "$st" = 0 ] || die "inspect summary inherited scope: exit $st"
[ "$(field "$d/sum-inherited.json" target)" = "service" ] || die "inherited target missing"

# 5. `patina inspect summary` with another target catches sandbox-seccomp unmet in service runs.
st=0
"$PATINA" inspect summary --config "$d/patina.toml" --target sandbox --format json "$d/out-service" >"$d/sum-cross.json" 2>&1 || st=$?
[ "$st" = "$(exit_of vacuous)" ] || die "cross-target summary: expected vacuous, got exit $st"
python3 -I - "$d/sum-cross.json" <<'PY' || die "cross-target summary mismatch"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["sdk"]["sometimes_never_held"] == ["sandbox-seccomp"], r["sdk"]
PY

# 6. CLI `--rules` directly on `inspect summary` without patina.toml.
st=0
"$PATINA" inspect summary --rules 'shared-*' --format json "$d/out-broken" >"$d/sum-cli-rules.json" 2>&1 || st=$?
[ "$st" = 0 ] || die "inspect summary --rules 'shared-*': exit $st"

# 7. Unknown target errors clearly and names available targets.
st=0
"$PATINA" sweep --config "$d/patina.toml" --target bogus --seeds 1 -- /bin/true >"$d/bad-target.txt" 2>&1 || st=$?
[ "$st" = "$(exit_of error)" ] || die "unknown target: expected error, got exit $st"
grep -q 'service' "$d/bad-target.txt" || die "unknown target did not list available targets: $(cat "$d/bad-target.txt")"

echo "sweep targets: service ok, sandbox (--suite) ok, broken service caught, summary inherited & overridden ok"
