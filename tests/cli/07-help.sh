# 7. Every flag `patina --help --format json` lists for a command parses for that command (the
#    help and the parser read one table); a flag the table does not list for it is refused.
#    Each command's text help names each of its flags; --fault help lists the fault keys.
#    --version prints a parseable version.
#@ tier=quick budget=5 slots=0.5
. "$(dirname "$0")/lib.inc"
"$PATINA" --help --format json >"$RUNS/help.json"
python3 -I - "$PATINA" "$RUNS/help.json" <<'PY' || die "help and parser disagree"
import concurrent.futures, json, subprocess, sys
patina, h = sys.argv[1], json.load(open(sys.argv[2]))
def value(f, c):
    """A value of the flag's documented form for command c: the first choice of A|B, else 1."""
    v = f["by_command"].get(c, {}).get("value", f["value"])
    return [v.split("|")[0] if "|" in v else "1"] if v else []
flags = {f["name"]: f for f in h["flags"]}
assert h["commands"] and flags
def run(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30)
n = 0
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    futs = []
    for c in h["commands"]:
        path = c["path"]
        def check_cmd_help(c=c, path=path):
            text = run([patina] + path + ["--help"])
            assert text.returncode == 0, (c["name"], text.stderr)
            for name in c["flags"]:
                assert c["name"] in flags[name]["commands"], (c["name"], name)
                assert name in text.stdout, (c["name"], name, "not in text help")
        futs.append(pool.submit(check_cmd_help))
        for name in c["flags"]:
            argv = [patina] + path + [name] + value(flags[name], c["name"]) + ["--help"]
            def check_ok(argv=argv):
                r = run(argv)
                assert r.returncode == 0, (argv, r.returncode, r.stderr)
            futs.append(pool.submit(check_ok))
            n += 1
        unknown = [patina] + path + ["--no-such-flag", "--help"]
        def check_unknown(unknown=unknown):
            r = run(unknown)
            assert r.returncode != 0 and "--no-such-flag" in r.stderr, (unknown, r.returncode, r.stderr)
        futs.append(pool.submit(check_unknown))
        for name in [f for f in flags if f not in c["flags"]]:
            argv = [patina] + path + [name] + value(flags[name], c["name"]) + ["--help"]
            def check_missing(argv=argv):
                r = run(argv)
                assert r.returncode != 0, (argv, "accepted a flag the table does not list for it")
            futs.append(pool.submit(check_missing))
    for g in h.get("groups", []):
        def check_group(g=g):
            r = run([patina, g["name"], "--help"])
            assert r.returncode == 0, (g["name"], r.stderr)
            for sub in g["subcommands"]:
                assert sub in r.stdout, (g["name"], sub, "not in group help")
            if g["require_sub"]:
                bare = run([patina, g["name"]])
                assert bare.returncode == 2, (g["name"], bare.returncode)
        futs.append(pool.submit(check_group))
    for fut in futs:
        fut.result()
print(f"{n} (command, flag) pairs parse; {len(h['commands'])} commands")
PY
# --fault help: every fault key, in place of a run (run --help leaves them out).
"$PATINA" run --fault help >"$RUNS/keys.txt" || die "--fault help: exit $?"
jq -r '.faults.keys[].name' "$RUNS/help.json" | while read -r k; do
    grep -qF -- "$k=" "$RUNS/keys.txt" || die "--fault help lacks $k"
done
"$PATINA" run --help >"$RUNS/run.txt"
k0=$(jq -r '.faults.keys[0].name' "$RUNS/help.json")
if grep -qF -- "$k0=" "$RUNS/run.txt"; then die "run --help lists the fault keys ($k0)"; fi
# --version: exit 0, `patina X.Y.Z[-pre]` (the release workflow reads it).
v=$("$PATINA" --version) || die "--version: exit $?"
grep -Eq '^patina [0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' <<<"$v" || die "--version: $v"
echo "--version: $v"
