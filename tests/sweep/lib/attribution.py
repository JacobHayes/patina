"""tests/sweep/05-attribution.sh. Environment from ./check: PATINA, PATINA_GUESTS, RUNS."""
import json
import os
import subprocess
import sys

PATINA = os.environ["PATINA"]
GUEST = os.path.join(os.environ["PATINA_GUESTS"], "sweep-attr")
RUNS = os.environ["RUNS"]


def die(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def patina(*args, timeout=60):
    p = subprocess.run([PATINA, *args], capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def sweep(name, *args):
    out = os.path.join(RUNS, name)
    st, so, se = patina("sweep", "-j", "4", "--out", out, *args)
    try:
        with open(os.path.join(out, "report.json")) as f:
            rep = json.load(f)
    except OSError:
        die(f"sweep {name}: no report.json (exit {st}): {se[-2000:]}")
    return st, rep, so, se, out


def find_group(rep, substr):
    matches = [g for g in rep["groups"] if substr in g["signature"]]
    if len(matches) != 1:
        die(f"expected 1 group matching {substr!r}, got {[g['signature'] for g in rep['groups']]}")
    return matches[0]


# 1. buggify!-triggered failure under --faults buggify
st, rep, so, se, out = sweep("buggify-only", "--seeds", "1..20", "--faults", "buggify", "--", GUEST, "buggify")
if st != 1:
    die(f"buggify-only: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "buggify-triggered")
attr = g.get("attribution") or {}
if attr.get("cause") != "buggify":
    die(f"buggify-only: expected cause='buggify', got {attr}")
nf = attr.get("no_faults") or {}
if nf.get("reproduces") is not False or nf.get("outcome") != "ok":
    die(f"buggify-only: expected no_faults reproduces=False outcome='ok', got {nf}")
bg = attr.get("buggify") or {}
fired_labels = [x["label"] for x in bg.get("fired", [])]
if "trigger-site" not in fired_labels:
    die(f"buggify-only: expected trigger-site in fired, got {bg}")
recent = bg.get("recent", [])
if not recent or recent[-1].get("label") != "trigger-site":
    die(f"buggify-only: expected trigger-site as last recent firing, got {recent}")
if "trigger-site" not in bg.get("every", []):
    die(f"buggify-only: expected trigger-site in every, got {bg}")
if "attribution: buggify-triggered" not in so or "last before failure: trigger-site" not in so:
    die(f"buggify-only: missing attribution text in stdout:\n{so}")
if os.path.exists(os.path.join(out, ".no-faults")):
    die("buggify-only: .no-faults temp dir was not cleaned up")
# `patina inspect summary` reproduces the same structured attribution from disk.
st2, so2, se2 = patina("inspect", "summary", "--format", "json", out)
if st2 != 1:
    die(f"inspect summary: expected exit 1, got {st2}: {se2}")
rep2 = json.loads(so2)
g2 = find_group(rep2, "buggify-triggered")
if g2.get("attribution") != g.get("attribution"):
    die(f"inspect summary attribution mismatch: {g2.get('attribution')} != {g.get('attribution')}")
print("1. buggify!-triggered failure attributed to trigger-site (passes with --faults none)")

# 2. Scheduling-only failure under --faults buggify
st, rep, so, se, out = sweep("sched-under-buggify", "--seeds", "1..20", "--faults", "buggify", "--", GUEST, "race", "point")
if st != 1:
    die(f"sched-under-buggify: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "no-lost-update")
attr = g.get("attribution") or {}
if attr.get("cause") != "scheduling":
    die(f"sched-under-buggify: expected cause='scheduling', got {attr}")
nf = attr.get("no_faults") or {}
if nf.get("reproduces") is not True or nf.get("same_signature") is not True:
    die(f"sched-under-buggify: expected reproduces=True same_signature=True, got {nf}")
if "attribution: scheduling-only" not in so or "still fails with --faults none" not in so:
    die(f"sched-under-buggify: missing scheduling-only text in stdout:\n{so}")
print("2. scheduling-only failure under --faults buggify attributed to scheduling (reproduces with --faults none)")

# 3. Mixed sweep: both a buggify!-triggered bug and a scheduling-only bug in one sweep
st, rep, so, se, out = sweep("mixed", "--seeds", "1..30", "--faults", "buggify", "--", GUEST, "race", "buggify")
if st != 1:
    die(f"mixed: expected exit 1, got {st}\n{so}\n{se}")
g_bg = find_group(rep, "buggify-triggered")
g_sc = find_group(rep, "no-lost-update")
if g_bg["attribution"]["cause"] != "buggify" or g_bg["attribution"]["no_faults"]["reproduces"] is not False:
    die(f"mixed: wrong buggify group attribution: {g_bg['attribution']}")
if g_sc["attribution"]["cause"] != "scheduling" or g_sc["attribution"]["no_faults"]["reproduces"] is not True:
    die(f"mixed: wrong scheduling group attribution: {g_sc['attribution']}")
print("3. mixed sweep distinguishes buggify!-triggered vs scheduling-only findings")

# 4. Sweep with --faults none skips the redundant --faults none re-run
st, rep, so, se, out = sweep("no-faults", "--seeds", "1..20", "--faults", "none", "--", GUEST, "race")
if st != 1:
    die(f"no-faults: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "no-lost-update")
attr = g.get("attribution") or {}
if attr.get("cause") != "scheduling" or attr.get("no_faults") is not None:
    die(f"no-faults: expected cause='scheduling' and no_faults=None, got {attr}")
if os.path.exists(os.path.join(g["first"]["dir"], "no-faults.json")):
    die("no-faults: should not write no-faults.json when no faults were active")
print("4. --faults none sweep skips redundant no-faults re-run")
