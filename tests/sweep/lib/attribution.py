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
if nf.get("checked", 0) < 1 or nf.get("reproduced") != 0 or nf.get("passed") != nf.get("checked"):
    die(f"buggify-only: expected all checked seeds to pass with --faults none, got {nf}")
bg = attr.get("buggify") or {}
fired_labels = [x["label"] for x in bg.get("fired", [])]
if "trigger-site" not in fired_labels:
    die(f"buggify-only: expected trigger-site in fired, got {bg}")
recent = bg.get("recent", [])
if not recent or recent[-1].get("label") != "trigger-site":
    die(f"buggify-only: expected trigger-site as last recent firing, got {recent}")
if "trigger-site" not in bg.get("every", []):
    die(f"buggify-only: expected trigger-site in every, got {bg}")
if "fail with --faults none (buggify active)" not in so or "last before failure: trigger-site" not in so:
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
print("1. buggify!-triggered failure attributed to trigger-site (0 of N fail with --faults none)")

# 2. Scheduling race under --faults buggify
st, rep, so, se, out = sweep("sched-under-buggify", "--seeds", "1..20", "--faults", "buggify", "--", GUEST, "race", "point")
if st != 1:
    die(f"sched-under-buggify: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "no-lost-update")
attr = g.get("attribution") or {}
if attr.get("cause") != "not-fault-dependent":
    die(f"sched-under-buggify: expected cause='not-fault-dependent', got {attr}")
if "attribution: not fault-dependent" not in so:
    die(f"sched-under-buggify: missing not fault-dependent text in stdout:\n{so}")
print("2. scheduling race under --faults buggify attributed as not-fault-dependent")

# 3. Mixed sweep: both a buggify!-triggered bug and a race in one sweep
st, rep, so, se, out = sweep("mixed", "--seeds", "1..30", "--faults", "buggify", "--", GUEST, "race", "buggify")
if st != 1:
    die(f"mixed: expected exit 1, got {st}\n{so}\n{se}")
g_bg = find_group(rep, "buggify-triggered")
g_sc = find_group(rep, "no-lost-update")
if g_bg["attribution"]["cause"] != "buggify" or g_bg["attribution"]["no_faults"]["reproduced"] != 0:
    die(f"mixed: wrong buggify group attribution: {g_bg['attribution']}")
if g_sc["attribution"]["cause"] != "not-fault-dependent":
    die(f"mixed: wrong scheduling group attribution: {g_sc['attribution']}")
print("3. mixed sweep distinguishes buggify vs not-fault-dependent findings")

# 4. Sweep with --faults none skips the redundant --faults none re-run
st, rep, so, se, out = sweep("no-faults", "--seeds", "1..20", "--faults", "none", "--", GUEST, "race")
if st != 1:
    die(f"no-faults: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "no-lost-update")
attr = g.get("attribution") or {}
if attr.get("cause") != "not-fault-dependent" or attr.get("no_faults") is not None:
    die(f"no-faults: expected cause='not-fault-dependent' and no_faults=None, got {attr}")
if os.path.exists(os.path.join(g["first"]["dir"], "no-faults.json")):
    die("no-faults: should not write no-faults.json when no faults were active")
print("4. --faults none sweep skips redundant no-faults re-run")

# 5. Rare race with harmless buggify sites inside threads is not blamed on faults
st, rep, so, se, out = sweep("rare-race", "--seeds", "1..50", "--faults", "buggify", "--", GUEST, "rare-race")
if st != 1:
    die(f"rare-race: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "no-lost-update")
attr = g.get("attribution") or {}
if attr.get("cause") != "not-fault-dependent":
    die(f"rare-race: expected cause='not-fault-dependent', got {attr}")
if "attribution: not fault-dependent" not in so:
    die(f"rare-race: missing not fault-dependent text in stdout:\n{so}")
print("5. rare race with harmless buggify sites is not blamed on faults")

# 6. Deterministic failure under --faults buggify is not-fault-dependent (never 'scheduling-only')
st, rep, so, se, out = sweep("det-fail", "--seeds", "1..5", "--faults", "buggify", "--", GUEST, "det-fail")
if st != 1:
    die(f"det-fail: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "det-bug")
attr = g.get("attribution") or {}
if attr.get("cause") != "not-fault-dependent" or attr.get("no_faults") is not None:
    die(f"det-fail: expected cause='not-fault-dependent' with skipped re-run, got {attr}")
if "no faults fired" not in so or "scheduling-only" in so:
    die(f"det-fail: unexpected attribution text in stdout:\n{so}")
print("6. deterministic failure under --faults buggify attributed as not-fault-dependent (no faults fired)")

# 7. --faults none mixed with another class is rejected
for bad in ("none,buggify", "buggify,none"):
    st, so, se = patina("run", "--seed", "1", "--faults", bad, "--", GUEST, "det-fail")
    if st != 2:
        die(f"--faults {bad}: expected exit 2, got {st}\n{so}\n{se}")
print("7. --faults none combined with other classes is rejected")

# 8. Disk fault failure under --faults disk
st, rep, so, se, out = sweep("disk-fault", "--seeds", "1..20", "--faults", "disk", "--", GUEST, "disk")
if st != 1:
    die(f"disk-fault: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "disk-intact")
attr = g.get("attribution") or {}
if attr.get("cause") != "fault":
    die(f"disk-fault: expected cause='fault', got {attr}")
nf = attr.get("no_faults") or {}
if nf.get("checked", 0) < 1 or nf.get("passed") != nf.get("checked"):
    die(f"disk-fault: expected all checked seeds to pass with --faults none, got {nf}")
if "fail with --faults none (faults active)" not in so:
    die(f"disk-fault: missing fault attribution text in stdout:\n{so}")
print("8. disk-fault failure attributed to faults (0 of N fail with --faults none)")

# 9. Rare race with 40 harmless buggify sites must NEVER be falsely attributed to buggify/fault
st, rep, so, se, out = sweep("rare-many", "--seeds", "1..100", "--faults", "buggify", "--", GUEST, "rare-many")
if st != 1:
    die(f"rare-many: expected exit 1, got {st}\n{so}\n{se}")
g = find_group(rep, "no-lost-update")
attr = g.get("attribution") or {}
if attr.get("cause") not in ("not-fault-dependent", "unknown"):
    die(f"rare-many: rare race falsely attributed to {attr.get('cause')!r}: {attr}")
if attr.get("cause") == "unknown" and "attribution: inconclusive" not in so:
    die(f"rare-many: expected inconclusive text when cause='unknown':\n{so}")
print(f"9. rare race with 40 harmless buggify sites -> cause={attr.get('cause')} (never buggify/fault)")
