import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sdk import LANGS, die, log_ops, native, report, run  # noqa: E402

INERT = "a=00000000000000000000 knob=7 delay=0\n"
tables, lines = {}, {}
for lang, cmd in LANGS.items():
    for mode in ["script", "fail"]:
        st, out, err = native(cmd, mode)
        if st != 0 or err:
            die(f"{lang} {mode} natively: exit {st}, stderr {err!r}")
        if mode == "script" and out != INERT:
            die(f"{lang} script natively printed {out!r}")

    # Default (`--sdk-always=record`): records the violation, keeps running past it, and
    # classifies the run as `violation`.
    r = run(f"01/{lang}-fail", 1, cmd, "fail")
    if r.cls != "violation" or r.outcome["message"] != "must-hold: balance -1" or r.status != r.outcome["exit"] or r.status == 0:
        die(f"{lang} fail (record): {r.cls} exit {r.status} {r.outcome['message']!r}")
    if r.sdk["violation"] != {"label": "must-hold", "detail": "balance -1"}:
        die(f"{lang} fail (record): sdk.violation {r.sdk['violation']}")
    if r.site("before-fail")["held"] != 1 or r.site("after-fail")["evaluated"] != 1:
        die(f"{lang} fail (record): expected run to continue past the violation")

    # Explicit `--sdk-always=stop`: halts immediately at the failing `always` assertion.
    r = run(f"01/{lang}-fail-stop", 1, cmd, "fail", flags=["--sdk-always=stop"])
    if r.cls != "violation" or r.outcome["message"] != "must-hold: balance -1" or r.status != r.outcome["exit"] or r.status == 0:
        die(f"{lang} fail (stop): {r.cls} exit {r.status} {r.outcome['message']!r}")
    if r.sdk["violation"] != {"label": "must-hold", "detail": "balance -1"}:
        die(f"{lang} fail (stop): sdk.violation {r.sdk['violation']}")
    if r.site("before-fail")["held"] != 1 or r.site("after-fail")["evaluated"] != 0:
        die(f"{lang} fail (stop): the run went on past the violation")
    # The trap, its label in clear, the decision.
    last = log_ops(r)[-3:]
    if "patina_sdk" not in last[0] or " str " not in last[1] or '"must-hold"' not in last[1] or "SdkViolation" not in last[2]:
        die(f"{lang} fail (stop): the log does not end with the trap, its label and the decision: {last}")

    r = run(f"01/{lang}-unreach", 1, cmd, "unreach")
    if r.cls != "violation" or r.outcome["message"] != "never-here: reached":
        die(f"{lang} unreach: {r.cls} {r.outcome['message']!r}")

    r = run(f"01/{lang}-script", 5, cmd, "script",
            flags=["--faults", "buggify", "--fault", "buggify:point-a=500"])
    if r.cls != "ok":
        die(f"{lang} script: {r.cls} {r.outcome['message']}")
    u = r.site("unreached")
    if (u["evaluated"], u["held"]) != (0, 0) or not u["location"]:
        die(f"{lang} script: declared site unreached = {u}")
    u = r.site("never-here")
    if (u["kind"], u["evaluated"]) != ("unreachable", 0):
        die(f"{lang} script: unreachable site = {u}")
    if "never-here" in report(r)["sdk"]["always_never_evaluated"]:
        die(f"{lang} script: an unreachable site never reached is reported as unmet")
    if r.site("half-way")["held"] != 1 or r.site("never-holds")["held"] != 0:
        die(f"{lang} script: sometimes counts {r.site('half-way')} {r.site('never-holds')}")
    tables[lang], lines[lang] = r.table(), r.stdout
    print(f"{lang}: violation attributed; {len(tables[lang])} sites; {r.stdout.strip()}")

if len({repr(t) for t in tables.values()}) != 1:
    for lang, t in tables.items():
        print(lang, t)
    die("the four site tables differ")
if len(set(lines.values())) != 1 or "1" not in lines["c"].split()[0]:
    die(f"decisions differ, or no point fired: {lines}")
print("four languages: equal site tables and decisions")

# Rust `enforce` feature: panics outside Patina on failed `always!` / `unreachable!`,
# while still recording violations into Patina's ledger without panicking under simulation.
enforce = ["/guest/sdk-rs-enforce"]
st, out, err = native(enforce, "script")
if st != 0 or err or out != INERT:
    die(f"rust-enforce script natively: exit {st}, out {out!r}, err {err!r}")
st, _, err = native(enforce, "fail")
if st == 0 or "patina invariant violated: must-hold: balance -1" not in err:
    die(f"rust-enforce fail natively: exit {st}, stderr {err!r}")
st, _, err = native(enforce, "unreach")
if st == 0 or "patina invariant violated: never-here: reached" not in err:
    die(f"rust-enforce unreach natively: exit {st}, stderr {err!r}")

r = run("01/rust-enforce-fail", 1, enforce, "fail")
if r.cls != "violation" or r.outcome["message"] != "must-hold: balance -1" or r.status != r.outcome["exit"] or r.status == 0:
    die(f"rust-enforce fail (record): {r.cls} exit {r.status} {r.outcome['message']!r}")
if r.sdk["violation"] != {"label": "must-hold", "detail": "balance -1"}:
    die(f"rust-enforce fail (record): sdk.violation {r.sdk['violation']}")
if r.site("before-fail")["held"] != 1 or r.site("after-fail")["evaluated"] != 1:
    die("rust-enforce fail (record): expected run to continue past the violation without panicking")

r = run("01/rust-enforce-fail-stop", 1, enforce, "fail", flags=["--sdk-always=stop"])
if r.cls != "violation" or r.outcome["message"] != "must-hold: balance -1" or r.site("after-fail")["evaluated"] != 0:
    die(f"rust-enforce fail (stop): {r.cls} {r.outcome['message']!r}")

r = run("01/rust-enforce-unreach", 1, enforce, "unreach")
if r.cls != "violation" or r.outcome["message"] != "never-here: reached":
    die(f"rust-enforce unreach: {r.cls} {r.outcome['message']!r}")
print("rust enforce: panics natively on violation, records under Patina")
