# 5. Sweep failure attribution: `buggify!`-triggered failures report which `buggify!` sites fired
#    (including the site firing right before failure) and pass under `--faults none`, while
#    scheduling-only failures still reproduce under `--faults none`; sweeps without active faults
#    skip the `--faults none` re-run.
#@ tier=quick budget=45 slots=1.5
exec python3 -I "$(dirname "$0")/lib/attribution.py"
