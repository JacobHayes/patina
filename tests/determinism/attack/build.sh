#!/bin/bash
# Build the determinism attack guests into $1.
set -euo pipefail; shopt -s inherit_errexit
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?output directory}
mkdir -p "$out"
cc=${CC:-gcc}
jobs=${CARGO_BUILD_JOBS:-4}
[ "$jobs" -le 4 ] || jobs=4
pids=()
flush() {
    local p
    for p in "${pids[@]}"; do wait "$p"; done
    pids=()
}
run_cc() {
    "$@" &
    pids+=($!)
    if [ "${#pids[@]}" -ge "$jobs" ]; then
        flush
    fi
}
for g in dents pipebuf epollorder churn addr sigstorm uninit scmrights timeprobe initstack; do
    run_cc "$cc" -O1 -w -pthread -o "$out/$g" "$here/$g/$g.c"
done
for g in envprobe sockprobe pipeprobe procread memprobe coreprobe fdexhaust fillfs stdoutprobe stdoutlong deadargs; do
    run_cc "$cc" -O1 -w -pthread -o "$out/$g" "$here/probe/$g.c"
done
for g in "$here"/contain/*.c; do
    [ -e "$g" ] || continue
    n=$(basename "$g" .c)
    run_cc "$cc" -O1 -w -pthread -o "$out/$n" "$g"
done
# x86 instructions with host results.
for g in "$here"/insn/*.c; do
    [ -e "$g" ] && [ "$(uname -m)" = x86_64 ] || continue
    run_cc "$cc" -O1 -w -o "$out/$(basename "$g" .c)" "$g"
done
run_cc "$cc" -O1 -w -shared -fPIC -o "$out/skew.so" "$here/probe/skew.c" -ldl
flush
