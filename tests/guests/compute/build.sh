#!/bin/sh
# Compute-point guests into $1/compute/ (/guest/compute/ in the sandbox): C programs rebuilt
# with clang's coverage flags and sdk/c/patina_compute.c, from sources other areas already
# use where they exist (deps lists them), and Rust programs built with cargo, the coverage
# RUSTFLAGS and the SDK's `compute` feature. Without clang, clang++, gcc or g++ the C guests
# are not built and MISSING says so: this script succeeds, so other areas are not blocked, and
# tests/compute fails.
#   races, pool       syscall-free races (races at -O1; pool at -O2, where its `stats.done++`
#                     is one instruction in a stock build); races-stock, pool-stock the same
#                     built without the flags
#   spinpoints        tests/guests/threads/spinpoints.c (`count`: a spin-wait that changes state)
#   spinwait          tests/guests/costs/spinwait.c (its `own-spin-nohint` lock waits without a
#                     spin hint, so nothing but compute points can switch inside it)
#   cellpoke          writes into, then unmaps, its own cell
#   loop, loop-stock  a loop between two clock reads, instrumented and not
#   mixed             threads, then stock and instrumented children (fork, vfork, exec)
#   deadline          a timer that falls due inside a loop; an endless loop; CPU clocks;
#                     deadline-stock the same built without the flags (tests/rewrite/02-points)
#   rs-race           an atomics check-then-act (Rust, cargo with the flags; Cargo.toml);
#                     rs-race-stock the same built without them
#   rs-deadline       a loop that ends when a sleeping thread sets a flag (Rust)
#   races-gcc, pool-gcc  races and pool with gcc's edges only; races-gcc builds the hook file
#                     in a step of its own without the flags (as gcc 11 and older need)
#   cxx, cxx-gcc      cxx.cc with clang++ (all three kinds) and g++ (edges), the hook file
#                     compiled as C++
#   shlib, shlib-stock  shlib.c instrumented and stock, each with libcomp.so (instrumented),
#                     libplain.so (stock) and libcompdl.so (g++, by dlopen); every
#                     instrumented image links its own copy of the hook file
# The Rust guests need no clang. If the pinned Rust toolchain rejects the flags (they name an
# LLVM pass and its options, which carry no stability promise), rs-MISSING says so and
# tests/compute/05-rust fails with it; any other build failure fails this script.
#   go-*              the Go guests (go/build.sh): they need Go, not clang
#   py/               py/pycompute.py with sdk/python/patina.py, for `python3 -m patina`
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
out=${1:?guest dir}/compute
mkdir -p "$out/py"
cp "$here/py/pycompute.py" "$root/sdk/python/patina.py" "$out/py/"
sh "$here/go/build.sh" "$out"

rf="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=3 -Cllvm-args=-sanitizer-coverage-trace-pc"
rf="$rf -Cllvm-args=-sanitizer-coverage-trace-loads -Cllvm-args=-sanitizer-coverage-trace-stores"
rt=${PATINA_BUILD_DIR:?}/compute-rs-target
# The host's own target, named so that RUSTFLAGS reach the program and not build scripts.
triple=$(uname -m)-unknown-linux-gnu
if ! (cd "$here" && unset CARGO_ENCODED_RUSTFLAGS && RUSTFLAGS="$rf" cargo build --release --offline --locked --quiet \
    --target "$triple" --target-dir "$rt") 2>"$out/rs-build.err"; then
    if grep -q 'unknown pass name\|Unknown command line argument\|failed to run LLVM passes' "$out/rs-build.err"; then
        { echo "this Rust toolchain ($(rustc -V)) no longer accepts the compute-point flags RUSTFLAGS=\"$rf\":"
          grep -m3 'error\|Unknown' "$out/rs-build.err"; } | tee "$out/rs-MISSING" >&2
    else
        cat "$out/rs-build.err" >&2
        exit 1
    fi
else
    cp "$rt/$triple/release/rs-race" "$rt/$triple/release/rs-deadline" "$out/"
fi
(cd "$here" && unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS && cargo build --release --offline --locked --quiet \
    --bin rs-race --target-dir "$rt-stock")
cp "$rt-stock/release/rs-race" "$out/rs-race-stock"
rm -f "$out/rs-build.err"

if ! command -v clang >/dev/null || ! command -v clang++ >/dev/null || ! command -v gcc >/dev/null || ! command -v g++ >/dev/null; then
    echo "clang, clang++, gcc or g++ is not installed: the compute-point guests are not built" | tee "$out/MISSING" >&2
    exit 0
fi
cp="-g -pthread -fsanitize-coverage=trace-pc,trace-loads,trace-stores -fno-sanitize-link-runtime"
hook=$root/sdk/c/patina_compute.c
g=$root/tests/guests
# Compile the hook object once per compiler/mode instead of once per binary, and check every
# background compiler's exit status.
obj=$PATINA_BUILD_DIR/compute-hooks-$$
mkdir -p "$obj"
trap 'rm -rf "${obj:?}"' EXIT
pids=""
bg() { "$@" & pids="$pids $!"; }
flush() { for _p in $pids; do wait "$_p"; done; pids=""; }

bg clang -O2 -g -pthread -c -o "$obj/hook-clang.o" "$hook"
bg clang -O2 -g -pthread -fPIC -c -o "$obj/hook-clang-pic.o" "$hook"
bg clang++ -O2 -g -pthread -c -x c++ -o "$obj/hook-clangxx.o" "$hook"
bg gcc -O2 -c -o "$obj/hook-gcc.o" "$hook"
flush
bg g++ -O2 -g -pthread -c -x c++ -o "$obj/hook-gxx.o" "$hook"
bg g++ -O2 -g -pthread -fPIC -c -x c++ -o "$obj/hook-gxx-pic.o" "$hook"
flush

gp="-g -pthread -fsanitize-coverage=trace-pc"
# Batch independent C/C++ compiles in small bounded waves (at most 4 at once).
bg clang -O1 $cp -o "$out/races" "$here/races.c" "$obj/hook-clang.o"
bg clang -O1 -g -pthread -o "$out/races-stock" "$here/races.c"
bg clang -O2 $cp -o "$out/pool" "$here/pool.c" "$obj/hook-clang.o"
bg clang -O1 -g -pthread -o "$out/pool-stock" "$here/pool.c"
flush
bg clang -O2 $cp -o "$out/spinpoints" "$g/threads/spinpoints.c" "$obj/hook-clang.o"
bg clang -O2 $cp -o "$out/spinwait" "$g/costs/spinwait.c" "$obj/hook-clang.o"
bg clang -O2 $cp -o "$out/cellpoke" "$here/cellpoke.c" "$obj/hook-clang.o"
bg clang -O2 $cp -o "$out/loop" "$here/loop.c" "$obj/hook-clang.o"
flush
bg clang -O2 -g -o "$out/loop-stock" "$here/loop.c"
bg clang -O2 $cp -o "$out/mixed" "$here/mixed.c" "$obj/hook-clang.o"
bg clang -O2 $cp -o "$out/deadline" "$here/deadline.c" "$obj/hook-clang.o"
bg clang -O2 -g -o "$out/deadline-stock" "$here/deadline.c"
flush
bg gcc -O1 $gp -o "$out/races-gcc" "$here/races.c" "$obj/hook-gcc.o"
# pool-gcc compiles $hook directly under $gp to keep exercising gcc's no_sanitize_coverage attribute.
bg gcc -O2 $gp -o "$out/pool-gcc" "$here/pool.c" "$hook"
bg clang++ -O2 $cp -o "$out/cxx" "$here/cxx.cc" "$obj/hook-clangxx.o"
bg g++ -O2 $gp -o "$out/cxx-gcc" "$here/cxx.cc" "$obj/hook-gxx.o"
flush
bg clang -O2 $cp -fPIC -shared -DLIB=comp -o "$out/libcomp.so" "$here/shlib-lib.c" "$obj/hook-clang-pic.o"
bg g++ -O2 $gp -fPIC -shared -DLIB=compdl -o "$out/libcompdl.so" -x c++ "$here/shlib-lib.c" -x none "$obj/hook-gxx-pic.o"
bg clang -O2 -g -pthread -fPIC -shared -DLIB=plain -o "$out/libplain.so" "$here/shlib-lib.c"
flush
link="-L$out -Wl,-rpath,\$ORIGIN -lcomp -lplain -ldl"
bg clang -O2 $cp -o "$out/shlib" "$here/shlib.c" "$obj/hook-clang.o" $link
bg clang -O2 -g -o "$out/shlib-stock" "$here/shlib.c" $link
flush
