#!/bin/sh
# Stock programs for the rewriter's differential (tests/rewrite) into $1, each statically linked so
# that the rewritten file holds its runtime and C library too. Their output depends only on their
# input: threads and goroutines meet at joins, and results are printed in a fixed order.
#   rw-c, rw-c-spie   diff.c, static and static-PIE: qsort, snprintf, recursion, threads with
#                     a mutex and atomics
#   rw-cxx            diff.cc, static: threads, std::atomic, exceptions, virtual calls, maps
#   rw-rs             diff.rs, static-PIE (crt-static): threads, channels, Mutex, RwLock, atomics
#   rw-go             go/, static (no cgo): goroutines, channels, maps, sort, sync/atomic
#   rw-go-stripped    rw-go after strip --strip-all (CGO_ENABLED=0)
#   rw-go-pie-stripped
#                     stripped internal-linked PIE (CGO_ENABLED=0 -buildmode=pie)
#   rw-go-cgo, rw-go-cgo-stripped
#                     the same Go guest externally linked with cgo, before and after strip
#   rw-go-cgo-pie-stripped
#                     stripped externally linked PIE (CGO_ENABLED=1 -buildmode=pie)
#   rw-fid            fidelity.c, dynamic (PIE): what a program sees of its patched code
#                     (tests/rewrite/03-fidelity)
#   rw-races          races.c, dynamic: races whose window is straight-line code
#                     (tests/rewrite/05-walks)
#   rw-textmove       textmove.c, static, not PIE: changes one page of its own text
#                     (tests/rewrite/06-textmove)
#   rw-interior       interior.S (x86_64) or interior-a64.S (arm64), static and static-PIE
#                     (rw-interior-pie), no C library: jumps the rewriter cannot see into and
#                     around its patches (tests/rewrite/04-interior)
#   librw-data.so     data.c, a shared object of data alone: no executable segment
#                     (tests/rewrite/07-data)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?output directory}
mkdir -p "$out"
cc=${CC:-gcc}
$cc -O2 -static -pthread -o "$out/rw-c" "$here/diff.c"
$cc -O2 -static-pie -fPIE -pthread -o "$out/rw-c-spie" "$here/diff.c"
$cc -O2 -no-pie -fno-asynchronous-unwind-tables -fno-unwind-tables -pthread -o "$out/rw-c-noeh" "$here/noeh.c"
strip --strip-all -o "$out/rw-c-noeh-stripped" "$out/rw-c-noeh"
${CXX:-g++} -O2 -static -pthread -o "$out/rw-cxx" "$here/diff.cc"
rustc -O --edition 2021 -C target-feature=+crt-static -o "$out/rw-rs" "$here/diff.rs"
$cc -O1 -rdynamic -o "$out/rw-fid" "$here/fidelity.c"
$cc -O2 -pthread -o "$out/rw-races" "$here/races.c"
$cc -O2 -static -no-pie -fno-toplevel-reorder -pthread -o "$out/rw-textmove" "$here/textmove.c"
interior=$here/interior.S
[ "$(uname -m)" = x86_64 ] || interior=$here/interior-a64.S
$cc -nostdlib -static -no-pie -o "$out/rw-interior" "$interior"
$cc -nostdlib -static-pie -o "$out/rw-interior-pie" "$interior"
$cc -shared -nostdlib -fPIC -o "$out/librw-data.so" "$here/data.c"
(cd "$here/go" && GOCACHE=${PATINA_BUILD_DIR:?}/gocache GOTOOLCHAIN=local CGO_ENABLED=0 go build -o "$out/rw-go" .)
strip --strip-all -o "$out/rw-go-stripped" "$out/rw-go"
(cd "$here/go" && GOCACHE=${PATINA_BUILD_DIR:?}/gocache GOTOOLCHAIN=local CGO_ENABLED=0 \
    go build -buildmode=pie -o "$out/rw-go-pie" .)
strip --strip-all -o "$out/rw-go-pie-stripped" "$out/rw-go-pie"
rm -f "$out/rw-go-pie"
# Force external linking so startup goes through libc. Keep the symbolized twin
# as an independent address oracle, and test the stripped executable.
(cd "$here/go" && GOCACHE=${PATINA_BUILD_DIR:?}/gocache GOTOOLCHAIN=local CGO_ENABLED=1 CGO_CFLAGS=-O0 \
    go build -ldflags=-linkmode=external -o "$out/rw-go-cgo" .)
strip --strip-all -o "$out/rw-go-cgo-stripped" "$out/rw-go-cgo"
(cd "$here/go" && GOCACHE=${PATINA_BUILD_DIR:?}/gocache GOTOOLCHAIN=local CGO_ENABLED=1 CGO_CFLAGS=-O0 \
    go build -buildmode=pie -ldflags=-linkmode=external -o "$out/rw-go-cgo-pie" .)
strip --strip-all -o "$out/rw-go-cgo-pie-stripped" "$out/rw-go-cgo-pie"
rm -f "$out/rw-go-cgo-pie"
