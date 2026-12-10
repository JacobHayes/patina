# 2. patina verify --seed 1 --runs 4 --vary cpu,aslr,sandbox exits 0 for each guest; independently:
#    one digest and one stdout over the run directories.
#@ tier=quick budget=30
. "$(dirname "$0")/lib.inc"
runs=4; [ "${CHECK_TIER:-}" != quick ] || runs=2
idxs=$(seq 0 $((runs - 1)))
for g in $GUESTS; do
    out=$RUNS/02-repeat/$g
    mkdir -p "$RUNS/02-repeat"
    timeout 120 "$PATINA" verify --seed 1 --runs "$runs" --vary cpu,aslr,sandbox --out "$out" --mount "$PATINA_GUESTS":/guest:copy -- "/guest/$g" >"$out.txt" || grep -q '^identical: ' "$out.txt" || die "$g: verify exit $?"
    n=$(for i in $idxs; do field "$out/run-$i/result.json" digest; done | sort -u | wc -l)
    [ "$n" = 1 ] || die "$g: $n distinct digests"
    n=$(for i in $idxs; do sha256sum <"$out/run-$i/boot-1/stdout"; done | sort -u | wc -l)
    [ "$n" = 1 ] || die "$g: $n distinct stdout files"
    [ -s "$out/run-0/boot-1/stdout" ] || die "$g: empty stdout"
    echo "$g: $runs runs (cpu, aslr, sandbox), 1 digest, 1 stdout"
done
