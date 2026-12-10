# 16. /proc/self/maps host inode invariance: replacing a host-backed binary with a byte-identical
#     copy (new host inode, same SHA-256) does not change /proc/self/maps, so both `patina replay`
#     and `patina inspect story` succeed identically without diverging on read("/proc/self/maps").
#@ tier=quick budget=15
. "$(dirname "$0")/lib/common.inc"
o=$RUNS/16-maps-inode
rm -rf "${o:?}"
mkdir -p "$o/bin"
cp /bin/cat "$o/bin/reader"
ino1=$(stat -c %i "$o/bin/reader")
"$PATINA" run --seed 1 --out "$o/run" -- "$o/bin/reader" /proc/self/maps >/dev/null 2>&1 ||
    die "initial run failed: $(field "$o/run/result.json" message)"
# Replace the binary with a byte-identical copy so its host inode changes while its content stays
# identical (same SHA-256), matching a cargo rebuild or copy across directories.
cp "$o/bin/reader" "$o/bin/reader.new"
mv "$o/bin/reader.new" "$o/bin/reader"
ino2=$(stat -c %i "$o/bin/reader")
[ "$ino1" != "$ino2" ] || die "expected host inode to change after cp+mv ($ino1)"
"$PATINA" replay "$o/run" >/dev/null 2>&1 ||
    die "replay diverged after host inode change: $(field "$o/run/replay/result.json" message)"
story=$("$PATINA" inspect story "$o/run" 2>&1) ||
    die "inspect story failed after host inode change: $story"
"$PATINA" run --seed 1 --out "$o/run2" -- "$o/bin/reader" /proc/self/maps >/dev/null 2>&1 ||
    die "second run failed: $(field "$o/run2/result.json" message)"
da=$(field "$o/run/result.json" digest)
db=$(field "$o/run2/result.json" digest)
[ "$da" = "$db" ] || die "digest changed after host inode change: $da vs $db"
cmp -s "$o/run/boot-1/stdout" "$o/run2/boot-1/stdout" ||
    die "/proc/self/maps changed after host inode change"
grep -q "$o/bin/reader" "$o/run/boot-1/stdout" ||
    die "expected binary path in /proc/self/maps"
echo "maps host inode: identical digest ($da), replay and inspect story across host inode $ino1 -> $ino2"
