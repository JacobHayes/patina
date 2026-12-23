# 16. Host-provided files keep POSIX `(dev, ino)` consistency between `stat`/`fstat` and
#     `/proc/self/maps`. Replacing a non-copied host binary or a sibling shared library with a
#     byte-identical copy (same SHA-256, new host inode) is detected by `patina replay` and
#     `patina inspect story` as `inputs-changed` (not `nondeterministic`).
#@ tier=quick budget=20
. "$(dirname "$0")/lib/common.inc"
o=$RUNS/16-host-replaced
rm -rf "${o:?}"
mkdir -p "$o/bin"

cat >"$o/bin/helper.c" <<'EOF'
int helper_val(void) { return 42; }
EOF

cat >"$o/bin/prog.c" <<'EOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

extern int helper_val(void);

int main(int argc, char **argv) {
    struct stat st;
    if (stat(argv[0], &st) != 0) {
        perror("stat");
        return 1;
    }
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) {
        perror("fopen maps");
        return 1;
    }
    char line[4096];
    int matched = 0;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long start, end, off, ino;
        unsigned int maj, min;
        char perms[8], path[2048];
        path[0] = '\0';
        int n = sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %2047s",
                       &start, &end, perms, &off, &maj, &min, &ino, path);
        if (n == 8 && strcmp(path, argv[0]) == 0) {
            if (maj != major(st.st_dev) || min != minor(st.st_dev) || ino != (unsigned long long)st.st_ino) {
                fprintf(stderr, "maps/stat mismatch: maps=(%x:%x,%llu) stat=(%x:%x,%llu)\n",
                        maj, min, ino, major(st.st_dev), minor(st.st_dev), (unsigned long long)st.st_ino);
                return 2;
            }
            matched = 1;
        }
    }
    fclose(f);
    if (!matched) {
        fprintf(stderr, "binary %s not found in /proc/self/maps\n", argv[0]);
        return 3;
    }
    printf("ok %d %llu\n", helper_val(), (unsigned long long)st.st_ino);
    return 0;
}
EOF

cc -shared -fPIC -o "$o/bin/libhelper.so" "$o/bin/helper.c"
cc -o "$o/bin/prog" "$o/bin/prog.c" -L"$o/bin" -lhelper -Wl,-rpath,'$ORIGIN'

# Initial run, replay, and story all succeed and confirm maps/stat inode agreement.
"$PATINA" run --seed 1 --out "$o/run1" -- "$o/bin/prog" >/dev/null 2>&1 ||
    die "run1: $(field "$o/run1/result.json" message)"
"$PATINA" replay "$o/run1" >/dev/null 2>&1 ||
    die "replay1 before replace: $(field "$o/run1/replay/result.json" message)"
"$PATINA" inspect story "$o/run1" >/dev/null 2>&1 ||
    die "story1 before replace failed"

# Replace the host binary with a byte-identical copy (same sha256 & mtime, new host inode).
ino_before=$(stat -c '%i' "$o/bin/prog")
cp -p "$o/bin/prog" "$o/bin/prog.tmp"
mv "$o/bin/prog.tmp" "$o/bin/prog"
ino_after=$(stat -c '%i' "$o/bin/prog")
[ "$ino_before" != "$ino_after" ] || die "expected host inode to change on cp+mv"

st=0
"$PATINA" replay "$o/run1" >/dev/null 2>&1 || st=$?
[ "$st" -eq 2 ] || die "replay after binary replace: expected exit 2, got $st"
[ "$(field "$o/run1/replay/result.json" outcome)" = error ] ||
    die "replay after binary replace: outcome $(field "$o/run1/replay/result.json" outcome)"
[ "$(field "$o/run1/replay/result.json" stop)" = inputs-changed ] ||
    die "replay after binary replace: stop $(field "$o/run1/replay/result.json" stop)"
msg=$(field "$o/run1/replay/result.json" message)
case "$msg" in
    *"host file changed"*inode*) ;;
    *) die "replay after binary replace: unexpected message: $msg" ;;
esac

# Cached inspect story must detect the replaced binary without clearing explain/.
st=0
story_out=$("$PATINA" inspect story "$o/run1" 2>&1) || st=$?
[ "$st" -eq 2 ] || die "story after binary replace: expected exit 2, got $st ($story_out)"
case "$story_out" in
    *"host file changed"*inode*) ;;
    *) die "story after binary replace: unexpected output: $story_out" ;;
esac

# Fresh run + cached story, then replace only the sibling shared library with a byte-identical copy.
"$PATINA" run --seed 1 --out "$o/run2" -- "$o/bin/prog" >/dev/null 2>&1 ||
    die "run2: $(field "$o/run2/result.json" message)"
"$PATINA" inspect story "$o/run2" >/dev/null 2>&1 ||
    die "story2 before .so replace failed"
so_before=$(stat -c '%i' "$o/bin/libhelper.so")
cp -p "$o/bin/libhelper.so" "$o/bin/libhelper.so.tmp"
mv "$o/bin/libhelper.so.tmp" "$o/bin/libhelper.so"
so_after=$(stat -c '%i' "$o/bin/libhelper.so")
[ "$so_before" != "$so_after" ] || die "expected .so host inode to change on cp+mv"

st=0
"$PATINA" replay "$o/run2" >/dev/null 2>&1 || st=$?
[ "$st" -eq 2 ] || die "replay after .so replace: expected exit 2, got $st"
[ "$(field "$o/run2/replay/result.json" outcome)" = error ] ||
    die "replay after .so replace: outcome $(field "$o/run2/replay/result.json" outcome)"
[ "$(field "$o/run2/replay/result.json" stop)" = inputs-changed ] ||
    die "replay after .so replace: stop $(field "$o/run2/replay/result.json" stop)"
msg2=$(field "$o/run2/replay/result.json" message)
case "$msg2" in
    *"host file changed"*libhelper.so*inode*) ;;
    *) die "replay after .so replace: unexpected message: $msg2" ;;
esac

st=0
story2_out=$("$PATINA" inspect story "$o/run2" 2>&1) || st=$?
[ "$st" -eq 2 ] || die "story after .so replace: expected exit 2, got $st ($story2_out)"
case "$story2_out" in
    *"host file changed"*libhelper.so*inode*) ;;
    *) die "story after .so replace: unexpected output: $story2_out" ;;
esac

echo "host-replaced: maps/stat agree; binary ($ino_before->$ino_after) and .so ($so_before->$so_after) replacements report inputs-changed"
