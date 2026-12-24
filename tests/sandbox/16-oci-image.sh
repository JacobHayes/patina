# Local OCI `--image <oci-layout-dir|tar>` rootfs packaging: whiteouts, `--mount` overlays,
# `patina replay`, and warm `patina batch` worker reuse.
# Expected time on arm64 runner: ~1s.
#@ tier=quick budget=30 slots=1
. "$(dirname "$0")/lib/common.inc"
out=$RUNS/oci-image
rm -rf "${out:?}"
mkdir -p "$out/cache" "$out/overlay"
export XDG_CACHE_HOME="$out/cache"

# Build a minimal OCI image layout (gzip base layer with /bin/sh + libs, plain upper layer with
# explicit & opaque whiteouts) and a plain .tar rootfs using only python3 stdlib.
python3 -I - "$out" <<'PY'
import gzip, hashlib, io, json, os, platform, shutil, subprocess, sys, tarfile

out = sys.argv[1]
arch = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]

def collect_bin_and_libs(exe):
    paths = set()
    real = os.path.realpath(exe)
    paths.add((exe, real))
    ldd = subprocess.check_output(["ldd", real], text=True)
    for line in ldd.splitlines():
        parts = line.split()
        for tok in parts:
            if tok.startswith("/") and os.path.exists(tok):
                paths.add((tok, os.path.realpath(tok)))
    return sorted(paths)

def add_file(tf, arcname, data, mode=0o644):
    ti = tarfile.TarInfo(arcname.lstrip("/"))
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = 0
    tf.addfile(ti, io.BytesIO(data))

def add_symlink(tf, arcname, target):
    ti = tarfile.TarInfo(arcname.lstrip("/"))
    ti.type = tarfile.SYMTYPE
    ti.linkname = target
    ti.mode = 0o777
    ti.mtime = 0
    tf.addfile(ti)

def build_base_tar(extra_files):
    buf = io.BytesIO()
    seen = set()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for guest_p, real_p in collect_bin_and_libs("/bin/sh"):
            gp = guest_p.lstrip("/")
            rp = real_p.lstrip("/")
            if rp not in seen:
                seen.add(rp)
                with open(real_p, "rb") as f:
                    add_file(tf, rp, f.read(), os.stat(real_p).st_mode & 0o777)
            if gp != rp and gp not in seen:
                seen.add(gp)
                add_symlink(tf, gp, "/" + rp)
        for name, data in extra_files.items():
            add_file(tf, name, data, 0o644)
    return buf.getvalue()

# 1. OCI layout directory
oci = os.path.join(out, "oci")
blobs = os.path.join(oci, "blobs", "sha256")
os.makedirs(blobs, exist_ok=True)
with open(os.path.join(oci, "oci-layout"), "w") as f:
    json.dump({"imageLayoutVersion": "1.0.0"}, f)

l1_raw = build_base_tar({
    "etc/app/mode": b"mode=prod\n",
    "etc/app/secret": b"removed\n",
    "opt/data/old": b"stale\n",
})
l1_gz = gzip.compress(l1_raw, mtime=0)
l1_sha = hashlib.sha256(l1_gz).hexdigest()
open(os.path.join(blobs, l1_sha), "wb").write(l1_gz)

l2_buf = io.BytesIO()
with tarfile.open(fileobj=l2_buf, mode="w") as tf:
    add_file(tf, "etc/app/.wh.secret", b"")
    add_file(tf, "opt/data/fresh", b"fresh\n")
    add_file(tf, "opt/data/.wh..wh..opq", b"")
l2_raw = l2_buf.getvalue()
l2_sha = hashlib.sha256(l2_raw).hexdigest()
open(os.path.join(blobs, l2_sha), "wb").write(l2_raw)

manifest = json.dumps({
    "schemaVersion": 2,
    "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "layers": [
        {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": f"sha256:{l1_sha}", "size": len(l1_gz)},
        {"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{l2_sha}", "size": len(l2_raw)},
    ],
}).encode()
m_sha = hashlib.sha256(manifest).hexdigest()
open(os.path.join(blobs, m_sha), "wb").write(manifest)

index = json.dumps({
    "schemaVersion": 2,
    "manifests": [{
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "digest": f"sha256:{m_sha}",
        "size": len(manifest),
        "platform": {"os": "linux", "architecture": arch},
    }],
}).encode()
open(os.path.join(oci, "index.json"), "wb").write(index)

# 2. Plain .tar rootfs
tar_bytes = build_base_tar({"opt/app/banner.txt": b"from-tar\n"})
open(os.path.join(out, "rootfs.tar"), "wb").write(tar_bytes)
PY

script='set -e; test ! -e /etc/app/secret; test ! -e /opt/data/old; read -r a < /etc/app/mode; read -r b < /opt/data/fresh; echo "$a:$b"'

# Cold run + replay
"$PATINA" run --seed 7 --out "$out/run-oci" --image "$out/oci" -- /bin/sh -c "$script" >/dev/null
got=$(tr -d '\n' < "$out/run-oci/boot-1/stdout")
[ "$got" = "mode=prod:fresh" ] || die "unexpected oci stdout: $got"
cold_digest=$(jq -r .digest "$out/run-oci/result.json")

"$PATINA" replay "$out/run-oci" --out "$out/replay-oci" >/dev/null

# Warm batch worker reuse (5 runs on 1 worker must match cold digest)
printf '{"id":1,"seed":7}\n{"id":2,"seed":7}\n{"id":3,"seed":7}\n{"id":4,"seed":7}\n{"id":5,"seed":7}\n' \
    | "$PATINA" batch -j 1 --image "$out/oci" -- /bin/sh -c "$script" > "$out/batch.ndjson"
bad=$(jq -r --arg d "$cold_digest" 'select(.outcome != "ok" or .digest != $d)' "$out/batch.ndjson")
[ -z "$bad" ] || die "batch digest mismatch: $bad"

# Plain .tar rootfs + --mount overlay inside image directory
printf 'from-mount\n' > "$out/overlay/extra.txt"
"$PATINA" run --seed 3 --out "$out/run-tar" --image "$out/rootfs.tar" \
    --mount "$out/overlay":/opt/app/extra \
    -- /bin/sh -c 'read -r a < /opt/app/banner.txt; read -r b < /opt/app/extra/extra.txt; echo "$a+$b"' >/dev/null
got_tar=$(tr -d '\n' < "$out/run-tar/boot-1/stdout")
[ "$got_tar" = "from-tar+from-mount" ] || die "unexpected tar stdout: $got_tar"

echo "oci-image: OCI layout dir + tar rootfs + whiteouts + replay + warm batch reuse ok"
