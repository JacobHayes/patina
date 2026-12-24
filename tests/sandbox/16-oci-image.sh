# Local OCI `--image <oci-layout-dir|tar>` rootfs packaging: whiteouts, symlink safety,
# replay determinism, `--mount` overlays, and warm `patina batch` worker reuse.
# Expected time on arm64 runner: ~4s.
#@ tier=quick budget=30 slots=1
. "$(dirname "$0")/lib/common.inc"
out=$RUNS/oci-image
mkdir -p "$out"
rm -rf "${out:?}/work"
mkdir -p "$out/work"

# Run the dedicated release-profile integration test binary directly against our built patina.
PATINA_SCRATCH="$out/work" cargo test --quiet --release -p patina-cli --test oci_image -- --nocapture
echo "oci-image: OCI layout dir + tar rootfs + whiteouts + replay + warm batch reuse ok"
