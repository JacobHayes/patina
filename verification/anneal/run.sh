#!/usr/bin/env bash
set -euo pipefail

# Run all Patina Anneal formal verification units in a single batch process.
#
# Environment overrides:
#   CARGO_ANNEAL        Path to cargo-anneal binary (default: cargo-anneal on PATH)
#   ANNEAL_LEAN         Optional --lean path (pinned Lean 4.35.0 binary)
#   ANNEAL_CAPTURE      Optional --capture path (anneal-rustc-capture binary)
#   ANNEAL_SYSROOT      Optional --sysroot path (pinned nightly rustc sysroot)
#   ANNEAL_JOBS         Concurrent units inside --batch (default: 4)
#   ANNEAL_RECEIPT_DIR  Optional directory to write per-unit Receipt v3 JSON files
#
# Any extra arguments are passed straight through to `cargo-anneal verify`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CARGO_ANNEAL="${CARGO_ANNEAL:-cargo-anneal}"
ANNEAL_JOBS="${ANNEAL_JOBS:-4}"

ARGS=(verify --batch-jobs "$ANNEAL_JOBS")
[[ -n "${ANNEAL_LEAN:-}" ]] && ARGS+=(--lean "$ANNEAL_LEAN")
[[ -n "${ANNEAL_CAPTURE:-}" ]] && ARGS+=(--capture "$ANNEAL_CAPTURE")
[[ -n "${ANNEAL_SYSROOT:-}" ]] && ARGS+=(--sysroot "$ANNEAL_SYSROOT")

MANIFEST="$SCRIPT_DIR/batch.json"
TMP_MANIFEST=""
cleanup() {
  if [[ -n "$TMP_MANIFEST" && -f "$TMP_MANIFEST" ]]; then
    rm -f "$TMP_MANIFEST"
  fi
}
trap cleanup EXIT

if [[ -n "${ANNEAL_RECEIPT_DIR:-}" ]]; then
  mkdir -p "$ANNEAL_RECEIPT_DIR"
  TMP_MANIFEST="$(mktemp "${TMPDIR:-/tmp}/patina-anneal-batch.XXXXXX.json")"
  python3 - "$SCRIPT_DIR" "$MANIFEST" "$ANNEAL_RECEIPT_DIR" "$TMP_MANIFEST" <<'PY'
import json, os, sys
script_dir, manifest_path, receipt_dir, out_path = sys.argv[1:5]
with open(manifest_path) as f:
    data = json.load(f)
for u in data["units"]:
    u["request"] = os.path.abspath(os.path.join(script_dir, u["request"]))
    u["receipt_out"] = os.path.abspath(os.path.join(receipt_dir, f"{u['id']}.receipt.json"))
with open(out_path, "w") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
  MANIFEST="$TMP_MANIFEST"
fi

exec "$CARGO_ANNEAL" "${ARGS[@]}" --batch "$MANIFEST" "$@"
