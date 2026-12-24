# Unit tests of the whole workspace (supervisor scheduler, signal queues, materialiser and
# durability rules, proto), no guest; and the CLI's integration tests (tests/log_addresses.rs:
# one small run, no runtime address in its boundary log). ./check builds them; this runs them.
#@ tier=quick budget=60 slots=1.5
. "$(dirname "$0")/lib.inc"
cd "$HERE/../.."
PATINA_BIN="$PATINA" cargo test --release --quiet --lib --bins --tests -p patina-proto -p patina-rules -p patina-cli -p patina-dst -p patina-batch-proto -p ephyra-patina 2>&1
cargo test --release --quiet --lib --tests -p patina-dst --features enforce 2>&1
