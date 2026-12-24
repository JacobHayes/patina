# `ephyra-patina`

Ephyra-to-Patina bridge for coverage-guided, fault-aware joint workload and environment search.

## How Ephyra and Patina Work Together

`ephyra-patina` connects [Ephyra](https://github.com/JacobHayes/ephyra)'s structure-aware property search and shrinking engine directly to a persistent `patina batch` worker pool over compact binary IPC (`patina-batch-proto`):

- **`EphyraPatinaDriver` (alias for `PatinaDriver`)** — spawns and manages a persistent `patina batch` worker pool (stdio pipes or `--ipc unix:<path>`), fetches static dictionary tokens once at startup, runs `check_joint(...)`, and cleanly shuts the pool down.
- **Joint workload + environment search (`PatinaEnv`, `PatinaEnvSpec`, `JointGen`)** — composes any Ephyra workload generator `Gen<W>` with Patina's deterministic environment controls `(env_seed, fault_classes, fault_rates, buggify, lean_log)`. Supports workload-only, environment-only, and joint mutations, 2-parent cross-splicing `(w_a, env_b)`, and environment-first shrinking (dropping unnecessary faults before minimizing the workload).
- **Multi-lane feedback with strict key domain separation** — routes every Patina feedback channel into Ephyra without hash collisions:
  - ELF edge coverage (`--coverage=new`) -> `Lane::Code` (`DOMAIN_CODE`)
  - Patina SDK sites/failures, injected-fault keys, and preemption interleaving keys -> `Lane::Frontier` (`DOMAIN_SDK_SITE`, `DOMAIN_SDK_FAIL`, `DOMAIN_FAULT_KEY`, `DOMAIN_INTERLEAVING_KEY`)
- **Static auto-dictionary + live runtime CmpLog feedback** — attaches Patina's static ELF auto-dictionary tokens (`BatchPool::fetch_dict`) to Ephyra's `Config` before run #1, and ingests runtime comparison operands (`--cmplog` -> `resp.cmplog_tokens`) live via `Run::add_dictionary_tokens` so runtime-derived tokens immediately flow into `Source::token()`.
- **Parallel workers with `--shared-virgin`** — `BatchPoolConfig { jobs: N, shared_virgin: true, .. }` (default `true`) shares a single atomic virgin map across `-j N` workers so each novel ELF edge is reported once across the entire pool, while `BatchRequest::no_mark_virgin` allows read-only probing (`run_batch` fans out across `-j N` workers; `check_joint` evaluates one candidate at a time).

## Quickstart

Build the `patina` binary once:

```bash
cargo build --release -p patina-cli --bin patina
```

### Run the guided bug-hunt example

`examples/guided_bug_hunt.rs` compiles `examples/protocol_gate.c` — a small C guest with three stages:
1. **Stage 1 (`HELLO`)**: static `.rodata` literal cracked via Patina's static auto-dictionary.
2. **Stage 2 (`SYNC42`)**: XOR-obfuscated at compile time (absent from `.rodata`), discovered live via Patina's runtime `--cmplog` hooks.
3. **Stage 3 (`/work/commit.log` + `fsync`)**: unhandled disk/fsync error that calls `abort()` only when Patina injects a disk fault via `PatinaEnv`.

Run it end-to-end:

```bash
cargo run --release -p ephyra-patina --example guided_bug_hunt
```

`EphyraPatinaDriver::check_joint` cracks both gates, triggers the disk-fault crash in under a hundred executions, and prints the shrunk counterexample.

### Run the unit + live end-to-end test suite

```bash
cargo test -p ephyra-patina --locked
```

This runs both the unit tests in `src/driver.rs` and the live integration tests in `tests/end_to_end.rs` (auto-dictionary + ELF edge coverage + runtime CmpLog + joint fault bug hunt, plus `-j 4 --shared-virgin` cross-worker edge deduplication over binary Unix socket IPC).

If your `patina` binary is in a custom location, point `PATINA_BIN=/path/to/patina` at it.
