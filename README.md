# Patina

**Weather your code into a fine protective patina — before production does.**

Patina is a **deterministic simulation tester** for unmodified Linux programs. Hand it any compiled
binary or script — Rust, C/C++, Go, Python, or anything else, with no rebuild and no special
linking — and Patina runs it many times inside a lightweight sandbox. Each run is driven by a single
integer seed that deterministically decides thread scheduling, the virtual clock, randomness, disk
and network faults, machine crashes, and network partitions. The same seed produces the exact same
run, turning a once-in-a-thousand race, crash-recovery bug, or flaky CI test into one command you can
replay and debug under `gdb`.

Patina is experimental and runs on Linux `x86_64` and `arm64` (on macOS, run it in a Linux arm64 VM).

## When to use Patina

**Use Patina when a bug depends on timing, interleaving, or faults:**

- **Concurrency & scheduling bugs** — data races, deadlocks, lock-order inversions, and ordering bugs (every seed picks a new thread schedule; no flags needed).
- **Crash safety & durability** — missing `fsync`, torn or unpersisted writes, and broken recovery after power loss (`--faults crash` or exhaustive `--crash-points`).
- **Disk & network error handling** — short reads/writes, `EIO` and failed `fsync`, TCP resets, split packets, and UDP drops/duplication/reordering (`--faults disk`, `--faults net`).
- **Distributed systems & multi-machine failures** — multi-node clusters with network partitions, paused nodes, clock skew, and independent node crashes (`patina.toml` machines + `--faults net,partition,pause,clock,crash`).
- **Flaky tests** — reproduce intermittent failures deterministically, shrink the fault schedule with `patina minimize`, and stop right before the bug with `patina debug`.

**When not to use Patina:**

- Plain deterministic logic bugs that an ordinary unit test already catches.
- Host wall-clock benchmarking — Patina schedules one thread at a time on a virtual clock (use `patina inspect profile` and `--profile-cpu` for deterministic logical-time profiles and CPU flamegraphs instead).
- Programs that must talk to external hosts on the real internet — networking is isolated inside the simulation (run clients and servers together inside Patina).

## Get started in 2 minutes

### 1. Install

```sh
curl -fsSL https://github.com/JacobHayes/patina/releases/latest/download/install.sh | sh
```

This installs one static binary, `~/.local/bin/patina` (`--prefix DIR` for another place), and
runs `patina doctor`, which checks the host and prints the fix for anything missing; its last
line should read `this host can run patina`. Ubuntu 24.04 and later admit the sandbox only with
an AppArmor profile, installed once as root: the installer prints the command and runs it if
you agree. The release's Debian package installs `/usr/bin/patina` with its profile. From a
checkout, with Rust: `cargo install --locked --path crates/patina-cli`.

### 2. Run an unmodified binary

Give Patina any program and its arguments after `--`. `examples/quickstart` is a small Rust
program that runs three jobs on threads and checks their results come back in job order.

<!-- transcript first-run
dir: /tmp/patina/examples/quickstart
setup: mkdir -p target/debug && cp "$GUESTS/examples/jobs" target/debug/
skip: 2
-->
```sh
git clone https://github.com/JacobHayes/patina /tmp/patina
cd /tmp/patina/examples/quickstart && cargo build
patina run -- target/debug/jobs fixed
```

```text
ok (exit): the program exited 0
guest: exit 0
run directory: /tmp/patina/examples/quickstart/patina-out/run-0
replay: patina replay /tmp/patina/examples/quickstart/patina-out/run-0
```

### 3. Sweep seeds to find bugs

Now run 20 seeds of the version with the bug:

<!-- transcript first-sweep
dir: /tmp/patina/examples/quickstart
exit: 1
-->
```sh
patina sweep --seeds 1..20 -- target/debug/jobs
```

```text
new: failure exit: panicked at src/main.rs:N:N: assertion `left == right` failed: results out of job order; exit 101   (seed 1: patina replay /tmp/patina/examples/quickstart/patina-out/sweep/seed-1)
sweep: replaying the first seed of 1 finding
sweep: 167.3 KiB kept in /tmp/patina/examples/quickstart/patina-out/sweep
patina sweep: 20 runs, 11 findings in 1 group, 9 ok   (0.5s, 8 jobs)
outcomes: failure 11, ok 9

failure exit: panicked at src/main.rs:N:N: assertion `left == right` failed: results out of job order; exit 101
  11 of 20 runs   first: seed 1   replayed: identical
  example: panicked at src/main.rs:28:5: assertion `left == right` failed: results out of job order
  rerun:  patina run --seed 1 -- /tmp/patina/examples/quickstart/target/debug/jobs
  replay: patina replay /tmp/patina/examples/quickstart/patina-out/sweep/seed-1
  explain: patina inspect story /tmp/patina/examples/quickstart/patina-out/sweep/seed-1
```

Each group is one distinct bug: its normalized signature, how many seeds hit it, and the lowest
failing seed (already replayed once to confirm determinism).

### 4. Inspect, minimize, and debug

From any failing run directory (`RUNDIR`):

- **Read what happened:** `patina inspect story RUNDIR` prints the timeline of messages, disk operations, faults, crashes, and the stopping event.
- **Visualize interactively:** `patina inspect html --out report.html DIR` (or `patina inspect serve DIR`) opens an HTML dashboard for a single run or an entire sweep, with virtual-time swimlanes, CPU flamegraphs, and coverage.
- **Shrink the reproducer:** `patina minimize RUNDIR` drops and halves fault settings until only what is needed to trigger the bug remains.
- **Attach `gdb`:** `patina debug RUNDIR` replays the seed and freezes every thread just before the failing event.
- **Verify a fix:** re-run the group's `rerun:` command against your rebuilt binary, then re-run the same `patina sweep`.

### 5. Optional: catch silent bugs (exit 0)

Nonzero exits, panics, signals, deadlocks, and hangs are reported automatically. To catch silent
corruption or lost data when a program still exits 0, add either:

- **An external check script** (`--check 'CMD ARGS'`) that inspects stdout, final/post-crash files, or `patina inspect events` after each run ([`docs/guide/checks.md`](docs/guide/checks.md)), or
- **In-code SDK assertions & fault points** (`always!`, `sometimes!`, `buggify!`, `mark`) in Rust, C/C++, Go, or Python — inert outside Patina so they can ship in production ([`docs/guide/sdk.md`](docs/guide/sdk.md)).

## How it fits together

Patina's CLI uses a two-level command tree (`patina COMMAND --help` for options):

| Command | Purpose |
|---|---|
| `patina run` | Run a program once under a seed (`--seed`, `--faults`, `--check`, `--profile-cpu`) |
| `patina sweep` | Run many seeds in parallel and group findings (`--seeds`, `--crash-points`, `--cases`, `--known`) |
| `patina replay` | Re-run a recorded run directory and verify bit-for-bit determinism |
| `patina inspect` | Analyze, triage, profile, and export a run or sweep (`story`, `summary`, `profile`, `html`, `serve`, `trace`, `folded`, `events`, `tree`, `ops`, `dump`, `diff`, `check-ops`) |
| `patina minimize` | Drop and halve a failing run's fault settings to find a minimal reproducer |
| `patina debug` | Replay a run and pause under `gdb` just before the failing event |
| `patina recheck` | Re-run a `--check` script against kept runs without re-executing the program |
| `patina batch` | Persistent multi-core worker pool (NDJSON or binary IPC) for fuzzers and property-test drivers |
| `patina verify` | Run one seed under varied host conditions (CPU, ASLR, load) to verify determinism |
| `patina doctor` | Check host requirements (user namespaces, AppArmor, gdb) and print fixes |
| `patina guide` | Built-in offline documentation (`patina guide list`, `patina guide TOPIC`, `patina guide skill`) |

Black-box ELF edge coverage (`--coverage`) and runtime comparison logging (`--cmplog`) are enabled
by default on runs, sweeps, and batch pools (pass `--no-coverage` or `--no-cmplog` to turn them
off).

## Guides & examples

Run `patina guide` for the full offline documentation compiled into the binary (always matching
the version you run), or browse the same pages in `docs/guide/`:

| Goal | Guide | CLI |
|---|---|---|
| Full workflow from first run to triaged finding | [core.md](docs/guide/core.md) | `patina guide` |
| Defining failures, `--ok-exit`, and `--check` scripts | [checks.md](docs/guide/checks.md) | `patina guide checks` |
| Disk, network, memory, and path faults | [faults.md](docs/guide/faults.md) | `patina guide faults` |
| Crash consistency, `fsync` durability, and `--crash-points` | [crashes.md](docs/guide/crashes.md) | `patina guide crashes` |
| Thread scheduling, load-time points, and compute-point builds | [scheduling.md](docs/guide/scheduling.md) | `patina guide scheduling` |
| Multi-machine clusters, partitions, `ready`/`settle`, and `patina ctl` | [machines.md](docs/guide/machines.md) | `patina guide machines` |
| Sweeps, test suites (`--cases`), `--known` baselines, and `patina batch` | [sweeps.md](docs/guide/sweeps.md) | `patina guide sweeps` |
| Reading stories, minimizing, `gdb` debugging, and event logs | [failures.md](docs/guide/failures.md) | `patina guide failures` |
| 4-bucket profiling, HTML dashboards, CPU flamegraphs, coverage, and CmpLog | [profiling.md](docs/guide/profiling.md) | `patina guide profiling` |
| SDK assertions and `buggify` fault points (Rust, C/C++, Go, Python) | [sdk.md](docs/guide/sdk.md) | `patina guide sdk` |
| Host setup, Ubuntu AppArmor, containers, CI, and limits | [limits.md](docs/guide/limits.md) | `patina guide limits` |
| Every `patina.toml` configuration key | [config.md](docs/guide/config.md) | `patina guide config` |
| Every run outcome and exit status | [outcomes.md](docs/guide/outcomes.md) | `patina guide outcomes` |

- **[examples/](examples/README.md)** — nine small programs (Rust, C, Go, Python), one per bug class, with runnable commands and fixed variants.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — internals of the seccomp runtime, supervisor, load-time rewriter, and syscall model (for contributors).
- **Coding agents:** `patina guide skill ~/.agents/skills` (or the skills directory your agent reads) installs a lightweight skill that teaches the agent when to use Patina and to start from `patina guide`.
