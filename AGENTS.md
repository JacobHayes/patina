# Agent guidance

Patina runs an unmodified Linux program (x86_64 or arm64) under a seed that decides scheduling, time,
randomness, faults and crashes. This file is what a builder needs: where things are, how to
check and land, and the rules that hold everywhere.

## Documents

| Document | For |
|---|---|
| [README.md](README.md) | users: what it is, install, first run, then `patina guide` |
| [docs/guide/](docs/guide/core.md) | users: the guide `patina guide [TOPIC]` prints, embedded in the binary |
| [ARCHITECTURE.md](ARCHITECTURE.md) | maintainers: how it works, each part pointing at its module; limits |
| [examples/README.md](examples/README.md) | one small program per kind of bug |

Flags and commands: `patina --help --format json` is the source of truth (`cli.rs`, which
the parser reads too). Docs describe the present; history is in git. A change to behaviour
updates the docs in the same commit.

User guidance is `docs/guide/*.md`, embedded at build and printed by `patina guide`; `./check docs`
runs its commands and checks every name in it against `patina --help --format json`.
The skill, `skills/patina/SKILL.md` (written by `patina guide skill`), only points agents to `patina
guide`: it names no option but `--help`, and no key, so it should almost never change.

## Layout

- `crates/patina-proto`: what the runtime and supervisor agree on (no_std).
- `crates/patina-rt`: the in-guest runtime, its own workspace, built for the host's bare target
  (`x86_64-unknown-none`, `aarch64-unknown-none-softfloat`) by `crates/patina-cli/build.rs` and
  embedded in the binary. What differs by architecture (entry, the syscall stub, the signal
  frame, the clone trampoline, instruction sites, the spin probe's stepper, the guest copy) is
  in `src/arch/<arch>/`, both exporting the same names (`src/arch/mod.rs`).
- System call numbers by name: `proto::nr` (generated, one table per architecture); structure
  layouts and flags that differ by architecture: `proto::abi`; arm64's successor decoder and
  signal-frame records: `proto::step`, `proto::sigrec` (tested on every host).
- `crates/patina-cli`: the `patina` binary: launcher, supervisor, CLI.
- SDKs: `crates/patina` (Rust), `sdk/c/patina.h`, `go/patina`, `sdk/python/patina.py`.
- `tests/AREA/*.sh`: check scripts; `tests/guests/`: the programs they run. A script marked
  `arch=x86_64` in its `#@` line is skipped on other machines (`tests/run.py`): x86-only
  instructions, a seed found on x86_64, and evidence scripts not yet run on arm64; each says why in its header.
- `examples/`: small programs, one bug each; `testbeds/pubsub`: a larger tokio program for the release tier.

Host: Linux x86_64 or arm64 (arm64: ARCHITECTURE "Limits"), `jq` for the check scripts, unprivileged user namespaces
(`patina doctor` says what is missing, and on Ubuntu 24.04 and later prints the AppArmor
profile command). rustup installs the pinned toolchain; mise
supplies Go. arm64 changes are developed against a Linux arm64 VM and accepted on the hosted
arm runner (`check-arm64`). On hosts that restrict unprivileged user namespaces, dev builds need
a profile for the paths they run from (`patina doctor` prints it); a copy run from elsewhere
(a scratch directory, an install prefix) is refused there until its path has one.

## Checks and landing

- **Tiers**: `quick` gates every landing (target 5 minutes on the arm64 runner, fails above 10);
  `./check changed` (or `mise run check-fast`) runs only the `quick` scripts for areas touched
  since `origin/main` for fast local iteration; `./check AREA` runs an area's quick and `area`
  scripts while working on it; `release` gates a release and runs nightly (examples at 200 seeds,
  a determinism matrix, F2, pubsub, the machine, signal, mapping and rewrite sweeps, install,
  doctor, replay; fails above 10 minutes); `evidence` is by hand.
  `./check list` shows every script; each tier run ends with its time and share of the ceiling.
  The nightly also runs every area (`./check areas`) on both architectures, apart from the release
  job; a red area fails the nightly, whose result `scripts/land` prints first. Fix it forward.
- **Quick scripts are smoke checks of seconds**: per area the cheapest check that catches a gross
  break, on a seed or two. Sweeps over many seeds, planted-bug matrices and `verify --vary`
  repetitions go in `area` or `release` (or run fuller there: scripts see `CHECK_TIER`). A new
  quick script states its expected time on the arm64 runner in its header.
- **The gate is `mise run check`**: fmt, release-profile clippy `-D warnings`, `tests/lint.py`,
  `./check quick`; CI runs it on x86_64 (`check-x86_64`) and arm64 (`check-arm64`). **Land with
  `scripts/land BRANCH`** (`--dry-run` first; supports both `jj` and `git`): it rebases, runs the
  gate, pushes BRANCH, needs both jobs green on the first attempt, fast-forwards `main` and
  deletes BRANCH. Never move `main` by hand.
- **A check tests the build it just made.** `./check` stops on a failed patina or guest build;
  `tests/run.py` prints the build under test and refuses a binary older than its sources. A
  planted break that does not compile proves nothing unless the check failed on it.
- **Scripts run strict.** `tests/run.py` runs every check script under `bash -euo pipefail`
  (`inherit_errexit`) whatever its first line; every other script says `set -euo pipefail;
  shopt -s inherit_errexit` (`install.sh` and `examples/checks/` stay POSIX `sh`, `set -eu`).
  An expected failure is written out (`if ! cmd`, `cmd || [ $? = 1 ]`, `st=0; cmd || st=$?`);
  `tests/lint.py` rejects what strict mode cannot see: `|| true` on a pipe or a captured value,
  a negated pipe, `$(...)` that `[ ]` passes on failure, `rm -r "$VAR"` without `:?`, plain `sh`.
- **Doc transcripts are checked.** A fenced block in README.md, docs/guide/*.md or
  examples/README.md that shows what a command prints carries `<!-- transcript NAME ... -->`
  (or `<!-- no-run NAME: REASON -->`) and runs in the quick tier (a sweep of many runs is
  `release-only`): exactly on the kind of host its numbers were written on, with numbers as N
  elsewhere (`tests/docs/transcripts.py` says how to mark one). A doc change that shows output
  passes `./check docs` (`./check release` for a release-only block; `scripts/land` runs only the
  release-only blocks when `README.md`, `docs/` or `examples/` changed).
- **Evidence is never a gate.** A claim shown by volume (many seeds, a matrix, a soak) is a
  `tests/AREA/evidence-*.sh` script run once by hand (`./check evidence NAME`); its numbers go
  in the commit message or the report that asked for them, not a document. A claim in the user
  docs is an executed transcript, or it is not made. Nothing in quick, an area or CI calls it.
- **Budgets are fixed by cutting.** Over budget, shrink a script or move it to `area`. Never
  raise a budget, add a shard or add a retry. No script re-runs another area's scripts.
  A script killed over its budget leaves `hang.txt` in its kept run directory (`tests/hang.py`:
  its processes and threads at the kill, and the last records of each run it left unfinished).
  `tests/run.py` scales budgets and the ceiling by a calibration factor in [1x, 3x] (from host
  load locally, or a lightweight probe on CI / `CHECK_CALIBRATE=1`; printed in the summary).
- **A planted bug is searched for, not counted.** How many seeds of a fixed range find a bug
  moves with the build, the host's interpreters and the seeds, so no test asserts a find rate
  or a mid-range count over seeds. Search seeds until the first finding within a generous
  bound (`find_bug` in `tests/machines/lib.inc`, `--max-findings 1`), then assert facts about that
  run (its class, an identical replay); or assert at least one of N where a miss is
  astronomically unlikely; and the correct version is clean on every seed it runs.
- Every script declares `#@ tier=TIER[,TIER] budget=SECONDS slots=N` (and `arch=MACHINE` when
  it runs on one architecture only) and must fail on a planted break: show it red, then green.
  `slots` is the CPUs it keeps busy (`tests/run.py` prints each script's CPU time; slots = CPU
  over wall on the arm64 runner, to the half), so the runner packs the tier onto the cores.
- **No wall clock, fixed sleeps or pinned seeds in tests** (`tests/lint.py`): assert virtual
  time, poll for the condition, search a seed range. An exception says why on its line.
- Builders run under a resource wrapper (memory cap, CPU weight, a scratch-size cap) and delete
  their scratch at hand-back; sweeps keep only failures.

A run that differs between repeats of one seed is a determinism bug until proven otherwise:
find it, never retry it.

### Test inputs

What only Patina's own tests change is an environment variable `PATINA_TEST_<NAME>`, and nothing
else: no flag, config key or fault key, and no mention in `--help` or the user docs. Unset,
nothing changes. Those that set the run's configuration land in `run.json`, so a replay or a
`rerun:` line needs none (`config::test_inputs`); `1`/`0` or `true`/`false` for a switch.

| Variable | Sets | Why a test needs it |
|---|---|---|
| `STALL_MS` | CPU time a thread computes alone before `compute-stall` (default 10000) | stall tests reach one in 1 s, not 10 |
| `PAUSE_POINTS` | `0`: a spin hint is not a scheduling point | a spin with a hint must be able to stall, to test what else ends it |
| `SPIN_PROBES` | `0`: no spin probes | stall and probe tests compare runs with probes and without |
| `EMULATE_RNDR` | arm64: answer `RNDR` from the seed on a host without it | the instruction's path is tested on runners that lack it |
| `COMPUTE_WALK` | load-time points: the longest walk, `W` or `A..B` (default 2..64) | walk tests fix a length to reach a window or to compare lengths |
| `RT` | a runtime file instead of the embedded one | runtime development and benchmarks run a runtime built apart |
| `TIMING` | print the launcher's start-up times | the start-up benchmark reads them |
| `STDIO_MAX` | bytes of guest stdout or stderr kept before `output-limit` (default 1 GiB) | the limit test reaches it with 100 kB |
| `PARALLEL`, `LOAD_THREADS`, `SWEEP_JOBS` | `verify --vary` parallel's width, load's threads, default `sweep -j` cap | the test runner shares the host's CPUs among many scripts |
| `TIME_GAP_S` | `verify --vary time`'s wait (default 61 s) | the quick tier cannot wait a minute |
| `VERIFY_PRUNE` | delete each `verify` run directory once judged | a long soak would fill the disk |
| `KEEP_NONE` | `1`: a sweep keeps no run's logs | benchmarks would fill the disk |
| `PAGE_SIZE` | doctor's page size | the refusal of a host with other pages is tested on a 4 KiB host |
| `OPLOG_CORRUPT` | corrupt the op log | the corrupt-log path is reached no other way |
| `REPLAY_PERTURB` | perturb a replay | replay's divergence check needs a replay that diverges |

`tests/run.py` sets `PATINA_SCRATCH` for unit tests and scripts (scratch space), not a patina
input.

## Releasing

`scripts/release X.Y.Z NOTES_FILE` (`--dry-run` first) is the release: from a clean working
copy on `main@origin` it bumps every pin of the current version, lands the bump with
`scripts/land`, pushes the tag `vX.Y.Z`, waits for `.github/workflows/release.yml` (the release
tier on both architectures, the builds and installs, then publish and the Go SDK's
`go/patina/vX.Y.Z` tag), checks the published files against `SHA256SUMS` and this host's binary's
version, and sets the release notes from NOTES_FILE. Don't ask proxy.golang.org for a version
before its `go/patina/` tag exists: it caches the miss. The crates.io SDK is `scripts/publish.sh`,
by hand.

## Rules

- **Fail closed.** An effect Patina does not control is a refusal or a named stop, never a
  silent pass-through to the host.
- **Structure before tests.** Make the bad state unrepresentable first; then a lint; then a
  behavioural test. Never scan or patch source text in a test, and never assert wording or
  counts of docs (the one exception: `./check docs`, our docs' transcripts against our tool).
- **Enforcement earns its cost.** Every test and gate is code to maintain; protect what is
  likely, costly and silent, with the smallest mechanism.
- **Detection before fixes.** A new bug class gets a check that fires before the fix lands.
- **No cruft.** No aliases, compatibility paths or engine flags; migrate every caller and doc
  in the same change.
- **The core is guest-agnostic.** No program-specific names or branches in `crates/`.
- **New surface needs a program that needs it**: the stop it hit and a small reproducer.
  Outside that, the answer is a clear refusal. A system call's pointer arguments are
  described in its table row (`ins`, `outs`, `refs`): the runtime refuses those that point
  into its own region.
- Shell scripts fail loudly and never pass vacuously. Quote durations only when measured.
