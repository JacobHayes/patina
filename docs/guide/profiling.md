# Profiling: attribution, CPU flamegraphs, traces, coverage and CmpLog

Patina can profile any unmodified Linux program deterministically without relying on host
performance counters (`perf_event_open` is not needed, so profiling works inside unprivileged
containers). Every profile metric is derived either offline from a run directory or from
deterministic sidecars that never change the boundary log or the schedule.

**When to use what:**

- **Understand where a run spent time, I/O, or memory:** run `patina inspect profile RUNDIR`, `patina inspect html`, or `patina inspect serve` on any existing run or sweep (zero extra overhead during the run).
- **Find hot functions in guest code:** re-run or replay with `--profile-cpu` and open the flamegraph via `patina inspect html` or `patina inspect folded`.
- **Guide fuzzers and seed search:** black-box ELF edge coverage (`--coverage`) and comparison logging (`--cmplog`) are **on by default** on every run, sweep, and batch pool.

## Profiling any existing run (`patina inspect profile`)

Any run directory already records syscalls, virtual timestamps, blocking waits, memory mappings,
and injected faults in `boundary.log`. Run `patina inspect profile RUNDIR` after the fact with zero
overhead during the run:

<!-- no-run profile-formats: example invocations against an existing run directory -->
```sh
patina inspect profile patina-out/run-1
patina inspect profile patina-out/run-1 --format json
patina inspect trace --out trace.json patina-out/run-1
patina inspect html --out report.html patina-out/run-1
```

`patina inspect profile` attributes every run into four decoupled buckets so slow runtime intercepts
never masquerade as slow guest code:

| Bucket | What it measures |
|---|---|
| Guest user compute | Deterministic compute-point events outside `patina-rt` |
| Logical I/O and syscalls | Exact syscall counts, read/write/network byte volumes, fsyncs, futexes, and faults |
| Modeled virtual latency | Virtual clock breakdown (`compute`, `io`, `fsync`, `futex`, `net`, `sleep`, `memory`, `fault`) plus deterministic p50/p95/p99/max tail latency |
| Patina runtime tax | Wall-clock time and host intercept overhead, isolated from guest virtual time |

The memory section tracks `mmap`, `munmap`, `mremap`, and `brk` deltas over virtual time,
reporting peak mapped bytes, allocation counts, and top allocations.

### Formats and local dashboard server

| Command | Output |
|---|---|
| `patina inspect profile PATH --format text` | Human-readable four-bucket report (the default), top syscalls, memory peak, tail latencies, and top CPU functions |
| `patina inspect profile PATH --format json` | Structured machine-readable profile JSON |
| `patina inspect trace RUNDIR --out FILE` | Perfetto / Chrome Trace Event JSON (`traceEvents` with virtual microsecond timestamps, thread lanes, faults, and a `guest_memory_bytes` counter track) |
| `patina inspect folded RUNDIR --out FILE` | Standard collapsed stack lines (`main;parse;hash 4200`) for flamegraph tools |
| `patina inspect html PATH --out FILE` | Self-contained, zero-CDN interactive HTML dashboard (virtual-time swimlane canvas, click-to-zoom CPU flamegraph, memory chart, tail-latency chart, coverage summary, and embedded JSON/trace download buttons) |
| `patina inspect serve PATH --addr ADDR` | Serve the interactive HTML dashboard locally (default `127.0.0.1:8080`, or `--addr 0.0.0.0:9090`), exposing `/`, `/profile.json`, and `/trace.json` |

### Profiling a sweep or campaign directory

Point `patina inspect html` or `patina inspect serve` (or `patina inspect profile`) at a sweep
directory (a directory containing `report.json` or run subdirectories) to inspect the whole
campaign:

<!-- no-run profile-sweep: example sweep dashboard and local server commands -->
```sh
patina inspect html --out sweep.html patina-out/sweep
patina inspect serve patina-out/sweep
```

The sweep dashboard shows the outcome breakdown, grouped findings with copyable `patina replay`
and `patina run` commands, per-seed virtual duration and syscall/fault distribution charts, and a
searchable, sortable seed table.

## Deterministic compute-point CPU flamegraphs (`--profile-cpu`)

Pass `--profile-cpu` (default interval: every 1000 compute events) or `--profile-cpu=N` to
`patina run`, `patina replay`, `patina verify`, `patina sweep`, or `patina batch`:

<!-- no-run profile-cpu: example CPU flamegraph capture against a user program -->
```sh
patina run --seed 7 --profile-cpu=200 -- ./app
patina inspect folded patina-out/run-7 > stacks.folded
patina inspect html --out profile.html patina-out/run-7
```

At every N-th deterministic compute point, the runtime walks the guest frame-pointer chain
(compile C/C++/Rust guests with frame pointers kept, such as `cc -fno-omit-frame-pointer`),
filters out any address inside `patina-rt`, and appends raw stack samples and mapped image load
biases to `boot-K/cpu_profile.bin`.

- Same seed gives bit-for-bit identical `cpu_profile.bin` and `patina inspect folded RUNDIR` output across runs.
- `boundary.log` and the run digest are completely unchanged: you can enable `--profile-cpu` on
  `patina replay RUNDIR --profile-cpu=200` to capture a CPU flamegraph of an existing run without
  re-searching for the seed.
- `patina inspect profile` resolves guest addresses offline against `.symtab` and `.dynsym` of the mapped
  ELF binaries.

## Black-box ELF-rewriter edge coverage (`--coverage`, on by default)

Black-box control-flow edge coverage is **enabled by default** on `patina run`, `patina replay`,
`patina verify`, `patina sweep`, and `patina batch` without recompiling the binary. Pass
`--no-coverage` to turn it off (in `patina batch`, `--coverage=off` also disables it).

<!-- no-run profile-coverage: example edge-coverage capture against a user program -->
```sh
patina run --seed 1 -- ./app
jq '.coverage' patina-out/run-1/result.json
```

When coverage is active, Patina's load-time ELF rewriter instruments branch and call sites to
update a shared 1 MiB (1,048,576-slot) edge bitmap with saturating byte counters and sequential
per-image ordinals (zero intra-image hash collisions up to 1,048,576 edges). At the end of the run,
Patina hashes each hit edge with its log2 hit-count bucket and emits a `coverage` object in
`result.json` and in `patina batch` responses:

- `edges_hit`: number of distinct bitmap slots hit
- `total_hits`: sum of saturated hits across slots
- `edge_hashes`: sorted FNV-1a hashes of `(edge_index, hit_bucket)` for coverage-guided fuzzers
- `map_size`: bitmap capacity in slots (`1048576`)
- `instrumented_sites`: static denominator of instrumented branch/call sites across filtered ELF images
- `sites_hit`: number of instrumented sites executed at least once (`site_coverage_pct` = `sites_hit / instrumented_sites * 100`)
- `images`: per-image breakdown (`path`, `sha256`, `instrumented_sites`, `sites_hit`, `site_coverage_pct`)

**Offline symbol, DWARF source-file, and diff-targeted coverage (`patina inspect coverage`).**
Each run directory also stores exact per-image site hits in `coverage.bin`. Use
`patina inspect coverage` on a single run directory or a sweep directory (which unions hit sites
across all runs) to break down relative coverage by image, `.symtab`/`.dynsym` symbol, and DWARF
`.debug_line` source file — or restrict to changed files with `--diff`:

<!-- no-run inspect-coverage: example relative coverage breakdown on a run or sweep directory -->
```sh
patina inspect coverage patina-out/run-1
patina inspect coverage patina-out/sweep --by file --format json
git diff main | patina inspect coverage patina-out/sweep --diff -
```

**Filtering images (`--coverage-filter`).** By default (`sut-only`), coverage instruments the
program and its non-system libraries while excluding standard system libraries so coverage signal
stays focused on your code. Use `--coverage-filter SPEC` (or `[run] coverage-filter = "SPEC"` in
`patina.toml`) with comma-separated globs (`!pattern` excludes, `*` instruments every mapped ELF
image).

**In `patina batch`.** Coverage defaults to `--coverage=new`, which tracks a virgin bitmap and
emits only newly-discovered edges per run (`--coverage=full` emits all hit edges every run;
`--shared-virgin` shares one atomic virgin map across `-j N` workers and defaults to on when
`-j > 1` and `--coverage=new`, with `--no-shared-virgin` to opt out).

## Runtime comparison logging (`--cmplog`, on by default)

Comparison logging (`--cmplog`) is **enabled by default** on `patina run`, `patina replay`,
`patina verify`, `patina sweep`, and `patina batch`; pass `--no-cmplog` to disable it.

Patina's load-time rewriter captures runtime comparison operands (magic constants, integer
comparisons, and byte comparisons) into compact tokens without requiring recompilation. In
`patina batch`, captured tokens are returned in each response's `cmplog_tokens` field alongside
static auto-dictionary tokens from `{"op": "dict"}` (`patina guide sweeps`), helping
coverage-guided fuzzers solve narrow branches and multi-byte checks.
