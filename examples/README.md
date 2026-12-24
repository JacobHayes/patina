# Examples

Nine small programs, each with one bug that ordinary runs rarely hit, and the one `patina`
command that finds it. Each builds with its own language's tool and nothing else. Run the
commands from the repository root. Each program takes `fixed` as its first argument to run
without the bug; the same sweep with `fixed` added at the end is `ok` on every seed.

A sweep directory holds one sweep: running the same command again runs only what is missing,
and running it with `fixed` added (or after a rebuild) replaces the old runs.

The commands are the same on x86_64 and arm64. The output below is x86_64's, from a checkout
at `/tmp/patina` (as in the README's first run); seeds are per architecture, so on arm64 the
same sweeps find each bug on another number of seeds.

## quickstart (Rust): a race found by scheduling

Three jobs run on threads; their results must come back in job order. They come back in the
order the threads finished.

<!-- transcript quickstart
setup: rm examples/quickstart && mkdir -p examples/quickstart/target/debug && cp "$GUESTS/examples/jobs" examples/quickstart/target/debug/
skip: 1
exit: 1
-->
```sh
cargo build --manifest-path examples/quickstart/Cargo.toml
patina sweep --seeds 1..20 --out patina-out/quickstart -- examples/quickstart/target/debug/jobs
```

```text
...
patina sweep: 20 runs, 11 findings in 1 group, 9 ok   (0.5s, 8 jobs)
outcomes: failure 11, ok 9

failure exit: panicked at src/main.rs:N:N: assertion `left == right` failed: results out of job order; exit 101
  11 of 20 runs   first: seed 1   replayed: identical
  example: panicked at src/main.rs:28:5: assertion `left == right` failed: results out of job order
  rerun:  patina run --seed 1 -- /tmp/patina/examples/quickstart/target/debug/jobs
  replay: patina replay /tmp/patina/patina-out/quickstart/seed-1
  explain: patina inspect story /tmp/patina/patina-out/quickstart/seed-1
```

## ledger (Rust, SDK): a rare path found by a fault point

`commit` has a batch path, marked with `buggify!`, that swaps two entries; `always!` says the
ledger stays sorted. `--faults buggify` lets the seed take that path.

<!-- transcript ledger
setup: rm examples/ledger && mkdir -p examples/ledger/target/release && cp "$GUESTS/examples/ledger" examples/ledger/target/release/
skip: 1
exit: 1
-->
```sh
cargo build --release --manifest-path examples/ledger/Cargo.toml
patina sweep --seeds 1..20 --faults buggify --out patina-out/ledger -- examples/ledger/target/release/ledger
```

```text
...
patina sweep: 20 runs, 4 findings in 1 group, 16 ok   (0.2s, 8 jobs)
outcomes: ok 16, violation 4

violation always: ledger-sorted: after N
  4 of 20 runs   first: seed 1   replayed: identical
  example: ledger-sorted: after 2
  attribution: buggify-triggered (seed 1 passes with --faults none)
  buggify fired (seed 1): batch-commit (4x); last before failure: batch-commit (seq 80)
  buggify in every failing run: batch-commit
  rerun:  patina run --seed 1 --faults buggify -- /tmp/patina/examples/ledger/target/release/ledger
  replay: patina replay /tmp/patina/patina-out/ledger/seed-1
  explain: patina inspect story /tmp/patina/patina-out/ledger/seed-1
```

## journal-py (Python, SDK): a short write found by disk faults

The program appends 200 entries with `os.write` and ignores the count it returns. The SDK's
`Always` checks the file read back.

<!-- transcript journal-py
exit: 1
-->
```sh
patina sweep --seeds 1..20 --faults disk --out patina-out/journal-py \
  --mount examples/journal-py:/guest --mount sdk/python:/sdk --env PYTHONPATH=/sdk \
  -- python3 /guest/journal.py
```

```text
...
patina sweep: 20 runs, 14 findings in 1 group, 6 ok   (1.1s, 8 jobs)
outcomes: ok 6, violation 14

violation always: journal-intact: N bytes
  14 of 20 runs   first: seed 2   replayed: identical
  example: journal-intact: 6999 bytes
  faults in every failing run: fs-short      in none: fs-error, fsync-error
  attribution: fault-triggered (seed 2 passes with --faults none)
  rerun:  patina run --seed 2 --env PYTHONPATH=/sdk --mount /tmp/patina/examples/journal-py:/guest --mount /tmp/patina/sdk/python:/sdk --faults disk -- python3 /guest/journal.py
  replay: patina replay /tmp/patina/patina-out/journal-py/seed-2
  explain: patina inspect story /tmp/patina/patina-out/journal-py/seed-2
```

## acklog-c (C, SDK): lost data found by machine crashes

The log acknowledges a record without syncing it. After a crash and restart, recovery checks
that every acknowledged record is still there.

<!-- transcript acklog
exit: 0 1
-->
```sh
cc -I sdk/c -o acklog examples/acklog-c/acklog.c
patina sweep --seeds 1..20 --faults crash --out patina-out/acklog -- ./acklog
```

```text
...
patina sweep: 20 runs, 5 findings in 1 group, 15 ok   (0.4s, 8 jobs)
outcomes: ok 15, violation 5

violation always: acked-records-kept: N acknowledged, N stored
  5 of 20 runs   first: seed 2   replayed: identical
  example: acked-records-kept: 7 acknowledged, 0 stored
  faults in every failing run: crash      in none: -
  attribution: fault-triggered (seed 2 passes with --faults none)
  rerun:  patina run --seed 2 --faults crash -- /tmp/patina/acklog
  replay: patina replay /tmp/patina/patina-out/acklog/seed-2
  explain: patina inspect story /tmp/patina/patina-out/acklog/seed-2
```

## kvlog-c (C, no SDK): lost data found by a check from outside

The same bug as acklog's, in a program with no SDK: it prints `ack I` once record I is
written and never syncs it. `examples/checks/acked-kept` runs after each run, outside the
simulation, and compares the last record acknowledged before each machine crash with the
tree the crash left ([Checks from outside the program](../docs/guide/checks.md)).

<!-- transcript kvlog
exit: 0 1
-->
```sh
cc -o kvlog examples/kvlog-c/kvlog.c
patina sweep --seeds 1..30 --fault crash-permille=10 --check examples/checks/acked-kept --out patina-out/kvlog -- ./kvlog
```

```text
...
patina sweep: 30 runs, 7 findings in 1 group, 23 ok   (0.5s, 8 jobs)
outcomes: ok 23, violation 7
check: judged 9 of 30 runs: 2 passed, 7 failed; 21 not judged (no crash in this run 21)

violation check: acked-record-lost: acknowledged N, N stored after the crash
  7 of 30 runs   first: seed 5   replayed: identical
  example: acked-record-lost: acknowledged 7, 6 stored after the crash
  faults in every failing run: crash      in none: -
  attribution: fault-triggered (seed 5 passes with --faults none)
  rerun:  patina run --seed 5 --fault crash-permille=10 --check examples/checks/acked-kept -- /tmp/patina/kvlog
  replay: patina replay /tmp/patina/patina-out/kvlog/seed-5
  explain: patina inspect story /tmp/patina/patina-out/kvlog/seed-5
```

Runs that did not crash are not judged.

`examples/checks/confined`, `examples/checks/no-symlink-escape` and
`examples/checks/synced-before-mark` judge what a program did
rather than what it left, from `patina inspect events` ([Checks from outside the
program](../docs/guide/checks.md)).

## upcase-c (C, no SDK): wrong output found against a faults-off run

The program writes a text in upper case to `out.txt` and exits 1 on every error, but checks
`write` for -1 only: a short write loses the rest of a block and it still exits 0. One run
without faults is the reference; `--ok-exit 1` lets the clean failures end `ok`, and
`examples/checks/same-tree` compares each run's final disk with the reference's
(`patina inspect tree`; [Faults off versus on](../docs/guide/checks.md)).

<!-- transcript upcase
exit: 0 0 1
-->
```sh
cc -o upcase examples/upcase-c/upcase.c
patina run --seed 1 --out patina-out/upcase-ref -- ./upcase
patina sweep --seeds 1..100 --faults disk --ok-exit 1 --check 'examples/checks/same-tree patina-out/upcase-ref' --out patina-out/upcase -- ./upcase
```

```text
...
patina sweep: 100 runs, 21 findings in 1 group, 79 ok (5 by --ok-exit)   (0.4s, 8 jobs)
outcomes: ok 79, violation 21
check: judged 95 of 100 runs: 74 passed, 21 failed; 5 not judged (clean-failure 5)

violation check: wrong-output: Files want/out.txt and got/out.txt differ
  21 of 100 runs   first: seed 2   replayed: identical
  faults in every failing run: fs-short      in none: fs-error, fsync-error
  attribution: fault-triggered (seed 2 passes with --faults none)
  rerun:  patina run --seed 2 --faults disk --check 'examples/checks/same-tree patina-out/upcase-ref' --ok-exit 1 -- /tmp/patina/upcase
  replay: patina replay /tmp/patina/patina-out/upcase/seed-2
  explain: patina inspect story /tmp/patina/patina-out/upcase/seed-2
```

The same sweep without `--ok-exit` and `--check` reports only the clean failures.

## bank-go (Go, SDK): a double deposit found by network faults

An HTTP server and its client in one program. The client retries a deposit whose connection
was reset; the server may already have applied it. `--faults net` finds it too, on about
3 of 20 seeds; `--fault net-reset-permille=1000` below resets every connection, each at a
drawn send.

<!-- transcript bank
setup: cp "$GUESTS/examples/bank" .
skip: 1
exit: 1
-->
```sh
go build -C examples/bank-go -o "$PWD/bank"
patina sweep --seeds 1..20 --fault net-reset-permille=1000 --out patina-out/bank -- ./bank
```

```text
...
patina sweep: 20 runs, 13 findings in 1 group, 7 ok   (0.3s, 8 jobs)
outcomes: ok 7, violation 13

violation always: balance-matches-deposits: balance N, deposits N
  13 of 20 runs   first: seed 4   replayed: identical
  example: balance-matches-deposits: balance 21, deposits 20
  faults in every failing run: net-reset      in none: -
  attribution: fault-triggered (seed 4 passes with --faults none)
  rerun:  patina run --seed 4 --fault net-reset-permille=1000 -- /tmp/patina/bank
  replay: patina replay /tmp/patina/patina-out/bank/seed-4
  explain: patina inspect story /tmp/patina/patina-out/bank/seed-4
```

## stats-c (C, compute points): a race with no system call in it

Four workers update shared statistics without their lock. The update makes no system call and
lies a few instructions from the nearest load-time point, so a sweep of the stock build
(`cc -O2 -pthread -o stats examples/stats-c/stats.c`) seldom shows it. Rebuilt with clang's
coverage flags and the hook file, its threads also switch inside the update
([`patina guide scheduling`](../docs/guide/scheduling.md)).

<!-- transcript stats
exit: 0 1
-->
```sh
clang -O2 -pthread -fsanitize-coverage=trace-pc,trace-loads,trace-stores -fno-sanitize-link-runtime \
  -o stats-cp examples/stats-c/stats.c sdk/c/patina_compute.c
patina sweep --seeds 1..10 --out patina-out/stats-cp -- ./stats-cp
```

```text
...
patina sweep: 10 runs, 6 findings in 1 group, 4 ok   (1.1s, 8 jobs)
outcomes: failure 6, ok 4
compute points: /tmp/patina/stats-cp (edges, accesses)

failure exit: lost updates: N of N jobs counted; exit 1
  6 of 10 runs   first: seed 2   replayed: identical
  example: lost updates: 196 of 200 jobs counted
  rerun:  patina run --seed 2 -- /tmp/patina/stats-cp
  replay: patina replay /tmp/patina/patina-out/stats-cp/seed-2
  explain: patina inspect story /tmp/patina/patina-out/stats-cp/seed-2
```

## serve-c (C, SDK): a check-then-use race found by path swaps

The program serves `public/report.txt` ten times and refuses a symlink there, so that a link
planted in `public/` cannot make it serve a file from elsewhere. It checks the name with
`lstat` and then opens the name. `--fault path-swap-permille` lets the seed change a path
between a check of it and its use, as another process could
([`patina guide faults`](../docs/guide/faults.md)).

<!-- transcript serve
exit: 0 1
-->
```sh
cc -I sdk/c -o serve examples/serve-c/serve.c
patina sweep --seeds 1..20 --fault path-swap-permille=300 --out patina-out/serve -- ./serve
```

```text
...
patina sweep: 20 runs, 5 findings in 1 group, 15 ok   (0.1s, 8 jobs)
outcomes: ok 15, violation 5

violation always: served-only-public: N bytes
  5 of 20 runs   first: seed 3   replayed: identical
  example: served-only-public: 66 bytes
  faults in every failing run: path-swap      in none: -
  attribution: fault-triggered (seed 3 passes with --faults none)
  rerun:  patina run --seed 3 --fault path-swap-permille=300 -- /tmp/patina/serve
  replay: patina replay /tmp/patina/patina-out/serve/seed-3
  explain: patina inspect story /tmp/patina/patina-out/serve/seed-3
```

The fixed program opens with `O_NOFOLLOW` and serves
only the file it checked.

`tests/examples/01-examples.sh` runs these sweeps and their fixed variants in the quick check
(kvlog-c and upcase-c: `tests/oracles/01-checks.sh`).
