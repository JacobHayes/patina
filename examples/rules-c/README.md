# WAL Temporal & Safety Rules Example (`rules-c`)

This example demonstrates Patina's structured event SDK (`patina_event` / `PATINA_EVENTF`),
inline rule registration (`patina_register`), and temporal/safety rule evaluation via
`patina run --rules` and `patina batch --rules`.

## Files

- `wal.c` — A small WAL transaction state machine emitting `wal.begin`, `wal.write`,
  `wal.fsync`, and `wal.commit` events, plus registering an inline `wal.tx_monotonic`
  invariant with `patina_register(PATINA_KIND_ALWAYS, ...)`.
- `rules.yaml` — Declares the event schemas and three rules:
  - `commit-requires-fsync` (`always`): every `wal.commit` must be preceded by a
    `wal.fsync` for the same transaction ID `$t`.
  - `tx-completes-within-deadline` (`always`): every `wal.begin` must reach `wal.commit`
    for the same `$t` within `50ms` of virtual time.
  - `saw-commit` (`eventually`): at least one transaction must commit.

## Build

```bash
cc -O2 -I../../sdk/c -o wal wal.c
```

## Run with `patina run --rules`

Clean run (all rules pass; `result.json` reports `outcome: "ok"` and continuous
temporal slack under `rules.distances`):

```bash
patina run --rules rules.yaml -- ./wal ok
```

Safety violation (`skip-fsync` skips `wal.fsync` on tx 2 -> `outcome: "violation"`,
`stop: "rule"`, violated rule `commit-requires-fsync`):

```bash
patina run --rules rules.yaml -- ./wal skip-fsync
```

Temporal deadline violation (`slow-tx` delays tx 2 by 80ms -> `outcome: "violation"`,
`stop: "rule"`, violated rule `tx-completes-within-deadline`):

```bash
patina run --rules rules.yaml -- ./wal slow-tx
```

Inline C rule violation (`bad-inline` violates `wal.tx_monotonic` registered via
`patina_register`):

```bash
patina run --rules rules.yaml -- ./wal bad-inline
```

## Run with `patina batch --rules`

In batch mode, each response also includes `rules.novelty_hashes`, `rules.distances`,
and quantized `feedback.rule_distance_hashes` / `feedback.rule_distance_values` for
coverage/distance-guided exploration:

```bash
printf '%s\n' \
  '{"id":1,"seed":1,"args":["ok"]}' \
  '{"id":2,"seed":1,"args":["skip-fsync"]}' \
  '{"id":3,"seed":1,"args":["slow-tx"]}' \
  | patina batch --rules rules.yaml -j 1 -- ./wal
```
