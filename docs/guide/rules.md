# Rules: temporal and safety invariants over structured events

`--rules PATH` (or `[run] rules = "rules.yaml"` in `patina.toml`) evaluates temporal and safety
rules over structured events emitted by the guest SDK (`OP_EVENT`, `OP_REGISTER`) and built-in
fault events (`patina.disk.ioerr`). Rules run in `patina run`, `patina sweep`, `patina batch`,
and `patina replay`. Each run snapshots the manifest into the run directory (`rules.yaml` or
`rules.json`) so `patina replay` uses the exact rules from the original run even if the file is
later edited or deleted.

## Manifest format

A manifest is a YAML (`.yaml`/`.yml`) or JSON (`.json`) file with `events` (optional schemas)
and `rules` (a list or map). Unknown fields are rejected so typos like `rulez:` never silently
pass.

```yaml
events:
  wal.fsync:  { tx: int }
  wal.commit: { tx: int }

rules:
  - id: commit-requires-fsync
    always: "wal.commit{@tx: $t} -> once(wal.fsync{@tx: $t})"
  - id: commit-reached
    eventually: "wal.commit{}"
```

Each rule entry accepts `id`, optional `description`, and one query key: `always`, `never`,
`eventually`, or `query` (aliases: `expr`, `rule`, `source`) with an explicit leading keyword.
When `events` is non-empty, every event kind and attribute referenced by a rule is checked
against the declared schemas (wildcard patterns `prefix.*` match any declared schema with that
prefix, and `patina.*` built-ins are always allowed).

## Query language

| Construct | Meaning |
|---|---|
| `always <expr>` | Must hold at every timestamp (and between events); any falsification is a violation (exit 1). |
| `never <expr>` | Must never hold; any match is a violation (exit 1). |
| `eventually <expr>` | Must hold at least once before trace end; otherwise `unreached` (exit 2). |
| `kind{@a: 1, b >= 2, @tx: $t}` | Event atom with scalar predicates (`==`, `!=`, `<`, `<=`, `>`, `>=`) and `$var` bindings. `@` on attribute names is optional, attributes may be comma- or space-separated, and bare identifiers are string literals (`@src: agent`). |
| `prefix.*{...}` | Wildcard event kind matching any event whose kind starts with `prefix.`. |
| `name := expr` / `name($x) := expr` | Local predicate/macro definitions inside a multi-line query. |
| `and`/`&&`, `or`/`\|\|`, `not`/`!`, `->` | Boolean connectives. |
| `A after B`, `A before B`, `A unless B` | Sugar for `A and once(B)`, `A and not once(B)`, and `A and not B`. |
| `once(expr[, <op> <dur>])` | `expr` held at some timestamp `ts <= now` (optionally with `now - ts <op> <dur>`). |
| `since(hold, trigger[, <op> <dur>])` | `trigger` held at some `t0 <= now` and `hold` has held continuously since `t0` (with optional bound on `now - t0`). |
| `always A -> within <dur> B` | Every `A` must be followed by a matching `B` within `<dur>` in virtual time (`never A unless within <dur> B` is equivalent). |
| `active(event{...})` | True while a duration-bearing event (`duration_ns > 0`) is in `[start, start + duration_ns)`. |
| `historically(expr[, >= <dur> \| <dur>])` | `expr` has held continuously from trace start (unbounded) or for at least `<dur>` (bare duration or `>=`). Variables `$var` are supported inside `historically(not ...)`. |

Durations accept `ns`, `us`, `ms`, `s`, `m`, `h` and compounds like `1m30s`.

## Bounds, dense time, and trace end

- **Between events:** Bounded `once`, bounded `since`, `active`, `historically`, and `within`
  are checked at exact virtual-time transition points between events, not only when the next
  event arrives. For example, `always once(hb{}, <= 1s)` with `hb` at `0s` and `10s` fails at
  `1s + 1ns`.
- **`within` vs inline `deadline` at trace end:** `always A -> within 10s B` is violated if the
  program exits while an `A` obligation is still open, even 1 ms after `A`. By contrast, an
  inline SDK `deadline` rule (`patina_register(PATINA_KIND_DEADLINE, ...)` / `Deadline`) only
  fires once its duration has actually elapsed in virtual time; exiting cleanly before the
  deadline elapses passes.
- **`eventually` at trace end:** An `eventually` rule that never matched is reported as
  `unreached` (exit 2).
- **Multi-machine and multi-process runs:** Events carry no implicit machine or process
  identity. In a multi-machine run, one machine's `wal.fsync{@tx: 1}` satisfies another
  machine's `wal.commit{@tx: 1}` unless the guest emits a node/machine/pid attribute and binds
  it in the rule (for example `@node: $n`).

## Payload validation, log limits, and stale schemas

- **Strict payloads (exit 2):** Event attributes must be a JSON object of scalar values
  (`bool`, `int`, `string`). Malformed or truncated JSON (SDK event text is capped at 4096
  bytes), floats/nulls/arrays/nested objects, attributes contradicting the declared `events`
  schema, and unknown inline registration kinds are reported as rule errors (exit 2).
- **Log capacity (exit 2):** If passive SDK events are dropped because the boundary log hits
  its capacity limit (`[run] log-limit`), rule evaluation fails with a rule error rather than
  passing on an incomplete trace.
- **Stale or unemitted schemas in sweeps (exit 2):** Across `patina sweep`, Patina aggregates
  per-schema emission counts for every schema referenced by manifest rules. Any referenced schema
  with 0 emissions across the sweep is reported in `rules.unemitted_schemas` and marks the sweep
  `vacuous` (exit 2) unless matched by `--allow-unmet <schema|glob>`.
