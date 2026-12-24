//! `patina sweep`: a list of seeds (and optionally cases), each one ordinary `patina run` in
//! a child process into `OUT/seed-N[/K-NAME]`, `-j` at a time, each child pinned to its own CPU.
//! A new finding (one no `--known` entry matches) prints one line at once; progress is a live
//! line on a terminal and a plain line every 10 s otherwise. When the runs are done, the first
//! seed of every new finding is replayed once (a difference makes the group `nondeterministic`), logs are pruned by
//! `--keep`, and the report of `patina report OUT` is printed and written to
//! `OUT/report.json`. `OUT/sweep.json` records what the sweep runs (the program's SHA-256, the
//! resolved settings and command, and patina's own version and hash): running the same sweep
//! again into the same `--out` runs only the runs not there yet (more seeds, an interrupted
//! sweep); any other sweep replaces the directory, so that edit, rebuild and the same command
//! never report an old program's runs.
//!
//! `--crash-points` runs each seed (and case) once with crashes on and never firing (a base, in
//! `OUT/seed-N`), then once per crash point the base counted, with the crash forced there (a
//! child, `--fault crash-at=P` in `OUT/seed-N@P`), points ascending and seeds round-robin. A
//! child is its base up to its point, so one that does not crash there is `nondeterministic`.

use crate::cli::{find_flag, Args, Res};
use crate::outcome::Outcome;
use crate::report::{self, SweepHead};
use crate::result::{error_json, read_json, write_json};
use crate::{error, Fail};
use std::collections::{BTreeSet, VecDeque};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    INTERRUPTED.store(true, SeqCst);
    crate::sys::signal_term();
}

/// The seeds of a sweep that names none.
pub const DEFAULT_SEEDS: &str = "1..100";

/// Flags of the sweep itself; every other flag given is passed to each `patina run`.
const OWN: [&str; 14] = [
    "--seeds",
    "--crash-points",
    "--jobs",
    "--cases",
    "--keep",
    "--max-findings",
    "--budget",
    "--allow-unmet",
    "--require",
    "--target",
    "--known",
    "--out",
    "--format",
    "--help",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Keep {
    /// Each group's first three failures; with a checker, also every run it judged or did not
    /// judge, as a failure is kept (`cut`): what a checker reads, so that `report --recheck`
    /// and a resumed sweep can judge it again.
    Fail,
    All,
    /// Nothing but run.json and result.json: the test input `PATINA_TEST_KEEP_NONE=1`, for
    /// benchmarks whose sweeps would otherwise fill the disk.
    None,
}

/// `A..B` (inclusive), `N`, comma-separated.
pub fn parse_seeds(s: &str) -> Res<Vec<u64>> {
    let mut out = BTreeSet::new();
    let num = |x: &str| -> Res<u64> {
        x.trim()
            .parse()
            .map_err(|_| format!("--seeds: not a number: {x}"))
    };
    for part in s.split(',').filter(|p| !p.trim().is_empty()) {
        match part.split_once("..") {
            Some((a, b)) => {
                let (a, b) = (num(a)?, num(b)?);
                if a > b {
                    return Err(format!("--seeds {part}: A is larger than B"));
                }
                if b - a >= 10_000_000 {
                    return Err(format!("--seeds {part}: more than 10 million seeds"));
                }
                out.extend(a..=b);
            }
            None => {
                out.insert(num(part)?);
            }
        }
    }
    if out.is_empty() {
        return Err("--seeds: no seeds".into());
    }
    Ok(out.into_iter().collect())
}

/// What a sweep directory records about the sweep that made it.
pub const SWEEP_FILE: &str = "sweep.json";
const SWEEP_SCHEMA: &str = "patina.sweep/v1";

/// What decides every run of a sweep besides its seed and case: patina itself, the program
/// (its SHA-256) and the resolved settings with the command. The seeds, the cases, `-j`,
/// `--keep` and the stopping rules are not part of it: a sweep with more seeds or cases is the
/// same sweep, extended. Nor is the checker: it decides verdicts, not runs. Each run records
/// the checker that judged it (`run.json`); a resumed sweep judges again the runs another
/// checker judged (`have`).
fn identity(
    cfg: &crate::config::Config,
    program: Option<&String>,
    branch: bool,
    pairs: Option<usize>,
) -> Res<serde_json::Value> {
    let mut c = cfg.clone();
    c.seed = 0;
    c.allow_unmet.clear();
    c.check = None;
    c.case = None;
    Ok(serde_json::json!({
        "schema": SWEEP_SCHEMA,
        "patina": crate::result::build()?,
        "program": program,
        "config": c,
        "crash_points": branch,
        "pairs": pairs,
    }))
}

/// Names that mark a directory as patina's output, which a sweep may replace: a sweep's (any
/// version since 0.6), a run's (`patina run --out`), and an 0.5 campaign's.
const PATINA_OUTPUT: [&str; 5] = [
    SWEEP_FILE,
    "report.json",
    "result.json",
    "run.json",
    "campaign-state.json",
];

/// Other names a run directory holds beside `PATINA_OUTPUT` and `boot-K`.
const RUN_OUTPUT: [&str; 10] = [
    "check.out",
    crate::branch::FILE,
    crate::coverage::COVERAGE_BIN_NAME,
    crate::coverage::COVERAGE_BIN_TMP_NAME,
    "replay",
    "replay.json",
    report::NO_FAULTS_FILE,
    "minimized",
    "case",
    "sandbox.log",
];

/// Why the sweep recorded in `out` is not the one described by `ident`, if it is not.
fn differs(out: &Path, ident: &serde_json::Value) -> Option<String> {
    let Ok(old) = read_json(&out.join(SWEEP_FILE)) else {
        return Some(if out.join("campaign-state.json").exists() {
            "an older patina's campaign".into()
        } else if out.join("result.json").exists() {
            "a single run".into()
        } else {
            format!("no {SWEEP_FILE}: an older layout")
        });
    };
    if old["patina"] != ident["patina"] {
        return Some("another patina build".into());
    }
    if old["program"] != ident["program"] {
        return Some("the program changed".into());
    }
    if old["crash_points"] != ident["crash_points"] {
        return Some(if ident["crash_points"] == true {
            "a sweep without --crash-points".into()
        } else {
            "a sweep with --crash-points".into()
        });
    }
    if old["pairs"] != ident["pairs"] {
        return Some("another [sweep] crash-pairs".into());
    }
    if old["config"] != ident["config"] {
        let keys = changed_settings(&old["config"], &ident["config"]);
        return Some(format!("other settings: {}", keys.join(", ")));
    }
    None
}

/// The settings whose values differ between two recorded configs, sorted: those either side
/// has that the other lacks too (a flag given before and dropped now).
fn changed_settings(old: &serde_json::Value, new: &serde_json::Value) -> Vec<String> {
    let names = |c: &serde_json::Value| -> Vec<String> {
        c.as_object()
            .into_iter()
            .flatten()
            .map(|(k, _)| k.clone())
            .collect()
    };
    let all: std::collections::BTreeSet<String> =
        names(old).into_iter().chain(names(new)).collect();
    all.into_iter()
        .filter(|k| old.get(k.as_str()) != new.get(k.as_str()))
        .collect()
}

/// A case run's directory holds its case's text in this file.
pub const CASE_FILE: &str = "case";
/// Longest name a case's directory takes from the case (characters).
const CASE_NAME_MAX: usize = 40;

/// The run settings a case line may give before its command; every other setting is the
/// sweep's.
pub const CASE_FLAGS: [&str; 5] = ["--disk", "--image", "--mount", "--env", "--stdin"];

/// One line of a `--cases` file.
struct Case {
    /// The line as written: with its settings, what a resumed sweep compares (the `case` file).
    text: String,
    /// The case as a checker gets it, a report shows it and a known pattern's `[CASE]` matches
    /// it: the line after its settings (`case_shown`).
    shown: String,
    /// Its line number in the file.
    line_no: usize,
    /// Its id: its `--name`, or its line number.
    id: String,
    /// The command its run is given.
    cmd: Vec<String>,
    /// Its directory under `seed-N`: `LINE-NAME`, its line number and its `--name` or a short
    /// form of its last word.
    dir: String,
    /// The settings the line gives (`CASE_FLAGS`), as flag and value, in order.
    flags: Vec<(&'static str, String)>,
}

/// A case as a checker gets it and a report shows it: its line after the settings it gives
/// (the text put in `{}`, or the command), so that a pattern written for the case still
/// matches once the line gives settings. The whole line stays in the run's `case` file.
pub fn case_shown(text: &str) -> String {
    case_line(text)
        .map(|l| l.rest.trim().to_string())
        .unwrap_or_else(|_| text.to_string())
}

/// What a case line holds: its settings, a name it gives, and the rest of the line (the
/// command, or the text put in `{}`).
struct Line<'a> {
    flags: Vec<(&'static str, String)>,
    name: Option<String>,
    rest: &'a str,
}

/// Split a case line: a line whose first word starts with `--` gives run settings up to a
/// word `--` (`--disk DIR[:GUEST]`, `--mount`, `--env`, `--stdin`, parsed as `patina run`
/// parses them, and `--name NAME` for its directory), then its command.
fn case_line(text: &str) -> Res<Line<'_>> {
    let plain = Line {
        flags: vec![],
        name: None,
        rest: text,
    };
    match next_word(text)? {
        Some((w, _)) if w.starts_with("--") => {}
        _ => return Ok(plain),
    }
    let mut set = vec![];
    let mut rest = text;
    loop {
        match next_word(rest)? {
            None => return Err(
                "settings with no command: end them with a word -- and give the command after it"
                    .into(),
            ),
            Some((w, r)) => {
                rest = r;
                if w == "--" {
                    break;
                }
                set.push(w);
            }
        }
    }
    let rest = rest.trim();
    if rest.is_empty() {
        return Err("no command after --".into());
    }
    // --name is the sweep's own; the rest is parsed as `patina run` parses its flags.
    let mut name = None;
    let mut run = vec![];
    let mut it = set.into_iter();
    while let Some(w) = it.next() {
        match w.strip_prefix("--name") {
            Some("") => name = Some(it.next().ok_or("--name needs NAME")?),
            Some(v) if v.starts_with('=') => name = Some(v[1..].to_string()),
            _ => run.push(w),
        }
    }
    let a = crate::cli::parse(crate::cli::Cmd::Run, &run).map_err(|e| {
        match run.iter().find(|w| {
            let n = w.split('=').next().unwrap_or("");
            crate::cli::find_flag(n).is_some() && !CASE_FLAGS.contains(&n)
        }) {
            Some(w) => sweep_wide(w.split('=').next().unwrap_or("")),
            None => e,
        }
    })?;
    if let Some(p) = a.positional.first() {
        return Err(format!(
            "{p}: not a setting (a case line's settings end with a word --)"
        ));
    }
    let mut flags = vec![];
    for (f, vals) in &a.flags {
        let Some(f) = CASE_FLAGS.iter().find(|c| *c == f) else {
            return Err(sweep_wide(f));
        };
        flags.extend(vals.iter().map(|v| (*f, v.clone())));
    }
    Ok(Line { flags, name, rest })
}

fn sweep_wide(flag: &str) -> String {
    format!(
        "{flag} is a setting of the whole sweep, not of one case: give it to the sweep (a case line may set {} and --name)",
        CASE_FLAGS.join(", ")
    )
}

/// Read a cases file: one case per line; empty lines and lines starting with `#` are
/// skipped. A line may start with run settings (`case_line`). With a command (`cmd`), `{}` in
/// it is replaced by the rest of the line; without one, the rest is the whole command, its
/// words split as a shell would (quotes and backslashes, no expansion).
fn read_cases(f: &Path, cmd: &[String]) -> Res<Vec<Case>> {
    let at = f.display();
    let t = std::fs::read_to_string(f).map_err(|e| format!("--cases {at}: {e}"))?;
    if !cmd.is_empty() && !cmd.iter().any(|x| x.contains("{}")) {
        return Err(format!(
            "--cases {at}: the command has no {{}} to put the case in (or give no command: \
             then each line is a whole command)"
        ));
    }
    let mut out = vec![];
    for (n, line) in t.lines().enumerate() {
        let text = line.trim().to_string();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let bad = |e: String| format!("--cases {at} line {}: {e}", n + 1);
        let l = case_line(&text).map_err(bad)?;
        let run = if cmd.is_empty() {
            words(l.rest).map_err(bad)?
        } else {
            cmd.iter().map(|x| x.replace("{}", l.rest)).collect()
        };
        let name = match &l.name {
            Some(id) => {
                id_ok(id).map_err(|e| bad(format!("--name {id}: {e}")))?;
                if out.iter().any(|c: &Case| c.id == *id) {
                    return Err(bad(format!("--name {id}: another line has this name")));
                }
                id.clone()
            }
            None => case_name(
                &words(l.rest)
                    .unwrap_or_else(|_| l.rest.split_whitespace().map(String::from).collect()),
            ),
        };
        out.push(Case {
            dir: format!("{}-{name}", n + 1),
            id: l.name.clone().unwrap_or_else(|| (n + 1).to_string()),
            line_no: n + 1,
            cmd: run,
            flags: l.flags,
            shown: l.rest.trim().to_string(),
            text,
        });
    }
    if out.is_empty() {
        return Err(format!("--cases {at}: no cases"));
    }
    Ok(out)
}

/// Longest `--name` (characters).
const ID_MAX: usize = 64;

/// Whether a case's `--name` can be its id: one word that names its directory as written, and
/// not a number (a line number is the id of a line without a name).
fn id_ok(id: &str) -> Res<()> {
    let safe = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if id.is_empty()
        || id.len() > ID_MAX
        || !id.chars().all(safe)
        || id.starts_with(['.', '-'])
        || id.chars().all(|c| c.is_ascii_digit())
    {
        return Err(format!(
            "a case's name is its id and part of its directory: letters, digits, '.', '_' and '-', not starting with '.' or '-', at most {ID_MAX} characters, not a number"
        ));
    }
    Ok(())
}

/// The words of a line as `sh` splits them: whitespace separates, `'...'` is literal,
/// `"..."` keeps `\"`, `\\`, `\$` and `` \` `` escapes, a backslash outside quotes takes the
/// next character. Nothing is expanded.
pub fn words(line: &str) -> Res<Vec<String>> {
    let mut out = vec![];
    let mut rest = line;
    while let Some((w, r)) = next_word(rest)? {
        out.push(w);
        rest = r;
    }
    Ok(out)
}

/// The first word of `line` (as `words` splits) and the text after it, or none if only
/// whitespace is left.
fn next_word(line: &str) -> Res<Option<(String, &str)>> {
    let mut cur = String::new();
    let mut word = false;
    let mut it = line.char_indices();
    while let Some((at, c)) = it.next() {
        match c {
            c if c.is_whitespace() => {
                if word {
                    return Ok(Some((cur, &line[at..])));
                }
            }
            '\'' => {
                word = true;
                loop {
                    match it.next() {
                        Some((_, '\'')) => break,
                        Some((_, x)) => cur.push(x),
                        None => return Err("unterminated '".into()),
                    }
                }
            }
            '"' => {
                word = true;
                loop {
                    match it.next() {
                        Some((_, '"')) => break,
                        Some((_, '\\')) => match it.next() {
                            Some((_, x)) if "\"\\$`".contains(x) => cur.push(x),
                            Some((_, x)) => {
                                cur.push('\\');
                                cur.push(x);
                            }
                            None => return Err("unterminated \"".into()),
                        },
                        Some((_, x)) => cur.push(x),
                        None => return Err("unterminated \"".into()),
                    }
                }
            }
            '\\' => {
                word = true;
                match it.next() {
                    Some((_, x)) => cur.push(x),
                    None => return Err("a backslash at the end of the line".into()),
                }
            }
            c => {
                word = true;
                cur.push(c);
            }
        }
    }
    Ok(word.then_some((cur, "")))
}

/// A short name for a case's directory: its last word that is not an option (else its last
/// word), after the last `/` unless the word holds spaces, with every character but letters,
/// digits, `.`, `_` and `-` made `_`.
fn case_name(words: &[String]) -> String {
    let w = words
        .iter()
        .rev()
        .find(|w| !w.starts_with('-'))
        .or(words.last())
        // A path's last component; a word with spaces in it (a quoted script, JSON) is not
        // a path: its start.
        .map(|w| {
            if w.contains(char::is_whitespace) {
                w.as_str()
            } else {
                w.rsplit('/').next().unwrap_or(w)
            }
        })
        .unwrap_or("");
    let mut n = String::new();
    for c in w.chars() {
        let c = if c.is_ascii_alphanumeric() || "._-".contains(c) {
            c
        } else {
            '_'
        };
        if !(c == '_' && n.ends_with('_')) {
            n.push(c);
        }
        if n.len() >= CASE_NAME_MAX {
            break;
        }
    }
    let n = n.trim_start_matches('.').to_string();
    if n.is_empty() {
        "case".into()
    } else {
        n
    }
}

/// Whether `dir` holds a finished run of this case (its `case` file) and program (its
/// SHA-256 in `run.json`): such a run is kept when a sweep resumes.
fn done_before(dir: &Path, case: Option<&str>, sha: &str) -> bool {
    if !dir.join("result.json").is_file() {
        return false;
    }
    if let Some(c) = case {
        let have = std::fs::read_to_string(dir.join(CASE_FILE)).unwrap_or_default();
        if have.trim_end_matches('\n') != c {
            return false;
        }
        let run = read_json(&dir.join("run.json")).unwrap_or_default();
        if run["program"]["sha256"] != sha {
            return false;
        }
    }
    true
}

/// What a run directory of a resumed sweep holds.
enum Have {
    /// No finished run of this case and program.
    Missing,
    /// One, judged by this sweep's checker (or by none, as this sweep has none).
    Current,
    /// One whose verdict is another checker's (or was left pending), with what a checker reads.
    Stale,
    /// One whose verdict is another checker's, ended ok, and its logs were pruned.
    StalePruned,
}

fn have(dir: &Path, case: Option<&str>, sha: &str, check: &serde_json::Value) -> Have {
    if !done_before(dir, case, sha) {
        return Have::Missing;
    }
    // A run patina refused has no run.json and no verdict: kept, as before.
    let Ok(run) = read_json(&dir.join("run.json")) else {
        return Have::Current;
    };
    let r = read_json(&dir.join("result.json")).unwrap_or_default();
    let current = crate::recheck::same_checker(&run["config"]["check"], check)
        && r["check"]["verdict"] != "pending";
    if current {
        Have::Current
    } else if !check.is_null() && crate::recheck::pruned(dir, &r) {
        Have::StalePruned
    } else {
        Have::Stale
    }
}

/// What a resumed sweep does with a run it already has.
enum Fresh {
    Kept,
    /// Judge it again; the job runs it again if that cannot be done.
    Rejudge(Job),
    /// Run it (again: `true` when its verdict was stale and its logs pruned).
    Run(Job, bool),
}

/// The runs of a resumed sweep whose checker changed.
#[derive(Default)]
struct Judged {
    /// To judge again from their kept logs.
    jobs: Vec<Job>,
    /// Judged again, for the sweep to account as finished runs (`State::account`).
    done: Vec<Job>,
    judged: usize,
    /// Run again: their logs were pruned.
    rerun: usize,
}

impl Judged {
    /// Judge the waiting runs again, `width` at a time; the jobs of those that cannot be.
    fn settle(
        &mut self,
        check: Option<&crate::check::Check>,
        width: usize,
    ) -> Result<Vec<Job>, Fail> {
        let jobs = std::mem::take(&mut self.jobs);
        let dirs: Vec<PathBuf> = jobs
            .iter()
            .map(|j| match j {
                Job::Run { dir, .. } | Job::Replay { dir, .. } => dir.clone(),
            })
            .collect();
        let done = crate::recheck::rejudge_all(&dirs, &|_| Ok(check.cloned()), width);
        let mut again = vec![];
        for (job, (dir, r)) in jobs.into_iter().zip(done) {
            match r.map_err(|e| error(format!("{}: {e}", dir.display())))? {
                crate::recheck::Rejudged::Judged(_) => {
                    self.judged += 1;
                    self.done.push(job);
                }
                crate::recheck::Rejudged::Unmade => {}
                crate::recheck::Rejudged::Pruned => {
                    self.rerun += 1;
                    std::fs::remove_dir_all(&dir)
                        .map_err(|e| error(format!("{}: {e}", dir.display())))?;
                    again.push(job);
                }
            }
        }
        Ok(again)
    }

    /// One line, when the checker changed for some runs.
    fn say(&mut self, out: &Path) {
        if self.judged + self.rerun > 0 {
            eprintln!(
                "sweep: {} in {} had another checker's verdict: {} judged again from their logs, {} to run again (their logs were pruned: a sweep with a checker keeps the logs it reads)",
                report::count(self.judged + self.rerun, "run"),
                out.display(),
                self.judged,
                self.rerun
            );
        }
        self.judged = 0;
        self.rerun = 0;
    }
}

/// Default width: the CPUs this process may use, at most 8 (wider measured no faster:
/// tests/sweep/evidence-throughput.sh). `PATINA_TEST_SWEEP_JOBS` lowers the default when the
/// test runner shares the host among concurrent scripts.
pub fn default_jobs() -> usize {
    if let Some(n) = std::env::var("PATINA_TEST_SWEEP_JOBS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
    {
        return n;
    }
    crate::launch::allowed_cpus().len().clamp(1, 8)
}

enum Job {
    Run {
        seed: u64,
        /// Index into the cases.
        case: Option<usize>,
        dir: PathBuf,
        /// Under `--crash-points`: a base (`n` 0), or the child crashing at a point (`report::Point`).
        point: Option<report::Point>,
    },
    Replay {
        dir: PathBuf,
        out: PathBuf,
    },
}

struct Done {
    job: Job,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// What the pool does after a job: go on, stop launching, or run the job again at half the
/// width.
enum Then {
    Go,
    Stop,
    Again(Job),
}

/// Run `jobs` at most `width` at a time. `event` is called on this thread with each finished
/// job (and with `None` a few times a second), with the number running and the current width.
/// On SIGINT or SIGTERM the running children are terminated and their jobs are not reported.
/// Returns the number of jobs never started.
/// With `serve` (a serving checker), each worker keeps one checker server and lends it to the
/// runs it starts; one that died or was killed for a bad answer is started again for the next
/// run, and each is ended with its worker.
type InProcFn<'a> = dyn Fn(
        &Job,
        usize,
        &mut crate::launch::BatchWorker,
        &mut Option<Option<usize>>,
        Option<&crate::check::Server>,
    ) -> Option<(Vec<u8>, Vec<u8>)>
    + Sync
    + 'a;

fn pool(
    jobs: Vec<Job>,
    width: usize,
    child: &(dyn Fn(&Job) -> Command + Sync),
    inproc: Option<&InProcFn<'_>>,
    serve: Option<&crate::check::Check>,
    mut event: impl FnMut(Option<Done>, usize, usize) -> Then,
) -> usize {
    let queue = Mutex::new(jobs.into_iter().collect::<VecDeque<_>>());
    let running: Mutex<Vec<i32>> = Mutex::new(vec![]);
    let inproc_running = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    // Jobs taken from the queue whose event has not been handled (one may come back).
    let pending = AtomicUsize::new(0);
    let now = AtomicUsize::new(width);
    let cpus = crate::launch::allowed_cpus();
    let (tx, rx) = mpsc::channel::<Done>();
    std::thread::scope(|sc| {
        for w in 0..width {
            let (tx, queue, running, inproc_running, stop, pending, now) = (
                tx.clone(),
                &queue,
                &running,
                &inproc_running,
                &stop,
                &pending,
                &now,
            );
            let cpu = cpus[w * cpus.len() / width];
            sc.spawn(move || {
                let mut server = Held(None);
                let mut bw = inproc.map(|_| crate::launch::BatchWorker::new());
                let mut last_case: Option<Option<usize>> = None;
                loop {
                    if stop.load(SeqCst) || w >= now.load(SeqCst) {
                        return;
                    }
                    let job = {
                        let mut q = queue.lock().unwrap();
                        let j = q.pop_front();
                        if j.is_some() {
                            pending.fetch_add(1, SeqCst);
                        }
                        j
                    };
                    let Some(job) = job else {
                        if pending.load(SeqCst) == 0 {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    };
                    if let (Some(c), Job::Run { .. }) = (serve, &job) {
                        if !server.0.as_mut().is_some_and(|s| s.alive()) {
                            // A run that finds no server starts its own, and says why it failed.
                            server = Held(crate::check::Server::start(c).ok());
                        }
                    }
                    let inproc_out = if let (Some(run_inproc), Some(worker)) = (inproc, bw.as_mut())
                    {
                        inproc_running.fetch_add(1, SeqCst);
                        let res = run_inproc(&job, cpu, worker, &mut last_case, server.0.as_ref());
                        inproc_running.fetch_sub(1, SeqCst);
                        res
                    } else {
                        None
                    };
                    let (stdout, stderr) = if let Some(out) = inproc_out {
                        out
                    } else {
                        let mut cmd = child(&job);
                        if let (Some(s), Job::Run { .. }) = (&server.0, &job) {
                            s.lend(&mut cmd);
                        }
                        cmd.stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::piped());
                        unsafe {
                            use std::os::unix::process::CommandExt;
                            cmd.pre_exec(move || {
                                // One CPU: the run's own pinning picks it (launch::default_cpu).
                                let mut set: libc::cpu_set_t = std::mem::zeroed();
                                libc::CPU_SET(cpu, &mut set);
                                libc::sched_setaffinity(
                                    0,
                                    std::mem::size_of::<libc::cpu_set_t>(),
                                    &set,
                                );
                                Ok(())
                            });
                        }
                        match cmd.spawn() {
                            Ok(c) => {
                                let pid = c.id() as i32;
                                running.lock().unwrap().push(pid);
                                let o = c.wait_with_output();
                                running.lock().unwrap().retain(|p| *p != pid);
                                match o {
                                    Ok(o) => (o.stdout, o.stderr),
                                    Err(e) => (vec![], e.to_string().into_bytes()),
                                }
                            }
                            Err(e) => (vec![], format!("spawn patina: {e}").into_bytes()),
                        }
                    };
                    // A server whose run did not get a verdict from it (an error: the run killed
                    // it; pending: the run was stopped while asking) is ended and reaped here, so
                    // that no later run of this job meets it or a late answer of it.
                    if let (Some(_), Job::Run { dir, .. }) = (&server.0, &job) {
                        let r = read_json(&dir.join("result.json")).unwrap_or_default();
                        let v = r["check"]["verdict"].as_str();
                        if !matches!(v, None | Some("pass" | "fail" | "not-judged" | "not-run")) {
                            server = Held(None);
                        }
                    }
                    if INTERRUPTED.load(SeqCst) {
                        pending.fetch_sub(1, SeqCst);
                        return;
                    }
                    let _ = tx.send(Done {
                        job,
                        stdout,
                        stderr,
                    });
                }
            });
        }
        drop(tx);
        let mut killed = false;
        loop {
            let d = match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(d) => Some(d),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let got = d.is_some();
            let n = running.lock().unwrap().len() + inproc_running.load(SeqCst);
            match event(d, n, now.load(SeqCst)) {
                Then::Go => {}
                Then::Stop => stop.store(true, SeqCst),
                Then::Again(job) => {
                    let w = now.load(SeqCst);
                    now.store((w / 2).max(1), SeqCst);
                    queue.lock().unwrap().push_front(job);
                }
            }
            if got {
                pending.fetch_sub(1, SeqCst);
            }
            if INTERRUPTED.load(SeqCst) && !killed {
                killed = true;
                stop.store(true, SeqCst);
                for &p in running.lock().unwrap().iter() {
                    unsafe { libc::kill(p, libc::SIGTERM) };
                }
            }
        }
    });
    queue.into_inner().unwrap().len()
}

/// A worker's checker server, ended when the worker ends or replaces it.
struct Held(Option<crate::check::Server>);

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            s.end();
        }
    }
}

/// Remove the logs (`boot-*`, and the machines' output in `machine/`) and the checker's output of a run
/// directory, keeping `run.json` and `result.json`.
///
/// Per-run `coverage.bin` is intentionally NOT deleted here: `State::checkpoint_cov_union`
/// removes pruned per-run `coverage.bin` files only after atomically persisting them into
/// `SWEEP_DIR/coverage.bin`, so a `SIGKILL` mid-sweep never loses coverage.
fn prune(dir: &Path) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("boot-") || name == "machine" {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
    }
    let _ = std::fs::remove_file(dir.join(crate::check::OUTPUT));
}

/// The runs of one group `--keep fail` keeps whole: those of its lowest seeds (then crash points
/// and cases), the first of which is the one replayed. A bug hit in many runs would otherwise keep
/// the same evidence many times.
pub const KEEP_PER_GROUP: usize = 3;

/// Prune every run of a group but its first `KEEP_PER_GROUP` (a run whose self-check failed
/// keeps its logs: they show Patina's defect). Returns the directories that were pruned.
fn thin(runs: &[report::Run], known: Option<&report::Known>) -> Vec<PathBuf> {
    let (v, _) = report::build(runs, &crate::config::SweepScope::default(), known, None, "");
    let by_dir: std::collections::HashMap<&Path, &report::Run> =
        runs.iter().map(|r| (r.dir.as_path(), r)).collect();
    let mut pruned = Vec::new();
    for g in v["groups"].as_array().into_iter().flatten() {
        let mut members: Vec<&report::Run> = g["runs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| by_dir.get(Path::new(r["dir"].as_str()?)).copied())
            .collect();
        members.sort_by_key(|r| (r.seed, r.point.clone(), r.case_pos));
        for r in members.into_iter().skip(KEEP_PER_GROUP) {
            if !crate::result::self_check_failed(&r.result) {
                prune(&r.dir);
                pruned.push(r.dir.clone());
            }
        }
    }
    pruned
}

/// A kept run's log over `CUT_OVER` bytes keeps its first and last `CUT_KEEP` (whole records):
/// a sweep of runs that each reach [run] log-limit stays small. The seed reproduces the whole log.
const CUT_OVER: u64 = 4 << 20;
const CUT_KEEP: u64 = (1 << 20) / proto::rec::REC_SIZE as u64 * proto::rec::REC_SIZE as u64;

/// Shrink a kept run, its result `r`: its disks packed (`durability::kept`, lossless;
/// `post-crash/` stays whole in a run a checker reads), its large logs cut (`crate::log::Cut`;
/// the operation log of a boot over the size goes whole: `patina log ops` needs all
/// of it). Whether a log was cut.
fn cut(dir: &Path, r: &serde_json::Value) -> bool {
    crate::durability::kept::pack_run(dir, !crate::recheck::checkable(r));
    let mut cut = false;
    // Main's boots and every machine's disks.
    for bdir in crate::durability::check::disks(dir) {
        let size = |f: &str| {
            std::fs::metadata(bdir.join(f))
                .map(|m| m.len())
                .unwrap_or(0)
        };
        if bdir.join("boundary.cut").is_file() {
            cut = true;
        } else if size("boundary.log") > CUT_OVER {
            cut |= crate::log::cut(&bdir, CUT_KEEP).is_ok();
        }
        if size("oplog.meta") + size("oplog.data") > CUT_OVER {
            let _ = std::fs::remove_file(bdir.join("oplog.meta"));
            let _ = std::fs::remove_file(bdir.join("oplog.data"));
            cut = true;
        }
    }
    cut
}

/// Bytes of the files under `dir`.
fn bytes_under(dir: &Path) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .map(|e| match e.file_type() {
            Ok(t) if t.is_dir() => bytes_under(&e.path()),
            _ => e.metadata().map(|m| m.len()).unwrap_or(0),
        })
        .sum()
}

/// Bytes free to this user on the filesystem holding `p`.
fn free_bytes(p: &Path) -> Option<u64> {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statvfs(c.as_ptr(), &mut st) } == 0).then(|| st.f_bavail * st.f_frsize)
}

fn tail(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .to_string()
}

fn clock(s: f64) -> String {
    let s = s as u64;
    format!("{}:{:02}", s / 60, s % 60)
}

pub fn main(a: &Args) -> Result<ExitCode, Fail> {
    let seeds = parse_seeds(a.last("--seeds").unwrap_or(DEFAULT_SEEDS)).map_err(error)?;
    // The configuration every run resolves to, checked once here rather than failing in
    // every run. With --cases and no command, each line is a whole command.
    let cfg = crate::config::resolve_any(a).map_err(error)?;
    // --crash-points: crashes on (the `crash` class, or `kill` when named), placed by the sweep
    // at each point; with machines on the machines a crash class names (`@MACHINE,...`; none: every
    // machine with faults).
    let mut scope: Option<String> = None;
    let kind: Option<String> = if a.has("--crash-points") {
        if let Some(f) = cfg.faults.iter().find(|f| {
            ["crash-permille=", "crash-at=", "crash-gap-ms="]
                .iter()
                .any(|k| f.starts_with(k))
        }) {
            return Err(error(format!(
                "--crash-points with --fault {f}: the sweep places the crash at each crash point itself"
            )));
        }
        let crash: Vec<(&str, Option<&str>)> = cfg
            .fault_classes
            .iter()
            .flat_map(|e| {
                let (names, at) = crate::faults::split_scope(e);
                names
                    .split(',')
                    .filter(|c| matches!(*c, "crash" | "kill"))
                    .map(move |c| (c, at))
            })
            .collect();
        if !crash.is_empty() && crash.iter().all(|(_, at)| at.is_some()) {
            let mut l: Vec<&str> = crash
                .iter()
                .flat_map(|(_, at)| at.unwrap().split(','))
                .collect();
            l.dedup();
            scope = Some(l.join(","));
        }
        Some(
            if crash.iter().any(|(c, _)| *c == "kill") {
                "kill"
            } else {
                "crash"
            }
            .to_string(),
        )
    } else {
        None
    };
    // --crash-points=N: at most N children of each base.
    let branch_max = match a.last("--crash-points").filter(|v| !v.is_empty()) {
        None => None,
        Some(v) => Some(
            v.parse::<usize>()
                .map_err(|_| error(format!("--crash-points={v}: not a number")))?,
        ),
    };
    let pairs = cfg.crash_pairs;
    if pairs.is_some() && kind.is_none() {
        return Err(error("[sweep] crash-pairs goes with --crash-points".into()));
    }
    if branch_max == Some(0) || pairs == Some(0) {
        return Err(error(
            "--crash-points=N and [sweep] crash-pairs are at least 1".into(),
        ));
    }
    // The machines a branch crashes (its `@MACHINE,...`, else every machine with faults): under
    // [sweep] crash-pairs a first crash's child counts the others' points.
    let scope_machines: Vec<String> = match &scope {
        Some(s) => s.split(',').map(str::to_string).collect(),
        None => cfg
            .machines
            .iter()
            .filter(|n| !n.no_faults)
            .map(|n| n.name.clone())
            .collect(),
    };
    if pairs.is_some() && scope_machines.len() < 2 {
        return Err(error(
            "[sweep] crash-pairs crashes two machines: it needs a run with machines and crashes on two or more".into(),
        ));
    }
    let cases: Option<Vec<Case>> = match a.last("--cases") {
        None => None,
        Some(f) => Some(read_cases(Path::new(f), &cfg.cmd).map_err(error)?),
    };
    if cases.is_none() && cfg.cmd.is_empty() {
        return Err(error(
            "no program: give -- CMD ARGS..., or [run] cmd in patina.toml".into(),
        ));
    }
    let keep = match a.last("--keep").unwrap_or("fail") {
        _ if std::env::var_os("PATINA_TEST_KEEP_NONE").is_some_and(|v| v == "1") => Keep::None,
        "fail" => Keep::Fail,
        "all" => Keep::All,
        k => return Err(error(format!("--keep: expected fail or all, not {k}"))),
    };
    let width = match a.num::<usize>("--jobs").map_err(error)? {
        Some(0) => return Err(error("--jobs is at least 1".into())),
        Some(n) => n,
        None => default_jobs(),
    };
    let max_findings = a.num::<usize>("--max-findings").map_err(error)?;
    // `--known FILE`, else `[sweep] known` in patina.toml.
    let known_file = a
        .last("--known")
        .map(PathBuf::from)
        .or_else(|| cfg.known.clone());
    let known = known_file
        .as_deref()
        .map(report::Known::read)
        .transpose()
        .map_err(error)?;
    let mut allow_unmet = cfg.allow_unmet.clone();
    allow_unmet.extend(a.all("--allow-unmet").iter().cloned());
    let sweep_scope = crate::config::SweepScope {
        target: cfg.sweep_target.clone(),
        allow_unmet,
        require: if cfg.require_set {
            Some(cfg.require.clone())
        } else {
            None
        },
        known: known_file
            .as_ref()
            .map(|p| std::path::absolute(p).unwrap_or_else(|_| p.clone())),
    };
    let budget = a.num::<u64>("--budget").map_err(error)?;
    let cmd_of = |case: Option<usize>| -> Vec<String> {
        match (case, &cases) {
            (Some(i), Some(c)) => c[i].cmd.clone(),
            _ => cfg.cmd.clone(),
        }
    };
    // Every program the runs start, resolved and hashed once: a run already in the sweep
    // directory is kept only if it ran the same program. A case's own settings are checked
    // here too (the sweep's, with the line's on top), and its mounts may hold its program.
    let mut programs: std::collections::BTreeMap<String, crate::config::Program> =
        Default::default();
    let list: Vec<Option<usize>> = match &cases {
        Some(c) => (0..c.len()).map(Some).collect(),
        None => vec![None],
    };
    // Each run's program, by its case.
    let mut program_of: std::collections::BTreeMap<Option<usize>, String> = Default::default();
    // The programs run with load-time points: planned here once before the runs start,
    // keyed with their coverage/cmplog/filter settings so the cache keys match the child runs.
    let mut planned: std::collections::BTreeSet<(String, bool, bool, Option<String>)> =
        Default::default();
    let mut first_cfg = None;
    for &i in &list {
        let at = |e: String| {
            error(match (i, &cases) {
                (Some(i), Some(c)) => format!("--cases line {}: {e}", c[i].line_no),
                _ => e,
            })
        };
        let ccfg = match (i, &cases) {
            (Some(i), Some(c)) if !c[i].flags.is_empty() => {
                let mut m = Args {
                    flags: a.flags.clone(),
                    positional: vec![],
                    cmd: Some(c[i].cmd.clone()),
                };
                for (f, v) in &c[i].flags {
                    let e = m.flags.entry(f).or_default();
                    if !find_flag(f).is_some_and(|x| x.repeat) {
                        e.clear();
                    }
                    e.push(v.clone());
                }
                crate::config::resolve_any(&m).map_err(at)?
            }
            _ => cfg.clone(),
        };
        let cmd = cmd_of(i);
        let key = format!(
            "{}\n{}\n{}",
            cmd[0],
            ccfg.image
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            serde_json::to_string(&ccfg.mounts).unwrap_or_default()
        );
        if !programs.contains_key(&key) {
            let img = ccfg
                .image
                .as_deref()
                .map(crate::image::resolve)
                .transpose()
                .map_err(at)?;
            let p = crate::config::program_in(
                &cmd[0],
                &ccfg.mounts,
                img.as_ref().map(|i| i.rootfs.as_path()),
            )
            .map_err(at)?;
            programs.insert(key.clone(), p);
        }
        if ccfg.preempt.points() {
            planned.insert((
                key.clone(),
                ccfg.coverage,
                ccfg.cmplog,
                ccfg.coverage_filter.clone(),
            ));
        }
        if first_cfg.is_none() {
            first_cfg = Some((ccfg, key.clone()));
        }
        program_of.insert(i, key);
    }
    let probe_program = {
        let (mut probe, key) = first_cfg.unwrap();
        probe.cmd = cmd_of(list[0]);
        let o = probe.opts_with(programs[&key].clone()).map_err(error)?;
        crate::launch::preflight(&o).map_err(error)?;
        o.program
    };
    let program_key = |case: Option<usize>| -> &String { &program_of[&case] };

    let out = crate::absolute(PathBuf::from(a.last("--out").unwrap_or("patina-out/sweep")));
    if let Ok(rd) = std::fs::read_dir(&out) {
        let names: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        // A sweep's own directory (`sweep.json`) is resumed or replaced as before, and an 0.5
        // campaign's (`campaign-state.json`, beside stores of its own) is replaced. Anything
        // else is replaced only when every entry in it is one patina writes (`run.json` alone
        // is a common name); an entry of another kind is named and nothing is deleted.
        let own = |n: &String| n == SWEEP_FILE || n == "campaign-state.json";
        if !names.is_empty() && !names.iter().any(own) {
            let ours = |n: &String| {
                PATINA_OUTPUT.contains(&n.as_str())
                    || RUN_OUTPUT.contains(&n.as_str())
                    || n.starts_with("seed-")
                    || n.strip_prefix("boot-")
                        .is_some_and(|k| k.parse::<u32>().is_ok())
            };
            let marked = names
                .iter()
                .any(|n| PATINA_OUTPUT.contains(&n.as_str()) || n.starts_with("seed-"));
            if let Some(other) = names.iter().filter(|n| !ours(n)).min() {
                return Err(error(format!(
                    "{}: exists and holds {other:?}, which patina does not write; give another --out",
                    out.display()
                )));
            }
            if !marked {
                return Err(error(format!(
                    "{}: exists and holds no patina output (none of {}, seed-N); give another --out",
                    out.display(),
                    PATINA_OUTPUT.join(", ")
                )));
            }
        }
    }
    // With whole-command cases there is no one program: each run's is checked on resume.
    let ident = identity(
        &cfg,
        (!cfg.cmd.is_empty()).then_some(&probe_program.sha256),
        kind.is_some(),
        pairs,
    )
    .map_err(error)?;
    if out.is_dir() {
        if let Some(why) = differs(&out, &ident) {
            eprintln!(
                "sweep: {} holds another sweep ({why}); replacing it",
                out.display()
            );
            std::fs::remove_dir_all(&out).map_err(|e| error(format!("{}: {e}", out.display())))?;
        }
    }
    std::fs::create_dir_all(&out).map_err(|e| error(format!("{}: {e}", out.display())))?;
    // `--crash-points=N` is a stopping rule, not part of the sweep's identity (a larger one adds
    // to the children run): recorded for the report.
    let mut recorded = ident.clone();
    recorded["crash_points_max"] = serde_json::json!(branch_max);
    if let Some(t) = &sweep_scope.target {
        recorded["target"] = serde_json::json!(t);
    }
    if !sweep_scope.allow_unmet.is_empty() {
        recorded["allow_unmet"] = serde_json::json!(&sweep_scope.allow_unmet);
    }
    if let Some(req) = &sweep_scope.require {
        recorded["require"] = serde_json::json!(req);
    }
    if let Some(k) = &sweep_scope.known {
        recorded["known"] = serde_json::json!(k.display().to_string());
    }
    write_json(&out.join(SWEEP_FILE), &recorded).map_err(error)?;

    let run_dir = |seed: u64, case: Option<usize>, point: Option<&report::Point>| -> PathBuf {
        let mut dir = out.join(match point {
            Some(p) if p.n > 0 => format!("seed-{seed}@{}", p.label()),
            _ => format!("seed-{seed}"),
        });
        if let (Some(i), Some(c)) = (case, &cases) {
            dir = dir.join(&c[i].dir);
        }
        dir
    };
    // What a run needs: none when the directory already holds it judged by this checker (a
    // resumed sweep), a new verdict when another checker judged it and its logs are kept, else
    // the run.
    let want_check = cfg
        .check
        .as_ref()
        .map(|c| serde_json::to_value(c).unwrap())
        .unwrap_or_default();
    let fresh =
        |seed: u64, case: Option<usize>, point: Option<report::Point>| -> Result<Fresh, Fail> {
            let dir = run_dir(seed, case, point.as_ref());
            let sha = &programs[program_key(case)].sha256;
            let have = have(
                &dir,
                case.map(|i| cases.as_ref().unwrap()[i].text.as_str()),
                sha,
                &want_check,
            );
            let run = |stale| -> Result<Fresh, Fail> {
                if dir.exists() {
                    std::fs::remove_dir_all(&dir)
                        .map_err(|e| error(format!("{}: {e}", dir.display())))?;
                }
                Ok(Fresh::Run(
                    Job::Run {
                        seed,
                        case,
                        dir: dir.clone(),
                        point: point.clone(),
                    },
                    stale,
                ))
            };
            match have {
                Have::Current => Ok(Fresh::Kept),
                Have::Stale => Ok(Fresh::Rejudge(Job::Run {
                    seed,
                    case,
                    dir: dir.clone(),
                    point,
                })),
                Have::StalePruned => run(true),
                Have::Missing => run(false),
            }
        };
    let mut judged_again = Judged::default();
    let mut jobs = vec![];
    let mut total = 0;
    for &seed in &seeds {
        for &case in &list {
            total += 1;
            match fresh(seed, case, kind.as_ref().map(|_| report::Point::default()))? {
                Fresh::Kept => {}
                Fresh::Rejudge(j) => judged_again.jobs.push(j),
                Fresh::Run(j, stale) => {
                    judged_again.rerun += stale as usize;
                    jobs.push(j);
                }
            }
        }
    }
    jobs.extend(judged_again.settle(cfg.check.as_ref(), width)?);
    judged_again.say(&out);
    let todo = jobs.len();
    let mut unfinished: std::collections::BTreeMap<u64, usize> = Default::default();
    for j in &jobs {
        if let Job::Run { seed, .. } = j {
            *unfinished.entry(*seed).or_default() += 1;
        }
    }

    // What each `patina run` is given besides its seed, directory and command.
    let mut pass: Vec<String> = vec![];
    for (name, vals) in &a.flags {
        if OWN.contains(name) {
            continue;
        }
        let f = find_flag(name).unwrap();
        for v in vals {
            pass.push(name.to_string());
            if !f.value_for(crate::cli::Cmd::Sweep).is_empty() {
                pass.push(v.clone());
            }
        }
    }
    let exe = std::env::current_exe().map_err(|e| error(format!("patina binary: {e}")))?;
    let child = |job: &Job| -> Command {
        let mut c = Command::new(&exe);
        match job {
            Job::Run {
                seed,
                case,
                dir,
                point,
            } => {
                c.arg("run")
                    .arg("--seed")
                    .arg(seed.to_string())
                    .arg("--out")
                    .arg(dir)
                    .args(["--format", "json"])
                    .args(&pass);
                if kind.is_some() {
                    let at = |s: &str| format!("@{s}");
                    let crash = match point {
                        Some(p) if p.n2 > 0 => vec![
                            format!("crash-at={}@{}", p.n, p.machine),
                            format!("crash-at={}@{}", p.n2, p.machine2),
                        ],
                        Some(p) if p.n > 0 && !p.machine.is_empty() => {
                            // Under [sweep] crash-pairs the other machines count their points too.
                            let others: Vec<&str> = scope_machines
                                .iter()
                                .filter(|n| **n != p.machine)
                                .map(String::as_str)
                                .collect();
                            let mut v = vec![format!("crash-at={}{}", p.n, at(&p.machine))];
                            if pairs.is_some() {
                                v.push(format!("crash-permille=0@{}", others.join(",")));
                            }
                            v
                        }
                        Some(p) if p.n > 0 => vec![format!("crash-at={}", p.n)],
                        _ => vec![format!(
                            "crash-permille=0{}",
                            scope.as_deref().map(at).unwrap_or_default()
                        )],
                    };
                    for f in crash {
                        c.arg("--fault").arg(f);
                    }
                }
                // The case's own settings, after the sweep's: a later --disk or --stdin
                // replaces the sweep's, --mount and --env add to them.
                if let (Some(i), Some(cs)) = (case, &cases) {
                    for (f, v) in &cs[*i].flags {
                        c.arg(f).arg(v);
                    }
                }
                c.arg("--").args(cmd_of(*case));
                // The case, for a checker (`check::CASE_VAR`) and the run's run.json.
                match (case, &cases) {
                    (Some(i), Some(cs)) => c
                        .env(crate::check::CASE_VAR, &cs[*i].shown)
                        .env(crate::check::CASE_NAME_VAR, &cs[*i].dir)
                        .env(crate::check::CASE_ID_VAR, &cs[*i].id)
                        .env(crate::check::CASE_LINE_VAR, &cs[*i].text),
                    _ => c
                        .env_remove(crate::check::CASE_VAR)
                        .env_remove(crate::check::CASE_NAME_VAR)
                        .env_remove(crate::check::CASE_ID_VAR)
                        .env_remove(crate::check::CASE_LINE_VAR),
                };
            }
            Job::Replay { dir, out } => {
                c.arg("replay")
                    .arg(dir)
                    .arg("--out")
                    .arg(out)
                    .args(["--format", "json"]);
            }
        }
        c
    };

    // Pre-resolve base Opts once per case (or once for the sweep) so worker threads execute
    // `Job::Run` in-process on persistent `BatchWorker` instances (reusing `SandboxWorker`,
    // `PersistentBroker`/`Planner.known`, `ScanTab`, and memfds) without per-seed subprocess
    // spawns or re-hashing the guest binary on every seed.
    let use_inproc =
        !crate::profile::enabled() && std::env::var_os("PATINA_NO_SWEEP_BATCH").is_none();
    let resolve_base = |case: Option<usize>| -> Res<crate::config::Opts> {
        let mut argv: Vec<String> = vec!["--seed".into(), "1".into()];
        argv.extend(pass.iter().cloned());
        if let (Some(i), Some(cs)) = (case, &cases) {
            for (f, v) in &cs[i].flags {
                argv.push(f.to_string());
                argv.push(v.clone());
            }
        }
        argv.push("--".into());
        argv.extend(cmd_of(case).iter().cloned());
        let parsed = crate::cli::parse(crate::cli::Cmd::Run, &argv)?;
        let case_ov = match (case, &cases) {
            (Some(i), Some(cs)) => Some(crate::config::CaseOverride {
                shown: cs[i].shown.clone(),
                name: cs[i].dir.clone(),
                id: cs[i].id.clone(),
                line: cs[i].text.clone(),
            }),
            _ => None,
        };
        let c = crate::config::resolve_with_case(&parsed, case_ov.as_ref())?;
        let o = c.opts()?;
        crate::launch::preflight(&o)?;
        Ok(o)
    };
    let pre_single: Option<Res<crate::config::Opts>> =
        (use_inproc && cases.is_none()).then(|| resolve_base(None));
    let pre_cases: Vec<Res<crate::config::Opts>> = if use_inproc {
        match &cases {
            Some(cs) => (0..cs.len()).map(|i| resolve_base(Some(i))).collect(),
            None => vec![],
        }
    } else {
        vec![]
    };
    let crash_faults_for = |point: &Option<report::Point>| -> Vec<String> {
        if kind.is_none() {
            return vec![];
        }
        let at = |s: &str| format!("@{s}");
        match point {
            Some(p) if p.n2 > 0 => vec![
                format!("crash-at={}@{}", p.n, p.machine),
                format!("crash-at={}@{}", p.n2, p.machine2),
            ],
            Some(p) if p.n > 0 && !p.machine.is_empty() => {
                let others: Vec<&str> = scope_machines
                    .iter()
                    .filter(|n| **n != p.machine)
                    .map(String::as_str)
                    .collect();
                let mut v = vec![format!("crash-at={}{}", p.n, at(&p.machine))];
                if pairs.is_some() {
                    v.push(format!("crash-permille=0@{}", others.join(",")));
                }
                v
            }
            Some(p) if p.n > 0 => vec![format!("crash-at={}", p.n)],
            _ => vec![format!(
                "crash-permille=0{}",
                scope.as_deref().map(at).unwrap_or_default()
            )],
        }
    };
    let has_crash_points = kind.is_some();
    let log_policy_for = |o: &crate::config::Opts| log_policy_for_run(o, keep, has_crash_points);
    if use_inproc {
        crate::sys::raise_nofile_soft_limit(crate::sys::WORKER_NOFILE_TARGET);
    }
    crate::sys::enable_in_process_cancel();
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }
    let case_text: Vec<String> = cases.iter().flatten().map(|c| c.text.clone()).collect();
    let mut st = State {
        cases: case_text,
        tty: std::io::stderr().is_terminal(),
        t0: Instant::now(),
        last_line: Instant::now(),
        todo,
        done: 0,
        finding_runs: 0,
        known_runs: 0,
        known: known.as_ref(),
        groups: BTreeSet::new(),
        pending: Default::default(),
        unfinished,
        finding_groups: 0,
        stopped: None,
        keep,
        width,
        max_findings,
        budget,
        out: out.clone(),
        run_bytes: (cfg.log_limit << 20) + (64 << 20),
        cut: false,
        bases: Default::default(),
        branch: kind.is_some(),
        pairs,
        cov_union: crate::coverage::SweepCoverageUnion::load_existing(&out).map_err(error)?,
        pending_cov_prune: Vec::new(),
        cov_dirty: 0,
        cov_error: None,
    };
    // When resuming an interrupted/SIGKILLed sweep (or extending one with new seeds), fold any
    // completed runs already in `out` whose `coverage.bin` was not yet checkpointed into
    // `out/coverage.bin`, then checkpoint and prune stale sidecars.
    {
        let existing = report::collect(std::slice::from_ref(&out)).map_err(error)?;
        for r in &existing {
            let outcome = r.result["outcome"].as_str().unwrap_or("internal");
            let checked = keep == Keep::Fail
                && r.result["check"]["verdict"]
                    .as_str()
                    .is_some_and(|v| v != "not-run");
            let defect = crate::result::self_check_failed(&r.result);
            let prune_cov =
                keep == Keep::None || (outcome == "ok" && keep != Keep::All && !checked && !defect);
            st.merge_run_coverage(&r.dir, prune_cov).map_err(error)?;
        }
        st.checkpoint_cov_union().map_err(error)?;
    }
    if todo < total {
        st.say(&format!(
            "sweep: {} of {total} runs of this sweep already in {}; running {todo}",
            total - todo,
            out.display()
        ));
    }
    if let Some(free) = free_bytes(&out).filter(|f| *f < st.run_bytes * width as u64) {
        return Err(error(format!(
            "the filesystem holding {} has {} free; {width} runs at once may write {} each ([run] log-limit and their output): free space, or lower -j or [run] log-limit",
            out.display(),
            report::bytes(free),
            report::bytes(st.run_bytes)
        )));
    }
    // With load-time points, warm and keep a shared `Planner` per `(coverage, cmplog, filter)`
    // (all sharing one `known` FD cache) so all in-process `BatchWorker` threads reuse a single
    // read-only `.plan` FD per ELF image (`O(#images)` instead of `O(jobs * #images)`) and never
    // re-run `warm_all` on every seed.
    type PlanKey = (bool, bool, Option<String>);
    let mut shared_planners: std::collections::BTreeMap<PlanKey, crate::rewrite::cache::Planner> =
        std::collections::BTreeMap::new();
    if (todo > 0 || (use_inproc && kind.is_some())) && !planned.is_empty() {
        let build = crate::result::build().map_err(error)?;
        let threads = width.min(crate::rewrite::default_threads());
        let mut root_planner: Option<crate::rewrite::cache::Planner> = None;
        for (key, coverage, cmplog, filter_spec) in &planned {
            let plan_key = (*coverage, *cmplog, filter_spec.clone());
            let p = shared_planners.entry(plan_key).or_insert_with(|| {
                let filter = match filter_spec.as_deref() {
                    Some(spec) => crate::rewrite::cache::CoverageFilter::parse(spec),
                    None => crate::rewrite::cache::CoverageFilter::default_sut_only(),
                };
                match &root_planner {
                    Some(root) => root.session_with_config(*coverage, *cmplog, filter),
                    None => {
                        let created = crate::rewrite::cache::Planner::new_with_coverage(
                            build, threads, *coverage,
                        )
                        .with_cmplog(*cmplog)
                        .with_coverage_filter(filter);
                        root_planner = Some(created.session());
                        created
                    }
                }
            });
            if todo > 0 || kind.is_some() {
                crate::rewrite::cache::warm_all(p, &programs[key].host);
            }
        }
        if !use_inproc {
            shared_planners.clear();
        }
    }
    let inproc_runner = |job: &Job,
                         cpu: usize,
                         bw: &mut crate::launch::BatchWorker,
                         last_case: &mut Option<Option<usize>>,
                         server: Option<&crate::check::Server>|
     -> Option<(Vec<u8>, Vec<u8>)> {
        let Job::Run {
            seed,
            case,
            dir,
            point,
        } = job
        else {
            return None;
        };
        let base = match case {
            Some(i) => pre_cases.get(*i)?,
            None => pre_single.as_ref()?,
        };
        let base = match base {
            Ok(o) => o,
            Err(e) => {
                let v = error_json(Outcome::Error, "usage", e);
                return Some((serde_json::to_vec(&v).unwrap_or_default(), vec![]));
            }
        };
        let cf = crash_faults_for(point);
        let o = match base.for_batch_with_overrides(
            *seed,
            &[],
            &[],
            &cf,
            &std::collections::BTreeMap::new(),
            None,
        ) {
            Ok(o) => o,
            Err(e) => {
                let v = error_json(Outcome::Error, "usage", &e);
                return Some((serde_json::to_vec(&v).unwrap_or_default(), vec![]));
            }
        };
        // Different `--cases` may carry different `--disk`/`--mount` layouts: drop any cached
        // `SandboxWorker` when switching cases while keeping `PersistentBroker`/shared `Planner`.
        if *last_case != Some(*case) {
            bw.reset_sandbox();
            *last_case = Some(*case);
        }
        bw.set_log_policy(log_policy_for(&o));
        let flush_lazy_on_fail = keep != Keep::None;
        let shared_planner = shared_planner_for(&o, &shared_planners);
        match crate::launch::run_one_with_batch_worker(
            &o,
            dir,
            cpu,
            false,
            shared_planner,
            bw,
            server,
            flush_lazy_on_fail,
        ) {
            Ok((_, r)) => Some((serde_json::to_vec(&r).unwrap_or_default(), vec![])),
            Err(e) => {
                if INTERRUPTED.load(SeqCst) {
                    Some((vec![], vec![]))
                } else {
                    let v = error_json(Outcome::Internal, "internal", &e);
                    Some((serde_json::to_vec(&v).unwrap_or_default(), e.into_bytes()))
                }
            }
        }
    };
    let inproc_opt: Option<&InProcFn<'_>> = use_inproc.then_some(&inproc_runner);
    let serve = cfg.check.as_ref().filter(|k| k.serve);
    // Runs judged again count as finished runs: pruned or cut by --keep, their findings
    // toward --max-findings, which may stop the sweep before it starts a run.
    st.rejudged(std::mem::take(&mut judged_again.done));
    let mut not_started = if st.stopped.is_some() {
        jobs.len()
    } else {
        pool(jobs, width, &child, inproc_opt, serve, |d, running, now| {
            st.event(d, running, now)
        })
    };
    st.flush(true);
    if kind.is_some() && st.stopped.is_none() && !INTERRUPTED.load(SeqCst) {
        // The children: each base's crash points, points ascending, seeds (and cases)
        // round-robin.
        // With machines, each machine's points of a seed are tried in turn at each ordinal.
        let mut most = 0;
        let mut per_machine: Vec<(String, u64)> = vec![];
        for &seed in &seeds {
            for &case in &list {
                let b = run_dir(seed, case, Some(&report::Point::default()));
                let r = read_json(&b.join("result.json")).unwrap_or_default();
                let run = read_json(&b.join("run.json")).unwrap_or_default();
                let pts = report::base_points(&r, &run);
                for (n, k) in &pts {
                    most = most.max(*k);
                    match per_machine.iter_mut().find(|x| x.0 == *n) {
                        Some(x) => x.1 += k,
                        None => per_machine.push((n.clone(), *k)),
                    }
                }
                st.bases.insert((seed, case), (pts, b));
            }
        }
        let points: u64 = per_machine.iter().map(|x| x.1).sum();
        let by_machine: Vec<String> = per_machine
            .iter()
            .filter(|x| !x.0.is_empty())
            .map(|(n, k)| format!("{n} {k}"))
            .collect();
        // Each base's children: its points, or with --crash-points=N a sample by machine and kind of
        // operation (`branch::places`).
        let sample = |items: &[(report::Point, String)], key: u64| -> Vec<report::Point> {
            let mut o: Vec<usize> = match branch_max {
                Some(m) => {
                    // By machine (a pair's two machines), then the kind of operation at the point.
                    let mut o = crate::branch::sample_order(items, key, |x| {
                        let (g, k) = x.1.rsplit_once('/').unwrap_or(("", &x.1));
                        (g.to_string(), k.to_string())
                    });
                    o.truncate(m);
                    o
                }
                None => (0..items.len()).collect(),
            };
            o.sort();
            o.into_iter().map(|i| items[i].0.clone()).collect()
        };
        let mut level: Vec<(u64, Option<usize>, report::Point)> = vec![];
        for (&(seed, case), (pts, b)) in &st.bases {
            let d = read_json(&b.join(crate::branch::FILE))
                .unwrap_or_else(|_| crate::branch::describe(b, pts));
            let mut items = vec![];
            for (n, k) in pts {
                let d = &d["machines"][n.as_str()];
                for p in 1..=*k {
                    let kind = d["kinds"][(p - 1) as usize].as_str().unwrap_or("");
                    items.push((report::Point::child(p, n), format!("{n}/{kind}")));
                }
            }
            for p in sample(&items, crate::branch::sample_key(seed, case, 1)) {
                level.push((seed, case, p));
            }
        }
        st.say(&format!(
            "sweep: {}, {}{}{}",
            report::count(
                st.bases.len(),
                if cases.is_some() { "base" } else { "seed" }
            ),
            report::count(points as usize, "crash point"),
            if by_machine.is_empty() {
                String::new()
            } else {
                format!(" ({})", by_machine.join(", "))
            },
            if level.len() < points as usize {
                format!(", a sample of {} (--crash-points=N)", level.len())
            } else {
                String::new()
            }
        ));
        // Level 1, the first crashes; level 2 ([sweep] crash-pairs), a second machine's crash at each
        // of its next points after a first crash whose child ended ok.
        for depth in 1..=(1 + pairs.is_some() as u64) {
            if depth == 2 {
                if st.stopped.is_some() || INTERRUPTED.load(SeqCst) {
                    break;
                }
                // Each base's first crashes, whatever order they ran in.
                let mut firsts: std::collections::BTreeMap<_, Vec<report::Point>> =
                    Default::default();
                for (seed, case, p) in std::mem::take(&mut level) {
                    firsts.entry((seed, case)).or_default().push(p);
                }
                let mut all = 0;
                for ((seed, case), ps) in firsts {
                    let mut items = vec![];
                    for a in ps {
                        let d = run_dir(seed, case, Some(&a));
                        let w = read_json(&d.join(crate::branch::FILE)).unwrap_or_default();
                        for (b, l) in w["after"].as_object().into_iter().flatten() {
                            for x in l.as_array().into_iter().flatten() {
                                if let Some(j) = x[0].as_u64() {
                                    let kind = x[1].as_str().unwrap_or("");
                                    items.push((a.then(j, b), format!("{}/{b}/{kind}", a.machine)));
                                }
                            }
                        }
                    }
                    all += items.len();
                    for p in sample(&items, crate::branch::sample_key(seed, case, 2)) {
                        level.push((seed, case, p));
                    }
                }
                st.say(&format!(
                    "sweep: {} after a first crash{}",
                    report::count(all, "pair"),
                    if level.len() < all {
                        format!(", a sample of {} (--crash-points=N)", level.len())
                    } else {
                        String::new()
                    }
                ));
            }
            // Points ascending, seeds (and cases) round-robin; with machines, each machine's points
            // of a seed in turn at each ordinal.
            level.sort_by(|x, y| (x.2.n, x.0, x.1, &x.2).cmp(&(y.2.n, y.0, y.1, &y.2)));
            let mut children = vec![];
            let mut have = 0;
            for (seed, case, p) in &level {
                match fresh(*seed, *case, Some(p.clone()))? {
                    Fresh::Run(j, stale) => {
                        judged_again.rerun += stale as usize;
                        children.push(j)
                    }
                    Fresh::Kept => have += 1,
                    Fresh::Rejudge(j) => {
                        have += 1;
                        judged_again.jobs.push(j)
                    }
                }
            }
            let again = judged_again.settle(cfg.check.as_ref(), st.width)?;
            have -= again.len();
            children.extend(again);
            judged_again.say(&out);
            if have > 0 {
                st.say(&format!(
                    "sweep: {have} of {} {} already in {}; running {}",
                    level.len(),
                    if depth == 1 { "children" } else { "pairs" },
                    out.display(),
                    children.len()
                ));
            }
            st.todo += children.len();
            // Children of all seeds run interleaved: announce each group as it is found.
            st.unfinished.clear();
            st.rejudged(std::mem::take(&mut judged_again.done));
            not_started = if st.stopped.is_some() {
                children.len()
            } else {
                pool(
                    children,
                    st.width,
                    &child,
                    inproc_opt,
                    serve,
                    |d, running, now| st.event(d, running, now),
                )
            };
            st.flush(true);
        }
    }
    let interrupted = INTERRUPTED.load(SeqCst);
    if interrupted {
        st.stopped = Some("interrupted".into());
        // Runs that were terminated left a directory without a result.
        let rd = std::fs::read_dir(&out).into_iter().flatten().flatten();
        for d in rd.filter(|e| e.file_name().to_string_lossy().starts_with("seed-")) {
            let d = d.path();
            let partial = match &cases {
                None => vec![d],
                Some(c) => c.iter().map(|c| d.join(&c.dir)).collect(),
            };
            for p in partial {
                if p.is_dir() && !p.join("result.json").exists() {
                    let _ = std::fs::remove_dir_all(p);
                }
            }
        }
    }
    if st.tty {
        st.say("");
    }
    if not_started > 0 && st.stopped.is_some() {
        st.say(&format!(
            "sweep: {} not started",
            report::count(not_started, "run")
        ));
    }

    // Replay the first seed of each finding once.
    let runs = report::collect(std::slice::from_ref(&out)).map_err(error)?;
    if !interrupted {
        let (v, _) = report::build(
            &runs,
            &crate::config::SweepScope::default(),
            known.as_ref(),
            None,
            "",
        );
        let mut replays = vec![];
        for g in v["groups"].as_array().unwrap() {
            let finding = Outcome::ALL
                .iter()
                .any(|o| g["run_outcome"] == o.name() && o.exit() == 1);
            if finding && g["known"].is_null() && g["replay"].is_null() {
                let dir = PathBuf::from(g["first"]["dir"].as_str().unwrap());
                let rel = dir.strip_prefix(&out).unwrap_or(&dir).to_path_buf();
                replays.push(Job::Replay {
                    dir,
                    out: out.join(".replay").join(rel),
                });
            }
        }
        if !replays.is_empty() {
            st.say(&format!(
                "sweep: replaying the first seed of {}",
                report::count(replays.len(), "finding")
            ));
            pool(replays, st.width, &child, None, None, |d, _, _| {
                if let Some(d) = d {
                    replayed(d);
                }
                Then::Go
            });
        }
        // Re-run up to `no_faults_needed(failing, total).min(NO_FAULTS_MAX)` seeds of each
        // faulted finding group with `--faults none` (failing seeds first, then other sweep
        // seeds), skipping groups where any failing run had zero faults fired.
        let mut by_group: std::collections::BTreeMap<(String, Option<String>), Vec<&report::Run>> =
            Default::default();
        for r in &runs {
            let outcome = r.result["outcome"].as_str().unwrap_or("");
            if !report::is_finding(outcome) {
                continue;
            }
            if known
                .as_ref()
                .is_some_and(|k| k.id_of(r.case.as_deref(), &r.result).is_some())
            {
                continue;
            }
            let sig = report::signature_of(&r.result);
            let gcase = report::group_case(&sig, r.case.as_deref());
            by_group.entry((sig, gcase)).or_default().push(r);
        }
        let mut sorted_all: Vec<&report::Run> = runs.iter().collect();
        sorted_all.sort_by_key(|r| (r.seed, r.point.clone(), r.case_pos, r.dir.clone()));
        let mut no_faults_groups: Vec<NoFaultsGroup> = vec![];
        for ((sig, gcase), mut g_runs) in by_group {
            g_runs.sort_by_key(|r| (r.seed, r.point.clone(), r.case_pos, r.dir.clone()));
            if !g_runs.iter().any(|r| report::has_active_faults(&r.run)) {
                continue;
            }
            if g_runs.iter().any(|r| !report::has_fired_faults(&r.result)) {
                continue;
            }
            let first_run = g_runs[0];
            if first_run.dir.join(report::NO_FAULTS_FILE).is_file() {
                continue;
            }
            let target_n = report::no_faults_needed(g_runs.len(), runs.len()).min(NO_FAULTS_MAX);
            let mut seen_seeds = std::collections::BTreeSet::new();
            let mut selected: Vec<(String, u64)> = vec![];
            for r in &g_runs {
                if seen_seeds.insert(r.seed) {
                    selected.push((report::run_label(r), r.seed));
                    if selected.len() >= target_n {
                        break;
                    }
                }
            }
            if selected.len() < target_n {
                for r in &sorted_all {
                    if r.result["outcome"] != "ok" {
                        continue;
                    }
                    if let Some(ref c) = gcase {
                        if r.case.as_deref() != Some(c.as_str()) {
                            continue;
                        }
                    }
                    if seen_seeds.insert(r.seed) {
                        selected.push((report::run_label(r), r.seed));
                        if selected.len() >= target_n {
                            break;
                        }
                    }
                }
            }
            if !selected.is_empty() {
                no_faults_groups.push(NoFaultsGroup {
                    first_dir: first_run.dir.clone(),
                    orig_sig: sig,
                    seeds: selected,
                });
            }
        }
        if !no_faults_groups.is_empty() && !INTERRUPTED.load(SeqCst) {
            st.say(&format!(
                "sweep: checking {} with --faults none",
                report::count(no_faults_groups.len(), "finding")
            ));
            run_no_faults_checks(
                no_faults_groups,
                &out.join(".no-faults"),
                st.width,
                use_inproc,
                &shared_planners,
            );
            let _ = std::fs::remove_dir_all(out.join(".no-faults"));
        }
    }
    if keep == Keep::None {
        for r in &runs {
            prune(&r.dir);
            st.merge_run_coverage(&r.dir, true).map_err(error)?;
        }
    }
    // With a checker every run it read stays whole enough to judge again.
    if keep == Keep::Fail && !interrupted && cfg.check.is_none() {
        for dir in thin(&runs, known.as_ref()) {
            st.merge_run_coverage(&dir, true).map_err(error)?;
        }
    }
    st.checkpoint_cov_union().map_err(error)?;
    if let Some(e) = st.cov_error.take() {
        return Err(error(e));
    }
    let runs = report::collect(std::slice::from_ref(&out)).map_err(error)?;
    st.say(&format!(
        "sweep: {} kept in {}{}",
        report::bytes(bytes_under(&out)),
        out.display(),
        if st.cut {
            "; logs over 4 MiB keep their first and last MiB (the run's seed reproduces the whole log: patina replay RUNDIR)"
        } else {
            ""
        }
    ));
    let head = SweepHead {
        seconds: st.t0.elapsed().as_secs_f64(),
        jobs: width,
        lowered_to: Some(st.width).filter(|w| *w != width),
        stopped: st.stopped.clone(),
    };
    // `sweep.json` already records target, allow_unmet, require, and known, so the summary hint
    // needs only `--group N DIR` and works from any directory.
    let again = format!(
        "patina inspect summary --group N {}",
        report::quote(&out.display().to_string())
    );
    let (v, text) = report::build(&runs, &sweep_scope, known.as_ref(), Some(head), &again);
    write_json(&out.join("report.json"), &v).map_err(error)?;
    if a.json() {
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        print!("{text}");
    }
    if interrupted {
        return Ok(ExitCode::from(Outcome::Error.exit()));
    }
    Ok(ExitCode::from(v["exit"].as_u64().unwrap_or(2) as u8))
}

/// Record a replay's verdict beside the run it replayed (`replay.json`); keep the replay's
/// directory only when it differed.
fn replayed(d: Done) {
    let Job::Replay { dir, out } = &d.job else {
        return;
    };
    let r = read_json(&out.join("result.json"));
    let v = match &r {
        Ok(r) if r["outcome"] == "nondeterministic" => {
            serde_json::json!({"result": "nondeterministic", "message": r["message"], "dir": out})
        }
        Ok(r) if r["stop"] == "check-unstable" || r["stop"] == "inputs-changed" => {
            serde_json::json!({"result": r["stop"], "message": r["message"], "dir": out})
        }
        Ok(_) => serde_json::json!({"result": "identical", "message": ""}),
        Err(_) => serde_json::json!({"result": "error", "message": tail(&d.stderr)}),
    };
    let _ = write_json(&dir.join("replay.json"), &v);
    if v["result"] == "identical" {
        let _ = std::fs::remove_dir_all(out);
    }
}

/// Maximum seeds re-run with `--faults none` per finding group.
const NO_FAULTS_MAX: usize = 20;

struct NoFaultsGroup {
    first_dir: PathBuf,
    orig_sig: String,
    seeds: Vec<(String, u64)>,
}

fn log_policy_for_run(
    o: &crate::config::Opts,
    keep: Keep,
    has_crash_points: bool,
) -> crate::launch::LogPolicy {
    if o.cfg.observe || has_crash_points || keep == Keep::All {
        return crate::launch::LogPolicy::Disk;
    }
    if keep == Keep::None {
        if o.cfg
            .check
            .as_ref()
            .is_some_and(crate::check::reads_boundary_log)
        {
            return crate::launch::LogPolicy::Disk;
        }
        if o.cfg.fault_classes.is_empty()
            && o.cfg.faults.is_empty()
            && o.cfg.machines.is_empty()
            && o.cfg.rules.is_none()
        {
            return crate::launch::LogPolicy::Discard;
        }
        return crate::launch::LogPolicy::MemfdLazy {
            cut_over: CUT_OVER,
            cut_keep: CUT_KEEP,
        };
    }
    // Keep::Fail:
    if let Some(c) = o.cfg.check.as_ref() {
        if crate::check::reads_boundary_log(c) {
            crate::launch::LogPolicy::Disk
        } else {
            crate::launch::LogPolicy::MemfdCut {
                cut_over: CUT_OVER,
                cut_keep: CUT_KEEP,
            }
        }
    } else {
        crate::launch::LogPolicy::MemfdLazy {
            cut_over: CUT_OVER,
            cut_keep: CUT_KEEP,
        }
    }
}

fn shared_planner_for<'a>(
    o: &crate::config::Opts,
    shared_planners: &'a std::collections::BTreeMap<
        (bool, bool, Option<String>),
        crate::rewrite::cache::Planner,
    >,
) -> Option<&'a crate::rewrite::cache::Planner> {
    o.cfg
        .preempt
        .points()
        .then(|| {
            shared_planners.get(&(o.cfg.coverage, o.cfg.cmplog, o.cfg.coverage_filter.clone()))
        })
        .flatten()
}

fn no_faults_error(run_label: &str, seed: u64, message: String) -> serde_json::Value {
    serde_json::json!({
        "run": run_label,
        "seed": seed,
        "reproduces": false,
        "same_signature": false,
        "outcome": "error",
        "signature": serde_json::Value::Null,
        "message": message,
    })
}

/// Re-run sampled seeds of each faulted finding group with `--faults none`, writing the group's
/// results to `no-faults.json` beside the group's first failing run.
fn run_no_faults_checks(
    groups: Vec<NoFaultsGroup>,
    tmp_root: &Path,
    width: usize,
    use_inproc: bool,
    shared_planners: &std::collections::BTreeMap<
        (bool, bool, Option<String>),
        crate::rewrite::cache::Planner,
    >,
) {
    let mut flat: Vec<(usize, PathBuf, PathBuf, String, u64, String)> = vec![];
    for (gi, g) in groups.iter().enumerate() {
        for (si, (run_label, seed)) in g.seeds.iter().enumerate() {
            flat.push((
                gi,
                g.first_dir.clone(),
                tmp_root.join(format!("g{gi}-s{si}")),
                run_label.clone(),
                *seed,
                g.orig_sig.clone(),
            ));
        }
    }
    let queue = Mutex::new(flat.into_iter().collect::<VecDeque<_>>());
    let results: Mutex<Vec<Vec<(u64, serde_json::Value)>>> = Mutex::new(vec![vec![]; groups.len()]);
    let cpus = crate::launch::allowed_cpus();
    let workers = width.min(queue.lock().unwrap().len()).max(1);
    std::thread::scope(|sc| {
        for w in 0..workers {
            let queue = &queue;
            let results = &results;
            let cpu = cpus[w * cpus.len() / workers];
            sc.spawn(move || {
                let mut bw = use_inproc.then(crate::launch::BatchWorker::new);
                loop {
                    if INTERRUPTED.load(SeqCst) {
                        return;
                    }
                    let Some((gi, first_dir, nf_out, run_label, seed, orig_sig)) =
                        queue.lock().unwrap().pop_front()
                    else {
                        return;
                    };
                    let v = run_one_no_faults(
                        &first_dir,
                        &nf_out,
                        &run_label,
                        seed,
                        &orig_sig,
                        cpu,
                        bw.as_mut(),
                        shared_planners,
                    );
                    let _ = std::fs::remove_dir_all(&nf_out);
                    if !INTERRUPTED.load(SeqCst) {
                        results.lock().unwrap()[gi].push((seed, v));
                    }
                }
            });
        }
    });
    if INTERRUPTED.load(SeqCst) {
        return;
    }
    let mut all = results.into_inner().unwrap();
    for (gi, g) in groups.into_iter().enumerate() {
        let mut group_runs = std::mem::take(&mut all[gi]);
        if group_runs.is_empty() {
            continue;
        }
        group_runs.sort_by_key(|(s, _)| *s);
        let runs_json: Vec<serde_json::Value> = group_runs.into_iter().map(|(_, v)| v).collect();
        let path = g.first_dir.join(report::NO_FAULTS_FILE);
        if let Err(e) = write_json(&path, &serde_json::json!({ "runs": runs_json })) {
            eprintln!("sweep: failed to write {}: {e}", path.display());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_one_no_faults(
    dir: &Path,
    nf_out: &Path,
    run_label: &str,
    seed: u64,
    orig_sig: &str,
    cpu: usize,
    bw: Option<&mut crate::launch::BatchWorker>,
    shared_planners: &std::collections::BTreeMap<
        (bool, bool, Option<String>),
        crate::rewrite::cache::Planner,
    >,
) -> serde_json::Value {
    let (mut cfg, program) = match crate::replay::load(dir) {
        Ok(x) => x,
        Err(e) => return no_faults_error(run_label, seed, e),
    };
    cfg.seed = seed;
    cfg.fault_classes.clear();
    cfg.faults.clear();
    let o = match cfg.opts_with(program) {
        Ok(o) => o,
        Err(e) => return no_faults_error(run_label, seed, e),
    };
    let _ = std::fs::remove_dir_all(nf_out);
    let res = if let Some(worker) = bw {
        worker.reset_sandbox();
        worker.set_log_policy(log_policy_for_run(&o, Keep::None, false));
        let shared_planner = shared_planner_for(&o, shared_planners);
        crate::launch::run_one_with_batch_worker(
            &o,
            nf_out,
            cpu,
            false,
            shared_planner,
            worker,
            None,
            false,
        )
    } else {
        crate::launch::run_one(&o, nf_out, cpu, false)
    };
    match res {
        Ok((_, r)) => {
            let outcome = r["outcome"].as_str().unwrap_or("internal");
            let finding = report::is_finding(outcome);
            let sig = if finding {
                Some(report::signature_of(&r))
            } else {
                None
            };
            let same_signature = sig.as_deref() == Some(orig_sig);
            let mut v = serde_json::json!({
                "run": run_label,
                "seed": seed,
                "reproduces": finding && same_signature,
                "same_signature": same_signature,
                "outcome": outcome,
                "signature": sig,
            });
            if let Some(stop) = r["stop"].as_str() {
                v["stop"] = serde_json::json!(stop);
            }
            v
        }
        Err(e) => no_faults_error(run_label, seed, e),
    }
}

/// A group's `new:` line waiting to be printed: the seed, branch point, case and directory of the
/// run it names.
type Announce = (u64, Option<report::Point>, Option<usize>, PathBuf);

/// The sweep's counters and its terminal output.
struct State<'k> {
    /// Each case's text, for its `new:` line and its run directory's `case` file.
    cases: Vec<String>,
    tty: bool,
    t0: Instant,
    last_line: Instant,
    todo: usize,
    done: usize,
    /// New findings (a known entry matches none of them).
    finding_runs: usize,
    /// Findings a known entry matches: counted, not announced.
    known_runs: usize,
    known: Option<&'k report::Known>,
    /// Groups seen: (signature, the case when it is part of the key).
    groups: BTreeSet<(String, Option<String>)>,
    /// Groups found whose `new:` line waits until no lower seed is left to run, so that it
    /// names the group's lowest seed, the one the report calls first: (seed, run directory).
    pending: std::collections::BTreeMap<(String, Option<String>), Announce>,
    /// Runs not finished yet, by seed.
    unfinished: std::collections::BTreeMap<u64, usize>,
    finding_groups: usize,
    stopped: Option<String>,
    keep: Keep,
    /// The width now (lowered on a host limit).
    width: usize,
    max_findings: Option<usize>,
    budget: Option<u64>,
    out: PathBuf,
    /// The most one run writes: its logs' limit and room for the rest.
    run_bytes: u64,
    /// Some kept run's log was cut.
    cut: bool,
    /// Under `--crash-points`, once the bases ran: each (seed, case)'s crash points (with machines, each
    /// machine's; `report::base_points`) and base directory.
    bases: std::collections::BTreeMap<(u64, Option<usize>), Base>,
    /// A `--crash-points` sweep: each base writes where its points are (`branch::describe`) before
    /// its logs are pruned.
    branch: bool,
    /// `[sweep] crash-pairs = K`: each first crash's child that ended ok writes the next K points of
    /// each other machine after its crash (`branch::window`).
    pairs: Option<usize>,
    /// Union of per-run `coverage.bin` site hits across the sweep, periodically checkpointed
    /// atomically to `out/coverage.bin` before pruning per-run sidecars.
    cov_union: crate::coverage::SweepCoverageUnion,
    /// Run directories whose per-run `coverage.bin` may be removed once `cov_union` is
    /// atomically checkpointed to `out/coverage.bin`.
    pending_cov_prune: Vec<PathBuf>,
    /// Number of newly merged runs since the last `out/coverage.bin` checkpoint.
    cov_dirty: usize,
    /// First coverage I/O or decode error encountered during the sweep.
    cov_error: Option<String>,
}

/// Checkpoint `SWEEP_DIR/coverage.bin` every this many newly merged runs so a `SIGKILL` leaves
/// at most this many un-pruned per-run `coverage.bin` files on disk and never loses coverage.
const COV_CHECKPOINT_EVERY: usize = 32;

/// A `--crash-points` base: its crash points per machine (`""`: the one machine) and its directory.
type Base = (Vec<(String, u64)>, PathBuf);

impl State<'_> {
    fn status(&self, running: usize) -> String {
        let s = self.t0.elapsed().as_secs_f64();
        format!(
            "{}/{} runs, {} in {}{}, {running} running, {:.1} runs/s, {}",
            self.done,
            self.todo,
            report::count(self.finding_runs, "finding"),
            report::count(self.finding_groups, "group"),
            if self.known_runs > 0 {
                format!(", {} known", self.known_runs)
            } else {
                String::new()
            },
            self.done as f64 / s.max(0.001),
            clock(s)
        )
    }

    /// Print the `new:` lines no lower seed can still take over (all of them with `all`).
    fn flush(&mut self, all: bool) {
        let low = self.unfinished.keys().next().copied();
        let ready: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, (seed, ..))| all || low.is_none_or(|l| *seed < l))
            .map(|(k, _)| k.clone())
            .collect();
        for k in ready {
            let (seed, point, _, dir) = self.pending.remove(&k).unwrap();
            let c = k.1.as_ref().map(|c| format!(" [{c}]")).unwrap_or_default();
            self.say(&format!(
                "new{c}: {}   (seed {}: patina replay {})",
                k.0,
                report::run_name(seed, point.as_ref()),
                dir.display()
            ));
        }
    }

    /// One line; on a terminal it replaces the live status line, which the next tick redraws.
    fn say(&self, line: &str) {
        let mut e = std::io::stderr().lock();
        if self.tty {
            let _ = write!(e, "\r\x1b[K");
        }
        if !line.is_empty() {
            let _ = writeln!(e, "{line}");
        }
    }

    fn event(&mut self, d: Option<Done>, running: usize, width: usize) -> Then {
        if let Some(d) = d {
            if let Some(job) = self.finished(d, running, width) {
                return Then::Again(job);
            }
        }
        if let Some(b) = self.budget {
            if self.t0.elapsed().as_secs() >= b && self.stopped.is_none() {
                self.stopped = Some(format!("{b} s passed (--budget)"));
            }
        }
        // Stop launching while the runs at once could still fill the filesystem, rather than
        // have them end disk-full (or fill a disk the host needs).
        if self.stopped.is_none() {
            let left = self.todo.saturating_sub(self.done);
            let need = self.run_bytes * width.min(left) as u64;
            if let Some(free) = free_bytes(&self.out).filter(|f| *f < need) {
                self.stopped = Some(format!(
                    "the filesystem holding {} has {} free, less than {width} runs at once may write ({} each: [run] log-limit and their output); stopped before it fills",
                    self.out.display(),
                    report::bytes(free),
                    report::bytes(self.run_bytes)
                ));
            }
        }
        if self.tty {
            let mut e = std::io::stderr().lock();
            let _ = write!(e, "\r\x1b[K{}", self.status(running));
            let _ = e.flush();
        } else if self.last_line.elapsed() >= Duration::from_secs(10) {
            self.last_line = Instant::now();
            self.say(&format!("sweep: {}", self.status(running)));
        }
        if self.stopped.is_none() {
            Then::Go
        } else {
            Then::Stop
        }
    }

    /// Count a finished run; the job back if it should run again at half the width.
    fn finished(&mut self, d: Done, running: usize, width: usize) -> Option<Job> {
        let Job::Run {
            seed,
            case: case_index,
            dir,
            point,
        } = &d.job
        else {
            return None;
        };
        let case = case_index.map(|i| self.cases[i].clone());
        if !dir.join("result.json").is_file() {
            // The run ended without a result (a request patina refused): keep its answer.
            let v = serde_json::from_slice::<serde_json::Value>(&d.stdout)
                .ok()
                .filter(|v| v["outcome"].is_string())
                .unwrap_or_else(|| error_json(Outcome::Internal, "internal", &tail(&d.stderr)));
            let _ = std::fs::create_dir_all(dir);
            let _ = write_json(&dir.join("result.json"), &v);
        }
        if let Some(c) = &case {
            let _ = std::fs::write(dir.join(CASE_FILE), format!("{c}\n"));
        }
        let mut r = read_json(&dir.join("result.json")).unwrap_or_default();
        // A host limit shared by every sandbox of this user (the kernel's per-user pipe
        // accounting) says nothing about the guest: fewer runs at once, and this one again.
        // A run that hit it while others were running also runs again.
        if let Some(limit) = crate::report::host_limit(&r).filter(|_| width > 1 || running > 0) {
            let to = (width / 2).max(1);
            if to != width {
                self.say(&format!(
                    "sweep: seed {seed} hit {limit}; lowering -j to {to} (such runs run again)"
                ));
            }
            self.width = to;
            let _ = std::fs::remove_dir_all(dir);
            return Some(d.job);
        }
        if let (Some(p), Some((pts, base))) = (
            point.as_ref().filter(|p| p.n > 0),
            self.bases.get(&(*seed, *case_index)),
        ) {
            let n = pts.iter().find(|x| x.0 == p.machine).map_or(0, |x| x.1);
            // A pair's second crash is at a point its first crash's child reached.
            let why = missed_point(&r, &p.first(), n).or_else(|| {
                (p.n2 > 0)
                    .then(|| missed_point(&r, &report::Point::child(p.n2, &p.machine2), u64::MAX))
                    .flatten()
                    .map(|w| format!("{w} of {}", p.machine2))
            });
            // And at the place it had in that child: after the same records of its disk.
            let why = why.or_else(|| {
                let first = |name: String| match case_index {
                    Some(_) => dir.parent()?.parent().map(|o| {
                        o.join(name).join(dir.file_name().unwrap_or_default())
                    }),
                    None => dir.parent().map(|o| o.join(name)),
                };
                let f = first(format!("seed-{seed}@{}", p.first().label()))
                    .filter(|_| p.n2 > 0)?;
                let w = read_json(&f.join(crate::branch::FILE)).ok()?;
                let want = w["after"][p.machine2.as_str()]
                    .as_array()?
                    .iter()
                    .find(|x| x[0].as_u64() == Some(p.n2))?[2]
                    .as_u64()?;
                let got = crate::branch::records_before_crash(dir, &p.machine2)? as u64;
                (got != want).then(|| {
                    format!(
                        "{} crashed after {got} records of its disk, where its point {} came after {want} in {}",
                        p.machine2,
                        p.n2,
                        f.display()
                    )
                })
            });
            if let Some(why) = why {
                let was = r.clone();
                r["outcome"] = "nondeterministic".into();
                r["exit"] = Outcome::Nondeterministic.exit().into();
                r["stop"] = "point-missed".into();
                r["signature"] =
                    "nondeterministic: a child did not crash at its crash point".into();
                r["message"] = format!(
                    "{why}; its base {} counted {n} crash points, so this run's prefix differs from the base's",
                    base.display()
                )
                .into();
                r["crash_point_missed"] = serde_json::json!({
                    "outcome": was["outcome"],
                    "message": was["message"],
                    "base": base,
                });
                let _ = write_json(&dir.join("result.json"), &r);
            }
        }
        // Where a base's points are, and a first crash's next points of the other machines, read
        // from the logs before `account` prunes them.
        if let Some(p) = point.as_ref().filter(|_| self.branch) {
            let run = read_json(&dir.join("run.json")).unwrap_or_default();
            let pts = report::base_points(&r, &run);
            let v = match self.pairs {
                _ if p.n == 0 => Some(crate::branch::describe(dir, &pts)),
                Some(k) if p.n2 == 0 && r["outcome"] == "ok" => {
                    let others: Vec<_> = pts.into_iter().filter(|x| x.0 != p.machine).collect();
                    Some(crate::branch::window(dir, &p.machine, &others, k))
                }
                _ => None,
            };
            if let Some(v) = v {
                let _ = write_json(&dir.join(crate::branch::FILE), &v);
            }
        }
        self.done += 1;
        if let Some(n) = self.unfinished.get_mut(seed) {
            *n -= 1;
            if *n == 0 {
                self.unfinished.remove(seed);
            }
        }
        self.account(*seed, *case_index, point.clone(), dir, &r);
        None
    }

    /// The runs judged again by this sweep's checker, accounted as finished runs.
    fn rejudged(&mut self, jobs: Vec<Job>) {
        for j in jobs {
            if let Job::Run {
                seed,
                case,
                dir,
                point,
            } = j
            {
                let r = read_json(&dir.join("result.json")).unwrap_or_default();
                self.account(seed, case, point, &dir, &r);
            }
        }
    }

    fn rel_run_id(&self, dir: &Path) -> String {
        dir.strip_prefix(&self.out)
            .unwrap_or(dir)
            .to_string_lossy()
            .into_owned()
    }

    fn merge_run_coverage(&mut self, dir: &Path, prune_after_checkpoint: bool) -> Res<()> {
        let rel = self.rel_run_id(dir);
        let merged = self.cov_union.merge_dir(dir, Some(&rel))?;
        if merged {
            self.cov_dirty += 1;
        }
        if prune_after_checkpoint && (merged || self.cov_union.contains_run(&rel)) {
            self.pending_cov_prune.push(dir.to_path_buf());
        }
        Ok(())
    }

    fn checkpoint_cov_union(&mut self) -> Res<()> {
        if self.cov_dirty == 0 && self.pending_cov_prune.is_empty() {
            return Ok(());
        }
        self.cov_union.write_to(&self.out)?;
        for dir in self.pending_cov_prune.drain(..) {
            let _ = std::fs::remove_file(dir.join(crate::coverage::COVERAGE_BIN_NAME));
        }
        self.cov_dirty = 0;
        Ok(())
    }

    /// What a finished run (or one judged again) does to the sweep: its logs pruned or cut
    /// by `--keep`, a finding counted, grouped and announced, `--max-findings`.
    fn account(
        &mut self,
        seed: u64,
        case_index: Option<usize>,
        point: Option<report::Point>,
        dir: &Path,
        r: &serde_json::Value,
    ) {
        let case = case_index.map(|i| case_shown(&self.cases[i]));
        let outcome = r["outcome"].as_str().unwrap_or("internal");
        // A run the checker ran on keeps its logs under --keep fail, for the checker to read
        // again: a checker runs on every run that ended ok.
        let checked = self.keep == Keep::Fail
            && r["check"]["verdict"]
                .as_str()
                .is_some_and(|v| v != "not-run");
        // A run whose self-check failed keeps its logs: they show Patina's defect.
        let defect = crate::result::self_check_failed(r);
        let will_prune = outcome == "ok" && self.keep != Keep::All && !checked && !defect;
        if let Err(e) = self.merge_run_coverage(dir, will_prune) {
            self.say(&format!("sweep: coverage error: {e}"));
            if self.cov_error.is_none() {
                self.cov_error = Some(e.clone());
            }
            if self.stopped.is_none() {
                self.stopped = Some(format!("coverage error: {e}"));
            }
        } else if self.cov_dirty >= COV_CHECKPOINT_EVERY {
            if let Err(e) = self.checkpoint_cov_union() {
                self.say(&format!("sweep: coverage checkpoint error: {e}"));
                if self.cov_error.is_none() {
                    self.cov_error = Some(e.clone());
                }
                if self.stopped.is_none() {
                    self.stopped = Some(format!("coverage checkpoint error: {e}"));
                }
            }
        }
        if will_prune {
            prune(dir);
        }
        if (outcome != "ok" || checked || defect) && self.keep != Keep::All {
            self.cut |= cut(dir, r);
        }
        if r["stop"] == "disk-full" && self.stopped.is_none() {
            self.stopped = Some(format!("seed {seed} found the filesystem full"));
        }
        if outcome == "ok" {
            self.flush(false);
            return;
        }
        let finding = report::is_finding(outcome);
        let sig = report::signature_of(r);
        // A known finding is counted, never announced, replayed or counted as a group.
        if finding
            && self
                .known
                .is_some_and(|k| k.id_of(case.as_deref(), r).is_some())
        {
            self.known_runs += 1;
            self.flush(false);
            return;
        }
        if finding {
            self.finding_runs += 1;
        }
        let key = (sig.clone(), report::group_case(&sig, case.as_deref()));
        let at = (
            seed,
            point.filter(|p| p.n > 0),
            case_index,
            dir.to_path_buf(),
        );
        if self.groups.insert(key.clone()) {
            if finding {
                self.finding_groups += 1;
            }
            self.pending.insert(key, at);
        } else if let Some(p) = self.pending.get_mut(&key).filter(|p| at < **p) {
            // The run the report calls first: the lowest seed, point and case.
            *p = at;
        }
        self.flush(false);
        if let Some(n) = self.max_findings {
            if self.finding_groups >= n && self.stopped.is_none() {
                self.stopped = Some(format!(
                    "{} findings (--max-findings {n})",
                    self.finding_groups
                ));
            }
        }
    }
}

/// Why a `--crash-points` child that should have crashed at `point` did not (`None`: it did, or it
/// is not a finished run). `base_points` is the crash points its base counted (of the point's
/// machine, whose first boot's first down is the crash).
fn missed_point(r: &serde_json::Value, point: &report::Point, base_points: u64) -> Option<String> {
    let injected = r["faults"]["counts"]["crash"]["injected"].as_u64()?;
    let p = point.n;
    // A child that stopped on its own (unsupported, internal) is named by its outcome.
    if p > base_points || matches!(r["outcome"].as_str(), Some("unsupported" | "internal")) {
        return None;
    }
    // With machines, a crash of that machine at a point (another machine's may come first).
    let (injected, at) = if point.machine.is_empty() {
        (injected, r["crashes"][0]["point"].as_u64())
    } else {
        let at = r["machines"]["list"]
            .as_array()
            .and_then(|l| l.iter().find(|n| n["name"] == point.machine.as_str()))
            .and_then(|n| n["downs"][0]["point"].as_u64());
        (at.is_some() as u64, at)
    };
    let point = p;
    match (injected, at) {
        (0, _) => Some(format!("crash point {point} was not reached")),
        (_, Some(at)) if at != point => Some(format!("crashed at point {at}, not {point}")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn a_child_that_misses_its_point_is_named() {
        let run = |injected: u64, crashed_at: Option<u64>| {
            serde_json::json!({
                "outcome": "ok",
                "faults": {"counts": {"crash": {"eligible": 9, "injected": injected}}},
                "crashes": crashed_at.map(|p| vec![serde_json::json!({"point": p})]).unwrap_or_default(),
            })
        };
        let at = |n| report::Point::child(n, "");
        assert_eq!(missed_point(&run(1, Some(5)), &at(5), 9), None);
        assert!(missed_point(&run(0, None), &at(5), 9).is_some());
        assert!(missed_point(&run(1, Some(4)), &at(5), 9).is_some());
        // Past the base's count, or not a finished run: nothing to say.
        assert_eq!(missed_point(&run(0, None), &at(10), 9), None);
        assert_eq!(
            missed_point(&serde_json::json!({"outcome": "internal"}), &at(5), 9),
            None
        );
        // A machine's: its first boot's first down, at the point or not.
        let machine = |p: Option<u64>| {
            let downs: Vec<serde_json::Value> = p
                .map(|p| serde_json::json!({"point": p}))
                .into_iter()
                .collect();
            serde_json::json!({
                "outcome": "ok",
                "faults": {"counts": {"crash": {"eligible": 9, "injected": 1}}},
                "machines": {"list": [{"name": "main"}, {"name": "b", "downs": downs}]},
            })
        };
        let b = |n| report::Point::child(n, "b");
        assert_eq!(missed_point(&machine(Some(5)), &b(5), 9), None);
        assert!(missed_point(&machine(Some(4)), &b(5), 9).is_some());
        assert!(missed_point(&machine(None), &b(5), 9).is_some());
        // A child that stopped on its own before the point is named by its outcome.
        let mut stopped = machine(None);
        stopped["outcome"] = "unsupported".into();
        assert_eq!(missed_point(&stopped, &b(5), 9), None);
    }

    #[test]
    fn a_dropped_setting_is_named_as_a_changed_one() {
        let old = serde_json::json!({"cmd": ["./p"], "ok-exit": [1], "seed-env": 2});
        let new = serde_json::json!({"cmd": ["./p"], "seed-env": 3, "cpus": 2});
        assert_eq!(
            changed_settings(&old, &new),
            v(&["cpus", "ok-exit", "seed-env"])
        );
        assert_eq!(
            changed_settings(&new, &old),
            v(&["cpus", "ok-exit", "seed-env"])
        );
        assert!(changed_settings(&old, &old).is_empty());
    }

    #[test]
    fn case_lines_split_as_a_shell_would() {
        assert_eq!(
            words(r#"a 'b c' "d \"e\" \$f" g\ h"#).unwrap(),
            v(&["a", "b c", r#"d "e" $f"#, "g h"])
        );
        assert!(words("a 'b").is_err());
        assert_eq!(words("  ").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_case_line_gives_its_own_settings() {
        let l = case_line("--disk d:/srv --env A=1 --env B=2 --name x1 -- ./t 'a b'").unwrap();
        assert_eq!(
            l.flags,
            vec![
                ("--disk", "d:/srv".to_string()),
                ("--env", "A=1".to_string()),
                ("--env", "B=2".to_string())
            ]
        );
        assert_eq!((l.name.as_deref(), l.rest), (Some("x1"), "./t 'a b'"));
        // No settings: the line is the command.
        let l = case_line("./t --disk d").unwrap();
        assert!(l.flags.is_empty() && l.rest == "./t --disk d");
        // The sweep's own settings, unknown ones, and a line without its command are refused.
        for bad in [
            "--seed 3 -- ./t",
            "--fault fs-error-permille=3 -- ./t",
            "--bogus -- ./t",
            "--disk d ./t",
            "--disk d --",
        ] {
            assert!(case_line(bad).is_err(), "{bad}");
        }
        assert!(case_line("--faults crash -- ./t")
            .err()
            .is_some_and(|e| e.starts_with("--faults ")));
    }

    #[test]
    fn a_case_is_named_by_its_name_or_its_line() {
        let dir = std::env::temp_dir().join(format!("patina-ids-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("cases.txt");
        let read = |t: &str| {
            std::fs::write(&f, t).unwrap();
            read_cases(&f, &[])
        };
        let c = read("# a comment\n./t a\n\n--name b.1 -- ./t b\n").unwrap();
        let ids: Vec<(&str, &str)> = c.iter().map(|c| (c.id.as_str(), c.dir.as_str())).collect();
        assert_eq!(ids, vec![("2", "2-a"), ("b.1", "4-b.1")]);
        for bad in [
            "--name 12 -- ./t\n",
            "--name 'a b' -- ./t\n",
            "--name .x -- ./t\n",
            "--name x -- ./t\n--name x -- ./u\n",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn case_names_are_short_and_safe() {
        let n = |s: &str| case_name(&words(s).unwrap());
        assert_eq!(
            n("/t/deps/http_flow-1a2b --exact tests::a::b --test-threads=1"),
            "tests_a_b"
        );
        assert_eq!(
            n("python3 -m unittest test_store.Store.x"),
            "test_store.Store.x"
        );
        assert_eq!(n("../.hidden"), "hidden");
        for s in ["a/b c/d", "x y", "'/' ", "..", "--only"] {
            let c = n(s);
            assert!(
                !c.is_empty() && !c.contains(['/', ' ']) && !c.starts_with('.'),
                "{s}: {c}"
            );
        }
        assert!(n(&"x".repeat(500)).len() <= CASE_NAME_MAX);
        // A word with spaces (a script, JSON) is named by its start, not by its last `/`.
        assert_eq!(
            n(r#"/h/harness '{"script": "cat /rw/a", "dir": "/rw_"}'"#),
            "_script_cat_rw_a_dir_rw_"
        );
    }
}
