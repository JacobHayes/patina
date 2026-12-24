//! The launcher: one sandbox per boot (`sandbox`), descriptors inherited at the hidden
//! numbers, pinning and `ADDR_NO_RANDOMIZE` set before the sandbox's keeper starts. `PR_SET_TSC`
//! is set by the runtime, not here: the host's glibc executes `rdtsc` at start-up, so the
//! supervisor would die of SIGSEGV if it were set before it.

use crate::cli::Res;
use crate::config::Opts;
use crate::outcome::Verdict;
use crate::result::RunEnd;
use crate::sandbox::{self, Op};
use crate::sys::*;
use proto::ctl::{
    Config, Ctl, CTL_SIZE, TM_COPIED, TM_EXPORTED, TM_FINISH, TM_FIRST_HELLO, TM_MAIN_EXIT,
    TM_SANDBOX_PID1, TM_SANDBOX_SETUP, TM_SUP_START,
};
use proto::layout::*;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::Ordering::*;
use std::sync::{Arc, Condvar, Mutex};

/// The in-guest runtime, built by `build.rs`.
static RT: &[u8] = include_bytes!(env!("PATINA_RT_EMBED"));

/// The runtime file's name: `proto::rec::hash_bytes(0x7274, RT)`, worked out by `build.rs`
/// rather than on every run (a serial pass over the runtime's megabytes).
const RT_ID: &str = env!("PATINA_RT_ID");

/// `$XDG_CACHE_HOME/patina` (default `~/.cache/patina`, else in the temporary directory).
pub fn cache_dir() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })
        .unwrap_or_else(std::env::temp_dir)
        .join("patina")
}

fn tmp_tag() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// The runtime the sandbox executes: the file `PATINA_TEST_RT` names (runtime development), else
/// the embedded copy written once to `$XDG_CACHE_HOME/patina/rt-<hash>` (default
/// `~/.cache`, else the temporary directory) and checked against the embedded bytes, again
/// whenever the file is not the one last checked. A file, not a memfd: some LSM policies refuse
/// to execute a memfd.
pub fn rt_file() -> Res<File> {
    if let Some(p) = std::env::var_os("PATINA_TEST_RT") {
        return File::open(&p)
            .map_err(|e| format!("runtime {} (PATINA_TEST_RT): {e}", Path::new(&p).display()));
    }
    let dir = cache_dir();
    let path = dir.join(format!("rt-{RT_ID}"));
    // `rt-<id>.ok` holds the identity (device, inode, size, change time) of the file last found
    // to hold exactly the embedded bytes: while the file keeps it, at the embedded size, its
    // bytes are not read again.
    let ok = path.with_extension("ok");
    if let Ok(mut f) = File::open(&path) {
        let id = f
            .metadata()
            .ok()
            .filter(|m| m.len() == RT.len() as u64)
            .map(|m| {
                use std::os::unix::fs::MetadataExt;
                let (d, i, s) = (m.dev(), m.ino(), m.size());
                format!("{d} {i} {s} {}.{}", m.ctime(), m.ctime_nsec())
            });
        if id.is_some() && fs::read_to_string(&ok).ok() == id {
            return Ok(f);
        }
        let mut have = Vec::with_capacity(RT.len());
        if f.read_to_end(&mut have).is_ok() && have == RT {
            if let Some(id) = id {
                let tmp = dir.join(format!(".rt-ok-{}", tmp_tag()));
                if fs::write(&tmp, id)
                    .and_then(|_| fs::rename(&tmp, &ok))
                    .is_err()
                {
                    let _ = fs::remove_file(&tmp);
                }
            }
            return Ok(f);
        }
    }
    fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".rt-{}", tmp_tag()));
    let write = || -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o555)
            .open(&tmp)?;
        std::io::Write::write_all(&mut f, RT)?;
        f.sync_all()?;
        fs::rename(&tmp, &path)
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("write runtime {}: {e}", path.display())
    })?;
    File::open(&path).map_err(|e| format!("runtime {}: {e}", path.display()))
}

/// The CPUs of the launcher's affinity set.
pub fn affinity() -> Vec<usize> {
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) };
    (0..libc::CPU_SETSIZE as usize)
        .filter(|&c| unsafe { libc::CPU_ISSET(c, &set) })
        .collect()
}

/// The CPUs runs use: the affinity set, of a hybrid CPU's only one kind of core
/// (`host::run_cpus`; a host where that cannot be known is refused before any run).
pub fn allowed_cpus() -> Vec<usize> {
    let a = affinity();
    crate::host::run_cpus(&a, &crate::host::CoreKinds::probe()).unwrap_or(a)
}

/// The CPU a run is pinned to without --cpu: one of the allowed set, chosen by process id, so
/// that concurrent runs (parallel checks, sweeps) spread over the host instead of all sharing
/// its first CPU. Which CPU a run uses does not reach the guest (the `cpu` variant of verify).
pub fn default_cpu() -> usize {
    let a = allowed_cpus();
    a[std::process::id() as usize % a.len()]
}

/// The files and directories under /etc the sandbox makes (`etc_files` and the links below).
pub const GENERATED_ETC: [&str; 7] = [
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/alternatives",
];

/// `/etc/hosts`: every machine is named at its address (`10.0.0.(k + 1)`, main first) and
/// `localhost` is each machine's own loopback.
fn hosts(names: &[&str]) -> Vec<u8> {
    let mut h = String::from("127.0.0.1 localhost\n::1 localhost\n");
    for (k, n) in names.iter().enumerate() {
        h += &format!("10.0.0.{} {n}\n", k + 1);
    }
    h.into_bytes()
}

fn etc_files(home: &str, names: &[&str]) -> Vec<(&'static str, Vec<u8>)> {
    let (uid, gid) = (1000, 1000);
    vec![
        (
            "/etc/passwd",
            format!("root:x:0:0:root:{home}:/bin/sh\nuser:x:{uid}:{gid}:user:{home}:/bin/sh\n")
                .into_bytes(),
        ),
        (
            "/etc/group",
            format!("root:x:0:\nuser:x:{gid}:\n").into_bytes(),
        ),
        ("/etc/hosts", hosts(names)),
        (
            "/etc/nsswitch.conf",
            b"passwd: files\ngroup: files\nhosts: files\n".to_vec(),
        ),
    ]
}

/// The sandbox's layout for a run of `o` (`root`: the boot's `/in`): the steps in the
/// order the guest's mount table lists their mounts, the generated files' contents
/// (`Op::Data`), and the trees the supervisor copies in (`HIDDEN:DST`).
pub struct Layout {
    pub ops: Vec<Op>,
    pub data: Vec<Vec<u8>>,
    pub copies: Vec<String>,
    /// A run with machines: what the keeper needs to start each machine (`sandbox::Machines`).
    pub machines: Option<sandbox::Machines>,
}

/// Cached contents of `/etc/ld.so.cache` (once per process).
fn cached_ld_so_cache() -> Option<Vec<u8>> {
    static CACHE: std::sync::OnceLock<Option<Vec<u8>>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| fs::read("/etc/ld.so.cache").ok())
        .clone()
}

/// Cached sorted `(name, target)` entries of `/etc/alternatives`: cached in-process and on disk
/// in `$XDG_CACHE_HOME/patina/alternatives.cache`, keyed by `/etc/alternatives`'s directory
/// `(dev, ino, ctime, ctime_nsec, mtime, mtime_nsec)` so any change invalidates it immediately.
fn cached_alternatives() -> Option<Vec<(String, String)>> {
    use std::os::unix::fs::MetadataExt;
    static ALT: std::sync::OnceLock<Option<Vec<(String, String)>>> = std::sync::OnceLock::new();
    ALT.get_or_init(|| {
        let md = fs::metadata("/etc/alternatives").ok()?;
        let key = format!(
            "{} {} {}.{} {}.{}",
            md.dev(),
            md.ino(),
            md.ctime(),
            md.ctime_nsec(),
            md.mtime(),
            md.mtime_nsec()
        );
        let cache_path = cache_dir().join("alternatives.cache");
        if let Ok(text) = fs::read_to_string(&cache_path) {
            let mut lines = text.lines();
            if lines.next() == Some(key.as_str()) {
                let mut entries = Vec::new();
                let mut ok = true;
                for line in lines {
                    if let Some((n, t)) = line.split_once('\t') {
                        entries.push((n.to_string(), t.to_string()));
                    } else if !line.is_empty() {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    return Some(entries);
                }
            }
        }
        let rd = fs::read_dir("/etc/alternatives").ok()?;
        let mut links: Vec<(String, String)> = vec![];
        for e in rd.flatten() {
            if let (Ok(t), Some(n)) = (fs::read_link(e.path()), e.file_name().to_str()) {
                links.push((n.to_string(), t.display().to_string()));
            }
        }
        links.sort();
        // Best-effort write through rename so concurrent readers never see a partial cache.
        if links
            .iter()
            .all(|(n, t)| !n.contains('\t') && !n.contains('\n') && !t.contains('\n'))
        {
            let mut body = String::with_capacity(key.len() + 1 + links.len() * 48);
            body.push_str(&key);
            body.push('\n');
            for (n, t) in &links {
                body.push_str(n);
                body.push('\t');
                body.push_str(t);
                body.push('\n');
            }
            let tmp = cache_dir().join(format!(".alternatives-{}", tmp_tag()));
            if fs::create_dir_all(cache_dir())
                .and_then(|_| fs::write(&tmp, body))
                .and_then(|_| fs::rename(&tmp, &cache_path))
                .is_err()
            {
                let _ = fs::remove_file(&tmp);
            }
        }
        Some(links)
    })
    .clone()
}

fn add_ancestors(path: &str, set: &mut std::collections::HashSet<String>) {
    set.insert("/".into());
    let mut cur = String::new();
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for p in &parts[..parts.len().saturating_sub(1)] {
        cur.push('/');
        cur.push_str(p);
        set.insert(cur.clone());
    }
}

fn emit_rootfs_tree(
    host_dir: &Path,
    guest_prefix: &str,
    split_prefixes: &std::collections::HashSet<String>,
    skip_exact: &std::collections::HashSet<String>,
    ops: &mut Vec<Op>,
) -> Res<()> {
    if guest_prefix != "/" {
        ops.push(Op::Dir {
            dst: guest_prefix.to_string(),
        });
    }
    let mut entries: Vec<(String, PathBuf, fs::FileType)> = Vec::new();
    for e in
        fs::read_dir(host_dir).map_err(|e| format!("read image dir {}: {e}", host_dir.display()))?
    {
        let e = e.map_err(|e| format!("read image dir {}: {e}", host_dir.display()))?;
        let name = e.file_name().into_string().map_err(|raw| {
            format!(
                "image entry in {} has non-UTF-8 name {:?}",
                host_dir.display(),
                raw
            )
        })?;
        let ft = e
            .file_type()
            .map_err(|err| format!("stat {}: {err}", e.path().display()))?;
        entries.push((name, e.path(), ft));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path, ft) in entries {
        let child_guest = if guest_prefix == "/" {
            format!("/{name}")
        } else {
            format!("{guest_prefix}/{name}")
        };
        if skip_exact.contains(&child_guest) {
            continue;
        }
        if ft.is_symlink() {
            let target = fs::read_link(&path)
                .map_err(|e| format!("readlink {}: {e}", path.display()))?
                .into_os_string()
                .into_string()
                .map_err(|raw| {
                    format!(
                        "image symlink {} has non-UTF-8 target {:?}",
                        path.display(),
                        raw
                    )
                })?;
            ops.push(Op::Symlink {
                target,
                dst: child_guest,
            });
        } else if ft.is_dir() && split_prefixes.contains(&child_guest) {
            emit_rootfs_tree(&path, &child_guest, split_prefixes, skip_exact, ops)?;
        } else {
            ops.push(Op::Bind {
                src: path.display().to_string(),
                dst: child_guest,
                rw: false,
                dev: false,
            });
        }
    }
    Ok(())
}

pub fn layout(o: &Opts, root: Option<&Path>) -> Res<Layout> {
    let c = &o.cfg;
    let work = c.disk_path();
    let size = c.tmpfs_bytes;
    let ro = |src: String, dst: String| Op::Bind {
        src,
        dst,
        rw: false,
        dev: false,
    };
    let link = |t: &str, l: &str| Op::Symlink {
        target: t.into(),
        dst: l.into(),
    };
    let tmpfs = |d: &str| Op::Tmpfs {
        dst: d.into(),
        size,
    };
    // Main is a machine named like the others, whether or not others are declared.
    let names: Vec<&str> = std::iter::once("main")
        .chain(c.machines.iter().map(|n| n.name.as_str()))
        .collect();
    let mut ops = vec![Op::Hostname {
        name: "main".into(),
    }];
    let mut etc = etc_files(work, &names);
    if let Some(img) = &o.image {
        // Static read-only OCI / tar rootfs tree (all before `Op::Proc`, so `SandboxWorker`
        // mounts it once and reuses it across warm runs). Directories that hold Patina mounts
        // or user `--mount` overlays are expanded as `Op::Dir` + read-only child binds so
        // later mount points never hit `EROFS`.
        let mut split_prefixes = std::collections::HashSet::new();
        let mut skip_exact = std::collections::HashSet::new();
        for p in [
            "/.patina",
            "/dev",
            "/proc",
            "/tmp",
            "/guest",
            work,
            "/etc/passwd",
            "/etc/group",
            "/etc/hosts",
            "/etc/nsswitch.conf",
        ] {
            add_ancestors(p, &mut split_prefixes);
            skip_exact.insert(p.to_string());
        }
        if !c.mounts.iter().any(|m| under(GUEST_PATINA, &m.dst)) {
            add_ancestors(GUEST_PATINA, &mut split_prefixes);
            skip_exact.insert(GUEST_PATINA.to_string());
        }
        for (i, m) in c.mounts.iter().enumerate() {
            let dst = crate::config::guest_resolve(&m.dst, &c.mounts[..i]);
            add_ancestors(&dst, &mut split_prefixes);
            skip_exact.insert(dst);
        }
        if let (Some(_), Some(g)) = (&o.program.dir, Path::new(&o.program.guest).parent()) {
            let dst = crate::config::guest_resolve(&g.display().to_string(), &c.mounts);
            add_ancestors(&dst, &mut split_prefixes);
            skip_exact.insert(dst);
        }
        for (n, p) in c.machines.iter().zip(&o.machine_programs) {
            let w = n.disk_path();
            add_ancestors(w, &mut split_prefixes);
            skip_exact.insert(w.to_string());
            if let (Some(_), Some(g)) = (&p.dir, Path::new(&p.guest).parent()) {
                let dst = crate::config::guest_resolve(&g.display().to_string(), &c.mounts);
                add_ancestors(&dst, &mut split_prefixes);
                skip_exact.insert(dst);
            }
        }
        emit_rootfs_tree(&img.rootfs, "/", &split_prefixes, &skip_exact, &mut ops)?;
        ops.push(Op::Dev { dst: "/dev".into() });
        if fs::symlink_metadata(img.rootfs.join("etc/localtime")).is_err() {
            ops.push(link("/usr/share/zoneinfo/UTC", "/etc/localtime"));
        }
    } else {
        ops.push(ro("/usr".into(), "/usr".into()));
        for (l, t) in [
            ("/bin", "usr/bin"),
            ("/lib", "usr/lib"),
            ("/lib64", "usr/lib64"),
            ("/sbin", "usr/sbin"),
        ] {
            ops.push(link(t, l));
        }
        ops.push(Op::Dev { dst: "/dev".into() });
        // Generated /etc: the data files below, plus the host's ld.so.cache, localtime (UTC), and
        // Debian's alternatives (`/usr/bin/awk` -> `/etc/alternatives/awk` -> gawk). Placed before
        // `Op::Proc` so persistent sandbox workers build them once at startup (user mounts cannot
        // shadow these paths, checked in `config.rs`).
        if let Some(cache) = cached_ld_so_cache() {
            etc.push(("/etc/ld.so.cache", cache));
        }
        ops.push(link("/usr/share/zoneinfo/UTC", "/etc/localtime"));
        if let Some(entries) = cached_alternatives() {
            ops.push(Op::SymlinkDir {
                dst: "/etc/alternatives".into(),
                entries,
            });
        }
    }
    assert!(etc.len() <= sandbox::MAX_DATA);
    for (i, (path, _)) in etc.iter().enumerate() {
        ops.push(Op::Data {
            index: i,
            dst: path.to_string(),
        });
    }
    // Hidden read-only binds for copied program and boot /in, plus `patina` itself.
    if o.program.copied {
        let name = o.program.guest.trim_start_matches("/guest/");
        ops.push(ro(
            o.program.host.display().to_string(),
            format!("/.patina/prog/{name}"),
        ));
    }
    if let Some(root) = root {
        let r =
            fs::canonicalize(root).map_err(|e| format!("/work from {}: {e}", root.display()))?;
        ops.push(ro(r.display().to_string(), "/.patina/in".into()));
    }
    // `patina` itself, for `patina ctl` from a script: unless a mount covers its place (refused
    // in a run with machines, `Config::check_machines`; without machines the mount's tree stands).
    if !c.mounts.iter().any(|m| under(GUEST_PATINA, &m.dst)) {
        let exe = std::env::current_exe().map_err(|e| format!("own executable: {e}"))?;
        ops.push(ro(exe.display().to_string(), GUEST_PATINA.into()));
    }
    // Partition user mounts & program dir: static read-only binds not nested under any writable
    // tmpfs go before `Op::Proc` (mounted once in persistent workers); `Op::Proc`, writable
    // tmpfs mounts (`/work`, `/tmp`, `/guest`, `:copy`), and any binds nested under them go
    // after `Op::Proc` so every run gets fresh inodes and fresh `/proc`.
    let mut tmpfs_roots: Vec<String> = vec![work.into(), "/tmp".into(), "/guest".into()];
    for (i, m) in c.mounts.iter().enumerate() {
        if m.copy {
            let dst = crate::config::guest_resolve(&m.dst, &c.mounts[..i]);
            if dst != "/guest" {
                tmpfs_roots.push(dst);
            }
        }
    }
    let under_tmpfs = |p: &str| tmpfs_roots.iter().any(|t| under(p, t));
    let main_size = c.main_disk_bytes()?;
    let mut post_ops: Vec<Op> = vec![
        Op::Proc {
            dst: "/proc".into(),
        },
        // /work and /tmp: sandbox tmpfs (fresh, sequential inode numbers, their own virtual
        // times), main's size (`[machine.main] disk-mb`); programs expect /tmp for temporary files.
        // Not durable.
        Op::Tmpfs {
            dst: work.into(),
            size: main_size,
        },
        Op::Tmpfs {
            dst: "/tmp".into(),
            size: main_size,
        },
        tmpfs("/guest"),
    ];
    let mut copies: Vec<String> = vec![];
    if let (Some(d), Some(g)) = (&o.program.dir, Path::new(&o.program.guest).parent()) {
        let dst = crate::config::guest_resolve(&g.display().to_string(), &c.mounts);
        let op = ro(d.display().to_string(), dst.clone());
        if under_tmpfs(&dst) {
            post_ops.push(op);
        } else {
            ops.push(op);
        }
    }
    for (i, m) in c.mounts.iter().enumerate() {
        let dst = crate::config::guest_resolve(&m.dst, &c.mounts[..i]);
        if !m.copy {
            let op = ro(m.src.display().to_string(), dst.clone());
            if under_tmpfs(&dst) {
                post_ops.push(op);
            } else {
                ops.push(op);
            }
            continue;
        }
        let hidden = format!("/.patina/copy/{i}");
        ops.push(ro(m.src.display().to_string(), hidden.clone()));
        if dst != "/guest" {
            post_ops.push(tmpfs(&dst));
        }
        copies.push(format!("{hidden}:{dst}"));
    }
    if o.program.copied {
        copies.push("/.patina/prog:/guest".into());
    }
    ops.extend(post_ops);
    let mut progs: Vec<(String, PathBuf)> = vec![];
    if o.program.copied {
        progs.push((o.program.guest.clone(), o.program.host.clone()));
    }
    let machines = if c.machines.is_empty() {
        None
    } else {
        Some(machine_layout(o, &mut ops, &mut copies, &mut progs)?)
    };
    Ok(Layout {
        ops,
        data: etc.into_iter().map(|e| e.1).collect(),
        copies,
        machines,
    })
}

/// The guest path of `patina` itself (`patina ctl`), in the last directory of every run's
/// `PATH` (`sup::BASE_ENV`).
pub const GUEST_PATINA: &str = "/opt/patina/bin/patina";

/// Another program of the run (a machine's, a phase's) where main's is: a copied one at
/// `/guest` (refused where two programs would take one name), a program's directory bound
/// read-only where its path leads, unless a bind is there already. `progs` holds the copied
/// programs placed so far, as (guest path, host path).
fn place_program(
    p: &crate::config::Program,
    what: &str,
    mounts: &[crate::config::Mount],
    ops: &mut Vec<Op>,
    copies: &mut Vec<String>,
    progs: &mut Vec<(String, PathBuf)>,
) -> Res<()> {
    let ro = |src: String, dst: String| Op::Bind {
        src,
        dst,
        rw: false,
        dev: false,
    };
    if p.copied {
        match progs.iter().find(|(g, _)| *g == p.guest) {
            Some((_, h)) if *h != p.host => {
                return Err(format!(
                    "{what}: its program {} and another program both run as {}",
                    p.host.display(),
                    p.guest
                ))
            }
            Some(_) => {}
            None => {
                let name = p.guest.trim_start_matches("/guest/");
                ops.push(ro(
                    p.host.display().to_string(),
                    format!("/.patina/prog/{name}"),
                ));
                if !copies.iter().any(|cp| cp == "/.patina/prog:/guest") {
                    copies.push("/.patina/prog:/guest".into());
                }
                progs.push((p.guest.clone(), p.host.clone()));
            }
        }
    }
    if let (Some(d), Some(g)) = (&p.dir, Path::new(&p.guest).parent()) {
        let at = crate::config::guest_resolve(&g.display().to_string(), mounts);
        if !ops
            .iter()
            .any(|op| matches!(op, Op::Bind { dst, .. } if *dst == at))
        {
            ops.push(ro(d.display().to_string(), at));
        }
    }
    Ok(())
}

/// The layout's part for machines: each machine's program and starting tree bound where main's
/// are, its disk's mount point, and what the keeper needs to
/// start each machine in its own view.
fn machine_layout(
    o: &Opts,
    ops: &mut Vec<Op>,
    copies: &mut Vec<String>,
    progs: &mut Vec<(String, PathBuf)>,
) -> Res<sandbox::Machines> {
    let c = &o.cfg;
    let ro = |src: String, dst: String| Op::Bind {
        src,
        dst,
        rw: false,
        dev: false,
    };
    let mut specs = vec![];
    for (k, (n, p)) in c.machines.iter().zip(&o.machine_programs).enumerate() {
        let k = k + 1;
        place_program(
            p,
            &format!("machine.{}", n.name),
            &c.mounts,
            ops,
            copies,
            progs,
        )?;
        let w = n.disk_path();
        if w != c.disk_path() && !specs.iter().any(|s: &sandbox::MachineSpec| s.work == w) {
            ops.push(Op::Dir { dst: w.into() });
        }
        let input = match &n.disk {
            Some(dir) => {
                let r = fs::canonicalize(dir)
                    .map_err(|e| format!("machine.{}: work {}: {e}", n.name, dir.display()))?;
                let at = format!("/.patina/machine/{k}/in");
                ops.push(ro(r.display().to_string(), at.clone()));
                Some(at)
            }
            None => None,
        };
        let mut env: Vec<String> = crate::sup::BASE_ENV.iter().map(|s| s.to_string()).collect();
        let set = |env: &mut Vec<String>, kv: &str| {
            let key = kv.split('=').next().unwrap_or("");
            env.retain(|e| e.split('=').next() != Some(key));
            env.push(kv.to_string());
        };
        set(&mut env, &format!("HOME={w}"));
        for kv in c.env.iter().chain(&n.env) {
            set(&mut env, kv);
        }
        set(&mut env, &format!("PATINA_MACHINE={}", n.name));
        let mut argv = vec![
            "rt".to_string(),
            p.guest.clone(),
            if p.copied {
                p.guest.clone()
            } else {
                n.run[0].clone()
            },
        ];
        argv.extend(n.run[1..].iter().cloned());
        specs.push(sandbox::MachineSpec {
            name: n.name.clone(),
            work: w.into(),
            input,
            argv,
            env,
            size: c.machine_disk_bytes(k - 1)?,
            ready: (!n.ready.is_empty()).then(|| crate::ready::runner_argv(&n.ready)),
        });
    }
    let mut readonly: Vec<String> = vec!["/".into(), "/dev".into(), "/guest".into()];
    for (i, m) in c.mounts.iter().enumerate() {
        let dst = crate::config::guest_resolve(&m.dst, &c.mounts[..i]);
        if m.copy && !readonly.contains(&dst) {
            readonly.push(dst);
        }
    }
    Ok(sandbox::Machines {
        machines: specs,
        size: c.tmpfs_bytes,
        hide: vec![c.disk_path().into()],
        readonly,
    })
}

/// Set by `patina verify --vary env` for its changed runs: the launcher's child changes
/// the process state the sandbox and the supervisor inherit before it is normalised (state a caller
/// such as `nice`, `ionice`, `setarch`, `prlimit`, a terminal or a leaked descriptor leaves).
pub static PERTURB: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The perturbation itself, in the launcher's child before the keeper (async-signal-safe).
unsafe fn perturb_child() {
    // A controlling terminal: a new session that opens a pseudo-terminal.
    libc::setsid();
    let m = libc::open(c"/dev/ptmx".as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
    if m >= 0 {
        let zero: libc::c_int = 0;
        libc::ioctl(m, libc::TIOCSPTLCK, &zero);
        let s = libc::ioctl(m, libc::TIOCGPTPEER, libc::O_RDWR);
        if s >= 0 {
            libc::ioctl(s, libc::TIOCSCTTY, 0);
        }
    }
    libc::personality((libc::READ_IMPLIES_EXEC | libc::ADDR_COMPAT_LAYOUT) as libc::c_ulong);
    libc::setpriority(libc::PRIO_PROCESS, 0, 5);
    libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13);
    // Zeroed, not a struct literal: musl's sched_param has more fields than glibc's.
    let p: libc::sched_param = std::mem::zeroed();
    libc::sched_setscheduler(0, libc::SCHED_BATCH, &p);
    libc::prctl(libc::PR_SET_TIMERSLACK, 1_000_000, 0, 0, 0);
    libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
    let f = libc::open(c"/proc/self/oom_score_adj".as_ptr(), libc::O_WRONLY);
    if f >= 0 {
        libc::write(f, b"500".as_ptr() as *const libc::c_void, 3);
        libc::close(f);
    }
    // Every soft limit moved below its hard limit (or to a value of its own).
    for r in 0..16 {
        let mut l: libc::rlimit = std::mem::zeroed();
        libc::getrlimit(r, &mut l);
        let half = if l.rlim_max == libc::RLIM_INFINITY {
            1 << 40
        } else {
            l.rlim_max / 2
        };
        l.rlim_cur = half
            .max(if r == libc::RLIMIT_NOFILE { 3100 } else { 0 })
            .min(l.rlim_max);
        libc::setrlimit(r, &l);
    }
    // A descriptor without close-on-exec, as a shell redirection leaves one (above the
    // launcher's own, which are placed after this).
    let n = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
    if n >= 0 {
        libc::fcntl(n, libc::F_DUPFD, 500);
        libc::close(n);
    }
    for s in [
        libc::SIGTERM,
        libc::SIGCHLD,
        libc::SIGALRM,
        libc::SIGWINCH,
        40,
    ] {
        libc::signal(s, libc::SIG_IGN);
    }
}

/// Run a whole chain of boots into `out` (created; must not hold an earlier run):
/// `run.json` first, then the boots, then `result.json`. With `--check`, when the run
/// ended ok the checker runs on the finished directory and `result.json` is written again
/// with its verdict (`check.rs`); the run itself, its logs and digest, are done by then.
pub fn run_one(
    o: &Opts,
    out: &Path,
    cpu: usize,
    no_personality: bool,
) -> Res<(RunEnd, serde_json::Value)> {
    let (end, r, _) = run_one_profiled(o, out, cpu, no_personality, 0, Vec::new())?;
    Ok((end, r))
}

/// Like `run_one`, collecting a `RunProfile` when `PATINA_PROFILE` / `PATINA_PROFILE_OUT` is
/// enabled and attaching `"timing"` to `result.json` (never attached when profiling is off).
pub fn run_one_profiled(
    o: &Opts,
    out: &Path,
    cpu: usize,
    no_personality: bool,
    t_start_ns: u64,
    mut pre_spans: Vec<crate::profile::Span>,
) -> Res<(
    RunEnd,
    serde_json::Value,
    Option<crate::profile::RunProfile>,
)> {
    let prof = crate::profile::enabled();
    let t_dir0 = crate::profile::stamp();
    fs::create_dir_all(out).map_err(|e| format!("create {}: {e}", out.display()))?;
    if out.join("result.json").exists() || out.join("boot-1").exists() {
        return Err(format!("{} already holds a run", out.display()));
    }
    crate::result::write_json(&out.join("run.json"), &crate::result::run_json(o)?)?;
    if let Some(rules_path) = &o.cfg.rules {
        crate::rules::snapshot_manifest(rules_path, out)?;
    }
    let t_dir1 = crate::profile::stamp();
    if prof {
        pre_spans.push(crate::profile::Span::new(
            "out_dir_and_run_json",
            "launcher",
            t_dir0,
            t_dir1,
        ));
    }
    let mut end = crate::launcher::boots::run_chain(o, out, cpu, no_personality)?;
    if prof {
        if let Some(ps) = end.planner_span.take() {
            pre_spans.push(ps);
        }
    }
    let t_res0 = crate::profile::stamp();
    let write = |end: &RunEnd, timing: Option<&serde_json::Value>| -> Res<serde_json::Value> {
        let mut r = crate::result::result_json(end, &crate::result::classified(end));
        r["signature"] = crate::signature::of(&r, out);
        if let Some(t) = timing {
            r["timing"] = t.clone();
        }
        crate::result::write_json(&out.join("result.json"), &r)?;
        Ok(r)
    };
    // Evaluate temporal/safety rules (`--rules` or inline guest registrations) over recorded logs.
    end.rules = crate::rules::evaluate(o.cfg.rules.as_deref(), out, end.passive_sdk_dropped)?;
    // With a checker, an ok run is written pending until it answers.
    let ok = crate::result::classified(&end).outcome == crate::outcome::Outcome::Ok;
    if o.cfg.check.is_some() {
        end.check = Some(if ok {
            crate::check::Verdict::pending()
        } else {
            crate::check::Verdict::not_run()
        });
    }
    let has_check = o.cfg.check.is_some() && ok;
    if has_check {
        let _ = write(&end, None)?;
        if let Some(c) = &o.cfg.check {
            end.check = Some(crate::check::run(
                c,
                out,
                o.cfg.seed,
                end.verdict.exit_status,
            ));
        }
    }
    if prof {
        let t_end = crate::profile::stamp();
        let c = crate::result::classified(&end);
        let rp = crate::profile::RunProfile {
            seed: end.seed,
            outcome: c.outcome.name().to_string(),
            traps: end.traps,
            switches: end.switches,
            t_start_ns: if t_start_ns > 0 { t_start_ns } else { t_dir0 },
            t_end_ns: t_end,
            pre_spans,
            boots: std::mem::take(&mut end.profile_boots),
            post_spans: vec![crate::profile::Span::new(
                "result_write_and_check",
                "launcher",
                t_res0,
                t_end,
            )],
        };
        let timing_val = rp.to_timing_json();
        let r = write(&end, Some(&timing_val))?;
        Ok((end, r, Some(rp)))
    } else {
        let r = write(&end, None)?;
        Ok((end, r, None))
    }
}

/// Like [`run_one`], executing in-process on a persistent [`BatchWorker`] (reusable sandbox,
/// plan broker with warm `Planner.known`, memfds, and `ScanTab`) and optionally asking a
/// persistent serving checker `server` directly.
///
/// When `bw.log_policy()` is [`LogPolicy::MemfdLazy`], the final boot's `boundary.log` is flushed
/// to disk (cut if over `cut_over`) only when `flush_lazy_on_fail` is true and the run is kept
/// (non-ok outcome or self-check failure). Passing runs write zero `boundary.log` bytes to disk.
#[allow(clippy::too_many_arguments)]
pub fn run_one_with_batch_worker(
    o: &Opts,
    out: &Path,
    cpu: usize,
    no_personality: bool,
    shared_planner: Option<&crate::launcher::plans::Planner>,
    bw: &mut BatchWorker,
    server: Option<&crate::check::Server>,
    flush_lazy_on_fail: bool,
) -> Res<(RunEnd, serde_json::Value)> {
    fs::create_dir_all(out).map_err(|e| format!("create {}: {e}", out.display()))?;
    if out.join("result.json").exists() || out.join("boot-1").exists() {
        return Err(format!("{} already holds a run", out.display()));
    }
    crate::result::write_json(&out.join("run.json"), &crate::result::run_json(o)?)?;
    if let Some(rules_path) = &o.cfg.rules {
        crate::rules::snapshot_manifest(rules_path, out)?;
    }
    bw.last_used_zygote = false;
    let mut end = crate::launcher::boots::run_chain_with_batch_worker(
        o,
        Some(out),
        cpu,
        no_personality,
        shared_planner,
        bw,
        crate::launcher::boots::CoverageMode::Full,
        None,
    )?;
    let write = |end: &RunEnd| -> Res<serde_json::Value> {
        let mut r = crate::result::result_json(end, &crate::result::classified(end));
        r["signature"] = crate::signature::of(&r, out);
        crate::result::write_json(&out.join("result.json"), &r)?;
        Ok(r)
    };
    // Evaluate temporal/safety rules (`--rules` or inline guest registrations) over recorded logs.
    if o.cfg.rules.is_some() || !end.sdk.sites.is_empty() || end.passive_sdk_dropped > 0 {
        let compiled = crate::rules::compile(o.cfg.rules.as_deref())?;
        if end.boots <= 1
            && matches!(
                bw.log_policy(),
                LogPolicy::MemfdLazy { .. } | LogPolicy::MemfdCut { .. }
            )
            && !bw.boundary_log().is_empty()
        {
            end.rules = crate::rules::evaluate_compiled_mem(
                &compiled,
                &[bw.boundary_log()],
                end.passive_sdk_dropped,
            )?;
        } else {
            end.rules = crate::rules::evaluate_compiled(&compiled, out, end.passive_sdk_dropped)?;
        }
    }
    let ok = crate::result::classified(&end).outcome == crate::outcome::Outcome::Ok;
    if let LogPolicy::MemfdLazy { cut_over, cut_keep } = bw.log_policy() {
        let defect = end.self_check.as_ref().is_some_and(Result::is_err);
        if flush_lazy_on_fail && (!ok || defect) && !o.cfg.observe && end.boots > 0 {
            let last_bdir = out.join(crate::durability::check::boot_dir(end.boots - 1));
            if !last_bdir.join("boundary.log").exists() {
                crate::log::write_cut_bytes(&last_bdir, bw.boundary_log(), cut_over, cut_keep)?;
            }
        }
    }
    if o.cfg.check.is_some() {
        end.check = Some(if ok {
            crate::check::Verdict::pending()
        } else {
            crate::check::Verdict::not_run()
        });
    }
    if o.cfg.check.is_some() && ok {
        let _ = write(&end)?;
        if let Some(c) = &o.cfg.check {
            let v = crate::check::run_on(c, out, o.cfg.seed, end.verdict.exit_status, server);
            if crate::sys::in_process_cancel() && crate::sys::term_signaled() {
                // Stopped during check: leave `result.json` as `pending` (same as subprocess).
                return Err("interrupted".into());
            }
            end.check = Some(v);
        }
    }
    let r = write(&end)?;
    Ok((end, r))
}

/// Where a boot starts: its number, `/in`, the boundary sequence number and
/// virtual time it continues from, and its fault configuration.
pub struct Start<'a> {
    pub k: u64,
    pub root: Option<&'a Path>,
    pub seq0: u64,
    pub vclock0: u64,
    pub faults: proto::faults::FaultCfg,
    /// Wall time after which the run ends `timeout` (`--timeout`).
    pub deadline: std::time::Instant,
    /// Bytes the earlier boots' logs hold (they count against `[run] log-limit`).
    pub log_used: u64,
    /// System V shared memory a process crash carries to the next boot (`FD_SHM`):
    /// one memfd for the run.
    pub shm: std::os::fd::RawFd,
    /// The run's plans, with load-time points (`launcher::plans`).
    pub planner: Option<std::sync::Arc<crate::launcher::plans::Planner>>,
    /// Shared edge-coverage bitmap (`FD_COVERAGE`, `proto::plan::COVERAGE_SIZE` bytes), one memfd
    /// per run when `--coverage` is set.
    pub coverage: Option<std::os::fd::RawFd>,
}

/// The descriptor `Start::shm` names, made once per run.
pub fn shm_carrier() -> Res<OwnedFd> {
    let n = CString::new("patina-shm-state").unwrap();
    let fd = cvt_i(unsafe { libc::memfd_create(n.as_ptr(), libc::MFD_CLOEXEC) })
        .map_err(|e| format!("memfd patina-shm-state: {e}"))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The shared coverage bitmap memfd (`FD_COVERAGE`, `proto::plan::COVERAGE_SIZE` bytes), made once
/// per run.
pub fn coverage_carrier() -> Res<OwnedFd> {
    let n = CString::new("patina-cov").unwrap();
    let fd = cvt_i(unsafe { libc::memfd_create(n.as_ptr(), libc::MFD_CLOEXEC) })
        .map_err(|e| format!("memfd patina-cov: {e}"))?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    cvt_i(unsafe { libc::ftruncate(fd.as_raw_fd(), proto::plan::COVERAGE_SIZE as i64) })
        .map_err(|e| format!("ftruncate patina-cov: {e}"))?;
    Ok(fd)
}

/// What one boot left behind.
pub struct BootEnd {
    pub verdict: Verdict,
    pub digest: u64,
    pub traps: u64,
    pub switches: u64,
    pub refused: Vec<String>,
    /// Absolute paths an exec or open found missing (`proto::vfs::Vfs::missing`).
    pub missing: Vec<(u8, String)>,
    pub seq: u64,
    pub vclock_ns: u64,
    /// Blocking I/O counters, as in `RunEnd::io`.
    pub io: [u64; 5],
    /// Instruction-channel counters.
    pub insn: crate::result::InsnCounts,
    /// Network wire counters, as in `RunEnd::net`.
    pub net: [u64; crate::result::NET_FIELDS],
    /// AF_UNIX sockets sent in SCM_RIGHTS.
    pub unix_sockets: u64,
    /// File calls a full sandbox tmpfs answered `ENOSPC`.
    pub tmpfs_full: u64,
    /// Passive SDK rule events/registrations dropped when the boundary log reached `LOG_MAX`.
    pub passive_sdk_dropped: u64,
    /// The most bytes the shadow store held.
    pub shadow_bytes: u64,
    /// The SDK's site table.
    pub sdk: crate::result::SdkReport,
    /// `fault_after_seq` and `fault_until_seq` at the end: where the faults began (every
    /// machine ready) and ended (`settle`).
    pub fault_after_seq: u64,
    pub fault_until_seq: u64,
    /// Where `settle` stopped the faults: sequence number and virtual time ns (0: no settle).
    pub settle: [u64; 2],
    /// When each machine was first ready (`MachineTab::ready_ns`).
    pub ready_ns: [u64; proto::machine::MAX_MACHINES],
    /// Pause points and spin probes (`proto::ctl::SCHED_NAMES`).
    pub sched: [u64; proto::ctl::SCHED_FIELDS],
    /// Compute points (`proto::ctl::ComputeStats::read`), and the image table.
    pub compute: [u64; 5],
    /// Load-time plans (`proto::ctl::PLAN_NAMES`).
    pub plans: [u64; proto::ctl::PLAN_FIELDS],
    pub compute_images: crate::result::ComputeImages,
    /// Calls eligible for each runtime fault class (`proto::faults::Kind`), and crash
    /// points passed.
    pub eligible: [u64; proto::faults::NKIND],
    pub crash_points: u64,
    /// Bytes its boundary log and operation log hold.
    pub log_bytes: u64,
    /// A run with machines: `result.json`'s `machines` (`result::machines_json`).
    pub machines: Option<serde_json::Value>,
    /// Coarse phase & optional `patina-rt` profiling for this boot (`PATINA_PROFILE`).
    pub timing: Option<crate::profile::BootTiming>,
}

pub use proto::vfs::SANDBOX_ROOTS;

fn under(p: &str, dir: &str) -> bool {
    p == dir || p.strip_prefix(dir).is_some_and(|r| r.starts_with('/')) || dir == "/"
}

/// Of the paths a run's guest found missing (`(what, path)`, `proto::vfs::MISSING_*`), those
/// the host has, each as `{"path", "mount"}` (a directory to mount at its own path), or for a
/// program run by name and not on the guest's `PATH`, `{"name", "path", "host", "mount"}`
/// (where the host's `PATH` has it). Paths the sandbox itself provides or a mount covers are
/// left out: there the guest's view is the sandbox's, not the host's.
pub fn not_in_sandbox(o: &Opts, missing: &[(u8, String)]) -> Vec<serde_json::Value> {
    let mut covered: Vec<String> = o.cfg.mounts.iter().map(|m| m.dst.clone()).collect();
    covered.push(o.cfg.disk_path().to_string());
    if let Some(d) = Path::new(&o.program.guest).parent() {
        if o.program.dir.is_some() {
            covered.push(d.display().to_string());
        }
    }
    let mut out = vec![];
    let mut named: Vec<String> = vec![];
    for (what, p) in missing {
        if covered.iter().any(|c| under(p, c)) {
            continue;
        }
        let parent = |p: &Path| p.parent().unwrap_or(Path::new("/")).display().to_string();
        if p != "/tmp" && !SANDBOX_ROOTS.iter().any(|r| under(p, r)) {
            let host = Path::new(p);
            if host.exists() {
                let mount = if host.is_dir() {
                    p.clone()
                } else {
                    parent(host)
                };
                out.push(serde_json::json!({"path": p, "mount": mount}));
            }
            continue;
        }
        // A program run by name: the guest's PATH lookup tried it in each PATH directory.
        let dir = parent(Path::new(p));
        if *what != proto::vfs::MISSING_EXEC || !crate::config::GUEST_PATH.contains(&dir.as_str()) {
            continue;
        }
        let Some(name) = Path::new(p).file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        // `patina` is the run's own (`GUEST_PATINA`, last on the PATH): the lookup passed the
        // other directories on its way there.
        if name == "patina" || named.iter().any(|n| n == name) {
            continue;
        }
        let found = std::env::var_os("PATH").and_then(|v| {
            std::env::split_paths(&v).map(|d| d.join(name)).find(|f| {
                f.is_file()
                    && !SANDBOX_ROOTS
                        .iter()
                        .any(|r| under(&f.display().to_string(), r))
            })
        });
        if let Some(h) = found {
            named.push(name.to_string());
            out.push(serde_json::json!({"name": name, "path": p, "host": h, "mount": parent(&h)}));
        }
    }
    out
}

/// Key identifying host preflight invariants that cannot change without a reboot, binary rebuild,
/// UID/affinity change, or sysctl change. Returns `None` when test hooks require live probing.
fn preflight_cache_key() -> Option<String> {
    if std::env::var_os("PATINA_TEST_PAGE_SIZE").is_some()
        || std::env::var_os("PATINA_NO_PREFLIGHT_CACHE").is_some()
        || root_user().is_some()
    {
        return None;
    }
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let build = crate::result::build().ok()?;
    let uid = unsafe { libc::geteuid() };
    let aff: Vec<String> = affinity().into_iter().map(|c| c.to_string()).collect();
    let apparmor = fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let sve = fs::read_to_string("/proc/sys/abi/sve_default_vector_length")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    Some(format!(
        "{}|{}|{}|{}|{}|{}",
        boot_id.trim(),
        build,
        uid,
        aff.join(","),
        apparmor,
        sve
    ))
}

static SPIN_OK_CACHED: std::sync::atomic::AtomicI8 = std::sync::atomic::AtomicI8::new(-1);

fn cached_spin_ok() -> bool {
    let v = SPIN_OK_CACHED.load(Relaxed);
    if v >= 0 {
        return v != 0;
    }
    let ok = crate::host::spin_ok();
    SPIN_OK_CACHED.store(ok as i8, Relaxed);
    ok
}

/// Can a run start here? Checked by every command before its first sandbox: the host meets
/// this architecture's requirements (`host`, which `patina doctor` explains); as root, the
/// sandbox's user namespace can be made and the host paths it binds can be read by the user it
/// maps to; as another user, the host lets this executable make one (`userns_allowed`).
pub fn preflight(o: &Opts) -> Res<()> {
    if let Some(key) = preflight_cache_key() {
        let cache_path = cache_dir().join("preflight.ok");
        if let Ok(text) = fs::read_to_string(&cache_path) {
            if let Some((k, spin)) = text.trim().rsplit_once(' ') {
                if k == key && (spin == "0" || spin == "1") {
                    SPIN_OK_CACHED.store((spin == "1") as i8, Relaxed);
                    return Ok(());
                }
            }
        }
        let facts = crate::host::Facts::probe(None);
        crate::host::refusal(&facts)?;
        userns_allowed()?;
        let spin = facts.spin.is_ok();
        SPIN_OK_CACHED.store(spin as i8, Relaxed);
        let tmp = cache_dir().join(format!(".preflight-{}", tmp_tag()));
        if fs::create_dir_all(cache_dir())
            .and_then(|_| fs::write(&tmp, format!("{key} {}\n", spin as u8)))
            .and_then(|_| fs::rename(&tmp, &cache_path))
            .is_err()
        {
            let _ = fs::remove_file(&tmp);
        }
        return Ok(());
    }
    let facts = crate::host::Facts::probe(None);
    crate::host::refusal(&facts)?;
    SPIN_OK_CACHED.store(facts.spin.is_ok() as i8, Relaxed);
    if root_user().is_none() {
        userns_allowed()?;
    }
    if let Some(user) = root_user() {
        userns()?;
        if user.0 == OVERFLOW {
            let mut paths: Vec<&Path> = o.cfg.mounts.iter().map(|m| m.src.as_path()).collect();
            paths.extend(o.program.dir.as_deref());
            if o.program.copied {
                paths.push(&o.program.host);
            }
            for p in paths {
                if let Some(why) = closed_to_others(p) {
                    return Err(format!(
                        "running as root, the sandbox's user is nobody (no SUDO_UID), and {why}: \
                         make it readable by others, or run patina through sudo as a user who can"
                    ));
                }
            }
        }
    }
    Ok(())
}

const OVERFLOW: u32 = 65534;

/// Whether the host lets this executable make the sandbox's user namespace and map itself in
/// it, as the sandbox does first: tried in a child only where a sysctl restricts unprivileged
/// user namespaces (Ubuntu 24.04 and later admit them for a program with an AppArmor
/// profile). A refusal is `patina doctor`'s finding and its fix, before any run directory.
fn userns_allowed() -> Res<()> {
    let on =
        |k: &str| std::fs::read_to_string(format!("/proc/sys/{k}")).is_ok_and(|v| v.trim() == "1");
    if !on("kernel/apparmor_restrict_unprivileged_userns") {
        return Ok(());
    }
    // The child: a new user namespace, then the write the sandbox makes first in it, dumpable
    // as the sandbox is then (a patina with file capabilities starts undumpable: its /proc/self
    // files would be root's).
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0);
            let e = if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                *libc::__errno_location()
            } else {
                let fd = libc::open(c"/proc/self/setgroups".as_ptr(), libc::O_WRONLY);
                if fd < 0 || libc::write(fd, b"deny".as_ptr().cast(), 4) != 4 {
                    *libc::__errno_location()
                } else {
                    0
                }
            };
            libc::_exit(e.clamp(0, 255));
        }
    }
    if pid < 0 {
        return Ok(());
    }
    let mut st = 0;
    unsafe { libc::waitpid(pid, &mut st, 0) };
    match libc::WIFEXITED(st).then(|| libc::WEXITSTATUS(st)) {
        Some(0) | None => Ok(()),
        Some(e) => Err(format!(
            "this host does not let {} make its sandbox: /proc/self/setgroups: {}\nfix: {}",
            crate::doctor::exe().display(),
            std::io::Error::from_raw_os_error(e),
            crate::doctor::namespace_fix()
        )),
    }
}

/// Run as root, the host user the sandbox's user 1000 is: the user sudo was run by
/// (`SUDO_UID`, `SUDO_GID`), else nobody. `None` for an ordinary user, whose own uid it is.
fn root_user() -> Option<(u32, u32)> {
    if unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let id = |k: &str| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&v| v != 0)
    };
    Some((
        id("SUDO_UID").unwrap_or(OVERFLOW),
        id("SUDO_GID").unwrap_or(OVERFLOW),
    ))
}

/// Why `p` cannot be read by a user who owns nothing on the way to it, if it cannot.
fn closed_to_others(p: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = |q: &Path| {
        fs::metadata(q)
            .map(|m| (m.permissions().mode(), m.is_dir()))
            .ok()
    };
    let (m, dir) = mode(p)?;
    if m & 0o004 == 0 || (dir && m & 0o001 == 0) {
        return Some(format!("{} is mode {:o}", p.display(), m & 0o777));
    }
    for a in p.ancestors().skip(1) {
        if let Some((m, _)) = mode(a) {
            if m & 0o001 == 0 {
                return Some(format!("{} is mode {:o}", a.display(), m & 0o777));
            }
        }
    }
    None
}

/// Run as root, the user namespace the sandbox's keeper joins (`sandbox::Spec::join_userns`),
/// made once per process: its uid and gid 0 are the host user `root_user` names and nothing else
/// is mapped, as in the namespace an ordinary user's keeper makes for itself. The guests' own
/// namespace, nested in it, is the same for both, so the guest sees the same thing either way
/// and nothing of who started the run. `None` for an ordinary user.
pub fn userns() -> Res<Option<i32>> {
    static NS: std::sync::OnceLock<Result<OwnedFd, String>> = std::sync::OnceLock::new();
    let Some((uid, gid)) = root_user() else {
        return Ok(None);
    };
    match NS.get_or_init(|| make_userns(uid, gid)) {
        Ok(fd) => Ok(Some(fd.as_raw_fd())),
        Err(e) => Err(format!(
            "running as root, the sandbox's user namespace cannot be made ({e}): \
             `patina doctor` says what this host needs"
        )),
    }
}

fn make_userns(uid: u32, gid: u32) -> Result<OwnedFd, String> {
    let (mut a, mut b) = ([0i32; 2], [0i32; 2]);
    cvt_i(unsafe { libc::pipe2(a.as_mut_ptr(), libc::O_CLOEXEC) }).map_err(|e| e.to_string())?;
    cvt_i(unsafe { libc::pipe2(b.as_mut_ptr(), libc::O_CLOEXEC) }).map_err(|e| e.to_string())?;
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // The child: a new user namespace, kept until the parent has its descriptor.
        let mut c = [0u8; 1];
        unsafe {
            let ok = libc::unshare(libc::CLONE_NEWUSER) == 0;
            let e = if ok {
                0
            } else {
                *libc::__errno_location() as u8
            };
            libc::write(a[1], [e].as_ptr().cast(), 1);
            libc::read(b[0], c.as_mut_ptr().cast(), 1);
            libc::_exit(0);
        }
    }
    let ours = [a[1], b[0]];
    for fd in ours {
        unsafe { libc::close(fd) };
    }
    let (rd, wr) = unsafe { (File::from_raw_fd(a[0]), File::from_raw_fd(b[1])) };
    let res = (|| {
        if pid < 0 {
            return Err(format!("fork: {}", std::io::Error::last_os_error()));
        }
        let mut e = [0u8; 1];
        (&rd)
            .read_exact(&mut e)
            .map_err(|e| format!("child: {e}"))?;
        if e[0] != 0 {
            return Err(format!(
                "unshare: {}",
                std::io::Error::from_raw_os_error(e[0] as i32)
            ));
        }
        let w = |f: &str, v: String| {
            fs::write(format!("/proc/{pid}/{f}"), v).map_err(|e| format!("{f}: {e}"))
        };
        w("uid_map", format!("0 {uid} 1\n"))?;
        w("setgroups", "deny".into())?;
        w("gid_map", format!("0 {gid} 1\n"))?;
        File::open(format!("/proc/{pid}/ns/user"))
            .map(OwnedFd::from)
            .map_err(|e| format!("ns/user: {e}"))
    })();
    if pid > 0 {
        let _ = (&wr).write_all(b"x");
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    }
    res
}

/// Whether ephemeral (`out: null`) batch runs use worker-reused memfds and skip
/// `/work` start/end walks. Set `PATINA_NO_MEMFD_RUN=1` to force disk mode for
/// digest-parity verification.
pub fn memfd_runs_enabled() -> bool {
    std::env::var_os("PATINA_NO_MEMFD_RUN").is_none()
}

/// Whether `ScanTab` entries are carried across batch jobs per worker.
/// Set `PATINA_NO_SCAN_CACHE=1` to disable for digest-parity verification.
pub fn scan_cache_enabled() -> bool {
    std::env::var_os("PATINA_NO_SCAN_CACHE").is_none()
}

/// Whether the post-loader zygote fast path (`patina-rt --zygote`) is enabled inside
/// persistent `SandboxWorker` processes. Set `PATINA_NO_ZYGOTE=1` to force normal `worker_pid1`
/// boot for digest-parity verification.
pub fn zygote_enabled() -> bool {
    std::env::var_os("PATINA_NO_ZYGOTE").is_none()
}

fn parse_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(b[2 * i])?;
        let lo = hex_val(b[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn coverage_filter_hash(filter: Option<&str>) -> u64 {
    proto::rec::hash_bytes(0x636f_7666, filter.unwrap_or("").as_bytes())
}

/// True when a single-boot `out: null` run can execute entirely in worker-reused memfds
/// without creating a run directory on disk.
pub fn ephemeral_eligible(o: &Opts) -> bool {
    memfd_runs_enabled()
        && o.cfg.machines.is_empty()
        && o.cfg.check.is_none()
        && o.plan.faults.crash_kind == proto::faults::CRASH_NONE
        && !o.cfg.observe
        && o.cfg.profile_cpu_interval == 0
        && o.cfg.debug_at.is_none()
}

/// Control messages sent by `sandbox::worker_main` over `FD_PLAN` (`SOCK_SEQPACKET`) so
/// `PersistentBroker` knows the exact warmed zygote base image set without any `known` fallback.
pub(crate) const PLAN_ZYGOTE_MARK: [u8; 8] = *b"PTNZMARK";
pub(crate) const PLAN_ZYGOTE_USE: [u8; 8] = *b"PTNZUSE\0";

enum PlanMsg {
    Request(u64, String, Option<File>),
    ZygoteMark,
    ZygoteUse,
}

fn recv_plan_req(fd: RawFd) -> std::io::Result<Option<PlanMsg>> {
    let mut buf = [0u8; 16 + 4096];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let mut cbuf = [0u64; 8];
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    m.msg_control = cbuf.as_mut_ptr() as *mut _;
    m.msg_controllen = std::mem::size_of_val(&cbuf) as _;
    let r = unsafe { libc::recvmsg(fd, &mut m, libc::MSG_CMSG_CLOEXEC) };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if r == 0 {
        return Ok(None);
    }
    let mut got = None;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&m);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let n = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4;
                let p = libc::CMSG_DATA(c) as *const i32;
                for i in 0..n {
                    let f = File::from_raw_fd(std::ptr::read_unaligned(p.add(i)));
                    if got.is_none() {
                        got = Some(f);
                    }
                }
            }
            c = libc::CMSG_NXTHDR(&m, c);
        }
    }
    let r = r as usize;
    if r == 8 && buf[..8] == PLAN_ZYGOTE_MARK {
        return Ok(Some(PlanMsg::ZygoteMark));
    }
    if r == 8 && buf[..8] == PLAN_ZYGOTE_USE {
        return Ok(Some(PlanMsg::ZygoteUse));
    }
    if r < 16 || buf[..8] != proto::plan::REQUEST {
        return Ok(Some(PlanMsg::Request(0, String::new(), None)));
    }
    let off = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let path = String::from_utf8_lossy(&buf[16..r]).to_string();
    Ok(Some(PlanMsg::Request(off, path, got)))
}

fn reply_plan(fd: RawFd, w: &[u64; proto::plan::REPLY_WORDS], plan: Option<&File>) {
    let mut bytes = [0u8; 8 * proto::plan::REPLY_WORDS];
    for (i, v) in w.iter().enumerate() {
        bytes[8 * i..8 * i + 8].copy_from_slice(&v.to_le_bytes());
    }
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr() as *mut _,
        iov_len: bytes.len(),
    };
    let mut cbuf = [0u64; 4];
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_iov = &mut iov;
    m.msg_iovlen = 1;
    if let Some(f) = plan {
        m.msg_control = cbuf.as_mut_ptr() as *mut _;
        m.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(4) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut i32, f.as_raw_fd());
        }
    }
    unsafe { libc::sendmsg(fd, &m, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) };
}

struct BrokerPhase {
    planner: Option<Arc<crate::launcher::plans::Planner>>,
    planning: *const std::sync::atomic::AtomicU64,
    busy: bool,
    /// Warmed coverage-instrumented images belonging to the worker's live zygote.
    zygote_base: Vec<crate::rewrite::cache::CoverageImage>,
    /// Whether the active job ran through the live zygote (so `zygote_base` applies).
    used_zygote: bool,
}

// SAFETY: `planning` points into the worker's `MAP_SHARED` `Ctl` mapping (`AtomicU64`),
// only accessed while the worker owns it and synchronized by `BrokerState::phase`.
unsafe impl Send for BrokerPhase {}

struct BrokerState {
    phase: Mutex<BrokerPhase>,
    idle: Condvar,
}

/// Persistent plan broker thread + `SOCK_SEQPACKET` pair reused across batch jobs.
struct PersistentBroker {
    cpu: usize,
    sandbox_end: OwnedFd,
    our_end: OwnedFd,
    state: Arc<BrokerState>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl PersistentBroker {
    fn start(cpu: usize) -> Res<Self> {
        let (sandbox_end, our_end) = crate::launcher::plans::pair()?;
        let fd = our_end.as_raw_fd();
        let state = Arc::new(BrokerState {
            phase: Mutex::new(BrokerPhase {
                planner: None,
                planning: std::ptr::null(),
                busy: false,
                zygote_base: Vec::new(),
                used_zygote: false,
            }),
            idle: Condvar::new(),
        });
        let st = Arc::clone(&state);
        let thread = std::thread::Builder::new()
            .name("patina-plans".into())
            .spawn(move || {
                unsafe {
                    let mut set: libc::cpu_set_t = std::mem::zeroed();
                    libc::CPU_SET(cpu, &mut set);
                    libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
                }
                let mut token = 0u64;
                loop {
                    let msg = match recv_plan_req(fd) {
                        Ok(Some(r)) => r,
                        Ok(None) => return,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => return,
                    };
                    let mut w = [0u64; proto::plan::REPLY_WORDS];
                    match msg {
                        PlanMsg::ZygoteMark => {
                            let mut p = st.phase.lock().unwrap();
                            if let Some(planner) = p.planner.as_ref() {
                                p.zygote_base = planner.take_cov_reported();
                                p.used_zygote = true;
                                reply_plan(fd, &w, None);
                            }
                            continue;
                        }
                        PlanMsg::ZygoteUse => {
                            let mut p = st.phase.lock().unwrap();
                            if p.planner.is_some() {
                                p.used_zygote = true;
                                reply_plan(fd, &w, None);
                            }
                            continue;
                        }
                        PlanMsg::Request(off, path, file) => {
                            let (planner, planning) = {
                                let mut p = st.phase.lock().unwrap();
                                p.busy = true;
                                (p.planner.clone(), p.planning)
                            };
                            let reply_data = match (file, planner) {
                                (Some(file), Some(planner)) => {
                                    token += 1;
                                    let size = file.metadata().map_or(0, |m| m.len());
                                    let budget =
                                        crate::rewrite::cache::planning_budget(size).as_secs();
                                    if !planning.is_null() {
                                        unsafe {
                                            (*planning).store(
                                                crate::sup::stall::planning_word(token, budget),
                                                Relaxed,
                                            );
                                        }
                                    }
                                    let answer = planner.answer(&file, off, &path);
                                    if !planning.is_null() {
                                        unsafe { (*planning).store(0, Relaxed) };
                                    }
                                    match answer {
                                        Ok((words, plan)) => (words, plan),
                                        Err(e) => {
                                            eprintln!("patina: plan of {path}: {e}");
                                            w[proto::plan::R_STATUS] = (-(libc::EIO as i64)) as u64;
                                            (w, None)
                                        }
                                    }
                                }
                                (None, _) => {
                                    w[proto::plan::R_STATUS] = (-(libc::EINVAL as i64)) as u64;
                                    (w, None)
                                }
                                (_, None) => {
                                    w[proto::plan::R_STATUS] = (-(libc::EIO as i64)) as u64;
                                    (w, None)
                                }
                            };
                            let mut p = st.phase.lock().unwrap();
                            if p.planner.is_some() {
                                reply_plan(fd, &reply_data.0, reply_data.1.as_deref());
                            }
                            p.busy = false;
                            st.idle.notify_all();
                        }
                    }
                }
            })
            .map_err(|e| format!("plan broker thread: {e}"))?;
        Ok(Self {
            cpu,
            sandbox_end,
            our_end,
            state,
            thread: Some(thread),
        })
    }

    fn sandbox_fd(&self) -> RawFd {
        self.sandbox_end.as_raw_fd()
    }

    fn begin(
        &self,
        planner: Arc<crate::launcher::plans::Planner>,
        planning: *const std::sync::atomic::AtomicU64,
    ) {
        let mut p = self.state.phase.lock().unwrap();
        p.planner = Some(planner);
        p.planning = planning;
        p.used_zygote = false;
    }

    /// End the active job and wait for any in-flight `planner.answer` to finish.
    /// Returns `true` if the socket pair is clean and reusable for the next job.
    fn end(&self) -> bool {
        let mut p = self.state.phase.lock().unwrap();
        p.planner = None;
        p.planning = std::ptr::null();
        while p.busy {
            p = self.state.idle.wait(p).unwrap();
        }
        drop(p);
        let mut pfds = [
            libc::pollfd {
                fd: self.sandbox_end.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.our_end.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 0) };
        r == 0 && pfds[0].revents == 0 && pfds[1].revents == 0
    }
}

impl Drop for PersistentBroker {
    fn drop(&mut self) {
        {
            let mut p = self.state.phase.lock().unwrap();
            p.planner = None;
            p.planning = std::ptr::null();
        }
        unsafe { libc::shutdown(self.our_end.as_raw_fd(), libc::SHUT_RDWR) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct BrokerGuard<'a> {
    slot: &'a mut Option<PersistentBroker>,
    force_drop: bool,
}

impl<'a> BrokerGuard<'a> {
    fn new(slot: &'a mut Option<PersistentBroker>) -> Self {
        Self {
            slot,
            force_drop: false,
        }
    }

    fn mark_dirty(&mut self) {
        self.force_drop = true;
    }
}

impl Drop for BrokerGuard<'_> {
    fn drop(&mut self) {
        let clean = self.slot.as_ref().is_some_and(|b| b.end());
        if self.force_drop || !clean {
            *self.slot = None;
        }
    }
}

fn alloc_empty_scan_tab() -> Box<proto::ctl::ScanTab> {
    let layout = std::alloc::Layout::new::<proto::ctl::ScanTab>();
    let ptr = unsafe { std::alloc::alloc_zeroed(layout) as *mut proto::ctl::ScanTab };
    if ptr.is_null() {
        std::alloc::handle_alloc_error(layout);
    }
    unsafe { Box::from_raw(ptr) }
}

fn make_memfd(name: &str) -> Res<OwnedFd> {
    let n = CString::new(name).unwrap();
    let fd = cvt_i(unsafe { libc::memfd_create(n.as_ptr(), libc::MFD_CLOEXEC) })
        .map_err(|e| format!("memfd {name}: {e}"))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn reset_memfd_empty(fd: RawFd, name: &str) -> Res<()> {
    cvt_i(unsafe { libc::ftruncate(fd, 0) }).map_err(|e| format!("ftruncate {name}: {e}"))?;
    if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
        return Err(format!("lseek {name}: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn reset_sized_memfd(fd: RawFd, size: usize, name: &str) -> Res<()> {
    // `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE` discards only dirty tmpfs pages in O(dirty)
    // without touching untouched pages or resizing the file under an active `MAP_SHARED` mapping.
    let r = unsafe {
        libc::fallocate(
            fd,
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            0,
            size as i64,
        )
    };
    if r == 0 {
        return Ok(());
    }
    cvt_i(unsafe { libc::ftruncate(fd, 0) }).map_err(|e| format!("ftruncate {name} 0: {e}"))?;
    cvt_i(unsafe { libc::ftruncate(fd, size as i64) })
        .map_err(|e| format!("ftruncate {name}: {e}"))?;
    Ok(())
}

fn page_round_up(n: usize) -> usize {
    let p = PAGE as usize;
    (n.max(p) + p - 1) & !(p - 1)
}

fn dup_cloexec_file(fd: RawFd, name: &str) -> Res<File> {
    let d = cvt_i(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) })
        .map_err(|e| format!("dup {name}: {e}"))?;
    Ok(unsafe { File::from_raw_fd(d) })
}

fn read_fd_string(fd: RawFd, max_bytes: usize) -> String {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 || st.st_size <= 0 {
        return String::new();
    }
    let len = (st.st_size as usize).min(max_bytes);
    let mut buf = vec![0u8; len];
    let mut done = 0;
    while done < len {
        let r =
            unsafe { libc::pread(fd, buf[done..].as_mut_ptr().cast(), len - done, done as i64) };
        if r <= 0 {
            break;
        }
        done += r as usize;
    }
    buf.truncate(done);
    String::from_utf8_lossy(&buf).into_owned()
}

fn fd_size(fd: RawFd) -> u64 {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == 0 && st.st_size > 0 {
        st.st_size as u64
    } else {
        0
    }
}

/// How `boundary.log` is stored for disk-mode (`out: Some(dir)`) boots on a [`BatchWorker`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogPolicy {
    /// Standard on-disk `boot-K/boundary.log` (used by `patina run`, `--keep all`, `--observe`,
    /// `--crash-points`, or checkers that may read `boundary.log`).
    #[default]
    Disk,
    /// Write `boundary.log` into the worker's reused memfd during each boot, then flush directly
    /// to disk as a cut log (`boundary.log` head + `boundary.tail` + `boundary.cut`) when over
    /// `cut_over` (or whole when `<= cut_over`). Produces byte-for-byte identical files to
    /// `sweep::cut()` while avoiding multi-hundred-MiB NVMe write/read/truncate storms.
    MemfdCut { cut_over: u64, cut_keep: u64 },
    /// Write `boundary.log` into the worker's reused memfd during each boot; flush earlier boots
    /// on crash-restart and flush the final boot only when the run is kept (non-ok or defect).
    /// Passing single-boot runs write zero `boundary.log` bytes to disk.
    MemfdLazy { cut_over: u64, cut_keep: u64 },
    /// Do not materialize `boundary.log` bytes at all (`Config::log_discard = 1`), while still
    /// computing the exact `log_hash`, `log_len`, and enforcing `log_limit`. Used by `Keep::None`
    /// when no faults or log-reading checkers are active.
    Discard,
}

/// Persistent per-worker state for `patina batch` (owned by one batch worker thread):
/// - reusable `SandboxWorker` (including `--coverage`)
/// - persistent plan `Broker` thread + socket pair
/// - reusable memfds + persistent mappings for `ctl`, `boundary.log`, `oplog.*`, `sandbox.log`,
///   stdio, `shm`, and `coverage`
/// - carried `ScanTab` across jobs
pub struct BatchWorker {
    sandbox: Option<sandbox::SandboxWorker>,
    broker: Option<PersistentBroker>,
    ctl_fd: Option<OwnedFd>,
    ctl_ptr: *mut u8,
    log_fd: Option<OwnedFd>,
    log_ptr: *mut u8,
    log_map_cap: usize,
    log_file_cap: u64,
    last_log_len: usize,
    log_dirty: bool,
    log_policy: LogPolicy,
    opmeta_fd: Option<OwnedFd>,
    opdata_fd: Option<OwnedFd>,
    sandbox_log_fd: Option<OwnedFd>,
    stdin_empty_fd: Option<OwnedFd>,
    stdout_fd: Option<OwnedFd>,
    stderr_fd: Option<OwnedFd>,
    shm_fd: Option<OwnedFd>,
    cov_fd: Option<OwnedFd>,
    cov_ptr: *mut u8,
    cmplog_fd: Option<OwnedFd>,
    cmplog_ptr: *mut u8,
    restore_fd: Option<OwnedFd>,
    scan_cache: Box<proto::ctl::ScanTab>,
    scan_cache_flags: Option<(u64, u64)>,
    last_used_zygote: bool,
}

// SAFETY: `BatchWorker` exclusively owns its `MAP_SHARED` mappings and file descriptors.
unsafe impl Send for BatchWorker {}

impl Default for BatchWorker {
    fn default() -> Self {
        Self::new()
    }
}

impl BatchWorker {
    pub fn new() -> Self {
        Self {
            sandbox: None,
            broker: None,
            ctl_fd: None,
            ctl_ptr: std::ptr::null_mut(),
            log_fd: None,
            log_ptr: std::ptr::null_mut(),
            log_map_cap: 0,
            log_file_cap: 0,
            last_log_len: 0,
            log_dirty: false,
            log_policy: LogPolicy::Disk,
            opmeta_fd: None,
            opdata_fd: None,
            sandbox_log_fd: None,
            stdin_empty_fd: None,
            stdout_fd: None,
            stderr_fd: None,
            shm_fd: None,
            cov_fd: None,
            cov_ptr: std::ptr::null_mut(),
            cmplog_fd: None,
            cmplog_ptr: std::ptr::null_mut(),
            restore_fd: None,
            scan_cache: alloc_empty_scan_tab(),
            scan_cache_flags: None,
            last_used_zygote: false,
        }
    }

    /// Whether the most recent `run_one_with_batch_worker` call actually executed at least one
    /// boot through the post-loader zygote fast path.
    pub fn last_used_zygote(&self) -> bool {
        self.last_used_zygote
    }

    /// Slice of the last ephemeral boot's `boundary.log` (`&[u8]` up to `log_len`), mapped
    /// directly from the worker's reused memfd (zero disk I/O / zero allocation).
    /// Valid until the next boot on this `BatchWorker`. Returns `&[]` if the last boot ran in
    /// disk mode or wrote 0 bytes.
    pub fn boundary_log(&self) -> &[u8] {
        if self.log_ptr.is_null() || self.last_log_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.log_ptr, self.last_log_len) }
        }
    }

    pub fn log_policy(&self) -> LogPolicy {
        self.log_policy
    }

    pub fn set_log_policy(&mut self, policy: LogPolicy) {
        self.log_policy = policy;
    }

    /// Drop any cached `SandboxWorker` so the next boot builds a fresh rootfs layout (needed when
    /// a sweep worker switches between `--cases` that carry different `--disk`/`--mount` settings).
    pub fn reset_sandbox(&mut self) {
        self.sandbox = None;
        if let Some(b) = self.broker.as_ref() {
            let mut p = b.state.phase.lock().unwrap();
            p.zygote_base.clear();
            p.used_zygote = false;
        }
    }

    /// Exact coverage-instrumented images for the just-finished run: unions the worker's warmed
    /// zygote base images (when the run used the zygote) with any dynamically mapped images
    /// reported to `planner` during the child's execution.
    pub fn coverage_images(
        &self,
        planner: &crate::launcher::plans::Planner,
    ) -> Vec<crate::rewrite::cache::CoverageImage> {
        let child = planner.cov_reported();
        let Some(b) = self.broker.as_ref() else {
            return child;
        };
        let p = b.state.phase.lock().unwrap();
        if !p.used_zygote || p.zygote_base.is_empty() {
            return child;
        }
        let mut out = p.zygote_base.clone();
        for img in child {
            if !out
                .iter()
                .any(|e| e.sha256 == img.sha256 && e.path == img.path)
            {
                out.push(img);
            }
        }
        out
    }

    /// Slice of the worker's persistently mmapped coverage bitmap (`COVERAGE_SIZE` bytes).
    /// Returns `&[]` if the coverage memfd has not been created yet.
    pub fn coverage_bytes(&self) -> &[u8] {
        if self.cov_ptr.is_null() {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.cov_ptr, proto::plan::COVERAGE_SIZE as usize) }
        }
    }

    /// Ensure and return the worker's reused coverage memfd (`RawFd`).
    pub fn coverage_fd(&mut self) -> Res<RawFd> {
        if self.cov_fd.is_none() {
            let fd = make_memfd("patina-coverage")?;
            cvt_i(unsafe { libc::ftruncate(fd.as_raw_fd(), proto::plan::COVERAGE_SIZE as i64) })
                .map_err(|e| format!("ftruncate coverage: {e}"))?;
            let ptr = map_shared(fd.as_raw_fd(), proto::plan::COVERAGE_SIZE as usize)
                .map_err(|e| format!("map coverage: {e}"))?;
            self.cov_fd = Some(fd);
            self.cov_ptr = ptr;
        }
        Ok(self.cov_fd.as_ref().unwrap().as_raw_fd())
    }

    /// Slice of the worker's persistently mmapped runtime CmpLog ring buffer (`CMPLOG_SIZE` bytes).
    /// Returns `&[]` if the CmpLog memfd has not been created yet.
    pub fn cmplog_bytes(&self) -> &[u8] {
        if self.cmplog_ptr.is_null() {
            &[]
        } else {
            unsafe {
                std::slice::from_raw_parts(self.cmplog_ptr, proto::plan::CMPLOG_SIZE as usize)
            }
        }
    }

    /// Ensure and return the worker's reused runtime CmpLog memfd (`RawFd`).
    pub fn cmplog_fd(&mut self) -> Res<RawFd> {
        if self.cmplog_fd.is_none() {
            let fd = make_memfd("patina-cmplog")?;
            cvt_i(unsafe { libc::ftruncate(fd.as_raw_fd(), proto::plan::CMPLOG_SIZE as i64) })
                .map_err(|e| format!("ftruncate cmplog: {e}"))?;
            let ptr = map_shared(fd.as_raw_fd(), proto::plan::CMPLOG_SIZE as usize)
                .map_err(|e| format!("map cmplog: {e}"))?;
            self.cmplog_fd = Some(fd);
            self.cmplog_ptr = ptr;
        }
        Ok(self.cmplog_fd.as_ref().unwrap().as_raw_fd())
    }

    /// Ensure and return the worker's reused `FD_SHM` memfd (`RawFd`).
    pub fn shm_fd(&mut self) -> Res<RawFd> {
        if self.shm_fd.is_none() {
            self.shm_fd = Some(make_memfd("patina-shm")?);
        }
        Ok(self.shm_fd.as_ref().unwrap().as_raw_fd())
    }

    fn ensure_ctl(&mut self) -> Res<(RawFd, *mut u8)> {
        if let Some(fd) = &self.ctl_fd {
            reset_sized_memfd(fd.as_raw_fd(), CTL_SIZE, "ctl")?;
            return Ok((fd.as_raw_fd(), self.ctl_ptr));
        }
        let fd = make_memfd("patina-ctl")?;
        cvt_i(unsafe { libc::ftruncate(fd.as_raw_fd(), CTL_SIZE as i64) })
            .map_err(|e| format!("ftruncate ctl: {e}"))?;
        let ptr = map_shared(fd.as_raw_fd(), CTL_SIZE).map_err(|e| format!("map ctl: {e}"))?;
        let raw = fd.as_raw_fd();
        self.ctl_fd = Some(fd);
        self.ctl_ptr = ptr;
        Ok((raw, ptr))
    }

    fn ensure_stdin_empty(&mut self) -> Res<RawFd> {
        if self.stdin_empty_fd.is_none() {
            self.stdin_empty_fd = Some(stdio_memfd("patina-stdin", Some(&[]))?);
        }
        Ok(self.stdin_empty_fd.as_ref().unwrap().as_raw_fd())
    }

    fn prepare_restore(&mut self, encoded_tree: &[u8]) -> Res<RawFd> {
        if self.restore_fd.is_none() {
            self.restore_fd = Some(make_memfd("patina-restore")?);
        }
        let fd = self.restore_fd.as_ref().unwrap().as_raw_fd();
        reset_memfd_empty(fd, "restore")?;
        write_fd(fd, encoded_tree).map_err(|e| format!("write restore: {e}"))?;
        Ok(fd)
    }

    fn prepare_ephemeral_log(&mut self) -> Res<RawFd> {
        self.last_log_len = 0;
        let init = LOG_INIT as usize;
        if let Some(fd) = &self.log_fd {
            let raw = fd.as_raw_fd();
            if self.log_dirty || self.log_file_cap > LOG_INIT || self.log_map_cap != init {
                if !self.log_ptr.is_null() {
                    unsafe { libc::munmap(self.log_ptr.cast(), self.log_map_cap) };
                    self.log_ptr = std::ptr::null_mut();
                    self.log_map_cap = 0;
                }
                cvt_i(unsafe { libc::ftruncate(raw, 0) })
                    .map_err(|e| format!("ftruncate boundary.log 0: {e}"))?;
                cvt_i(unsafe { libc::ftruncate(raw, LOG_INIT as i64) })
                    .map_err(|e| format!("ftruncate boundary.log: {e}"))?;
                self.log_ptr =
                    map_shared(raw, init).map_err(|e| format!("map boundary.log: {e}"))?;
                self.log_map_cap = init;
                self.log_file_cap = LOG_INIT;
                self.log_dirty = false;
            } else if !self.log_ptr.is_null() {
                unsafe { std::ptr::write_bytes(self.log_ptr, 0, init) };
            }
            return Ok(raw);
        }
        let fd = make_memfd("patina-log")?;
        let raw = fd.as_raw_fd();
        cvt_i(unsafe { libc::ftruncate(raw, LOG_INIT as i64) })
            .map_err(|e| format!("ftruncate boundary.log: {e}"))?;
        let ptr = map_shared(raw, init).map_err(|e| format!("map boundary.log: {e}"))?;
        self.log_fd = Some(fd);
        self.log_ptr = ptr;
        self.log_map_cap = init;
        self.log_file_cap = LOG_INIT;
        self.log_dirty = false;
        Ok(raw)
    }

    fn finalize_ephemeral_log(&mut self, log_len: usize, log_cap: u64, dirty: bool) -> Res<()> {
        self.log_dirty = dirty;
        self.log_file_cap = self.log_file_cap.max(log_cap).max(log_len as u64);
        if log_len > self.log_map_cap {
            if let Some(fd) = &self.log_fd {
                let raw = fd.as_raw_fd();
                if !self.log_ptr.is_null() {
                    unsafe { libc::munmap(self.log_ptr.cast(), self.log_map_cap) };
                    self.log_ptr = std::ptr::null_mut();
                    self.log_map_cap = 0;
                }
                let map_len = page_round_up(log_len);
                self.log_ptr =
                    map_shared(raw, map_len).map_err(|e| format!("remap boundary.log: {e}"))?;
                self.log_map_cap = map_len;
            }
        }
        self.last_log_len = log_len;
        Ok(())
    }

    fn prepare_ephemeral_aux(&mut self) -> Res<(RawFd, RawFd, RawFd, RawFd, RawFd)> {
        if self.opmeta_fd.is_none() {
            self.opmeta_fd = Some(make_memfd("patina-opmeta")?);
        }
        if self.opdata_fd.is_none() {
            self.opdata_fd = Some(make_memfd("patina-opdata")?);
        }
        if self.sandbox_log_fd.is_none() {
            self.sandbox_log_fd = Some(make_memfd("patina-sandbox-log")?);
        }
        if self.stdout_fd.is_none() {
            self.stdout_fd = Some(stdio_memfd("patina-stdout", None)?);
        }
        if self.stderr_fd.is_none() {
            self.stderr_fd = Some(stdio_memfd("patina-stderr", None)?);
        }
        let opmeta = self.opmeta_fd.as_ref().unwrap().as_raw_fd();
        let opdata = self.opdata_fd.as_ref().unwrap().as_raw_fd();
        let sblog = self.sandbox_log_fd.as_ref().unwrap().as_raw_fd();
        let stdout = self.stdout_fd.as_ref().unwrap().as_raw_fd();
        let stderr = self.stderr_fd.as_ref().unwrap().as_raw_fd();
        reset_memfd_empty(opmeta, "oplog.meta")?;
        reset_memfd_empty(opdata, "oplog.data")?;
        reset_memfd_empty(sblog, "sandbox.log")?;
        reset_memfd_empty(stdout, "stdout")?;
        reset_memfd_empty(stderr, "stderr")?;
        Ok((opmeta, opdata, sblog, stdout, stderr))
    }
}

impl Drop for BatchWorker {
    fn drop(&mut self) {
        // Stop broker first while `ctl_ptr` is still mapped.
        self.broker.take();
        self.sandbox.take();
        if !self.ctl_ptr.is_null() {
            unsafe { libc::munmap(self.ctl_ptr.cast(), CTL_SIZE) };
            self.ctl_ptr = std::ptr::null_mut();
        }
        if !self.log_ptr.is_null() {
            unsafe { libc::munmap(self.log_ptr.cast(), self.log_map_cap) };
            self.log_ptr = std::ptr::null_mut();
        }
        if !self.cov_ptr.is_null() {
            unsafe { libc::munmap(self.cov_ptr.cast(), proto::plan::COVERAGE_SIZE as usize) };
            self.cov_ptr = std::ptr::null_mut();
        }
        if !self.cmplog_ptr.is_null() {
            unsafe { libc::munmap(self.cmplog_ptr.cast(), proto::plan::CMPLOG_SIZE as usize) };
            self.cmplog_ptr = std::ptr::null_mut();
        }
    }
}

/// Run one boot using a persistent `BatchWorker`.
/// - `bdir: Some(dir)`: disk mode (writes run artifacts including `live.tree` to `dir`), while
///   still reusing `SandboxWorker`, persistent plan `Broker`, `ctl` memfd, and
///   carried `ScanTab`.
/// - `bdir: None`: ephemeral memfd mode (zero disk files/dirs; uses worker-reused memfds and
///   skips `/work` start/end walks; `bw.boundary_log()` holds the boot's boundary log afterwards).
///   When `o.cfg.coverage` is true and `start.coverage` is `None`, zeroes (on `start.k == 0`) and
///   attaches the worker's persistently mmapped coverage memfd (readable via `bw.coverage_bytes()`).
///   When `start.shm < 0`, truncates (on `start.k == 0`) and attaches the worker's reused shm memfd.
pub fn run_boot_with_batch_worker(
    o: &Opts,
    bdir: Option<&Path>,
    cpu: usize,
    no_personality: bool,
    start: &Start,
    bw: &mut BatchWorker,
) -> Res<BootEnd> {
    run_boot_inner(o, bdir, cpu, no_personality, start, Some(bw), None)
}

/// Run one boot into `bdir` (created), optionally reusing a persistent `SandboxWorker` for
/// single-machine first boots (`patina batch`).
pub fn run_boot_with_worker(
    o: &Opts,
    bdir: &Path,
    cpu: usize,
    no_personality: bool,
    start: &Start,
    worker: Option<&mut Option<sandbox::SandboxWorker>>,
) -> Res<BootEnd> {
    run_boot_inner(o, Some(bdir), cpu, no_personality, start, None, worker)
}

fn run_boot_inner(
    o: &Opts,
    bdir: Option<&Path>,
    cpu: usize,
    no_personality: bool,
    start: &Start,
    mut bw: Option<&mut BatchWorker>,
    legacy_worker: Option<&mut Option<sandbox::SandboxWorker>>,
) -> Res<BootEnd> {
    let t_launch = mono_ns();
    let c = &o.cfg;
    let ephemeral = bdir.is_none();
    if ephemeral {
        if bw.is_none() {
            return Err("ephemeral boot requires a BatchWorker".into());
        }
        if !c.machines.is_empty() || c.observe || c.profile_cpu_interval > 0 || c.debug_at.is_some()
        {
            return Err(
                "ephemeral boot does not support machines/observe/profile-cpu/debug".into(),
            );
        }
    }

    // Owned per-boot files/memfds when running in disk mode or without a `BatchWorker`.
    let bdir_buf = bdir.map(Path::to_path_buf);
    let mut disk_log: Option<File> = None;
    let mut disk_opmeta: Option<File> = None;
    let mut disk_opdata: Option<File> = None;
    let mut disk_sandbox_log: Option<File> = None;
    let mut disk_export: Option<File> = None;
    let mut owned_stdin: Option<OwnedFd> = None;
    let mut owned_stdout: Option<OwnedFd> = None;
    let mut owned_stderr: Option<OwnedFd> = None;

    let effective_log_policy = if bdir_buf.is_none() || c.observe {
        LogPolicy::Disk
    } else {
        bw.as_deref().map_or(LogPolicy::Disk, |w| w.log_policy)
    };
    let (log_fd, opmeta_fd, opdata_fd, sandbox_log_fd, export_fd, stdin_fd, stdout_fd, stderr_fd) =
        if let Some(dir) = &bdir_buf {
            fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            let create = |name: &str| -> Res<File> {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(dir.join(name))
                    .map_err(|e| format!("create {name}: {e}"))
            };
            let log_raw = if effective_log_policy != LogPolicy::Disk {
                bw.as_deref_mut().unwrap().prepare_ephemeral_log()?
            } else {
                if let Some(w) = bw.as_deref_mut() {
                    w.last_log_len = 0;
                }
                let log = create("boundary.log")?;
                // Blocks allocated eagerly (`LOG_INIT` first, growing geometrically in `rt::log::grow` and
                // `sup::ensure_log` up to `LOG_STEP`): a full filesystem fails here or at an extension,
                // never as a store through the mapping.
                let r = unsafe { libc::fallocate(log.as_raw_fd(), 0, 0, LOG_INIT as i64) };
                if r != 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::EOPNOTSUPP)
                {
                    return Err(format!("boundary.log: {}", std::io::Error::last_os_error()));
                }
                log.set_len(LOG_INIT)
                    .map_err(|e| format!("boundary.log: {e}"))?;
                let raw = log.as_raw_fd();
                disk_log = Some(log);
                raw
            };
            let opmeta = create("oplog.meta")?;
            let opdata = create("oplog.data")?;
            let stdin_fd = match &c.stdin {
                Some(p) => {
                    let data = fs::read(p).map_err(|e| format!("--stdin {}: {e}", p.display()))?;
                    let f = stdio_memfd("patina-stdin", Some(&data))?;
                    let raw = f.as_raw_fd();
                    owned_stdin = Some(f);
                    raw
                }
                None => {
                    if let Some(w) = bw.as_deref_mut() {
                        w.ensure_stdin_empty()?
                    } else {
                        let f = stdio_memfd("patina-stdin", Some(&[]))?;
                        let raw = f.as_raw_fd();
                        owned_stdin = Some(f);
                        raw
                    }
                }
            };
            let stdout_mem = stdio_memfd("patina-stdout", None)?;
            let stderr_mem = stdio_memfd("patina-stderr", None)?;
            let sandbox_log = create("sandbox.log")?;
            let export = create("live.tree")?;

            let fds = (
                log_raw,
                opmeta.as_raw_fd(),
                opdata.as_raw_fd(),
                sandbox_log.as_raw_fd(),
                Some(export.as_raw_fd()),
                stdin_fd,
                stdout_mem.as_raw_fd(),
                stderr_mem.as_raw_fd(),
            );
            disk_opmeta = Some(opmeta);
            disk_opdata = Some(opdata);
            disk_sandbox_log = Some(sandbox_log);
            disk_export = Some(export);
            owned_stdout = Some(stdout_mem);
            owned_stderr = Some(stderr_mem);
            fds
        } else {
            // Ephemeral memfd mode: zero disk files, zero `FD_EXPORT` (skips `/work` walks).
            let w = bw.as_deref_mut().unwrap();
            let log_fd = w.prepare_ephemeral_log()?;
            let (opmeta_fd, opdata_fd, sandbox_log_fd, stdout_fd, stderr_fd) =
                w.prepare_ephemeral_aux()?;
            let stdin_fd = match &c.stdin {
                Some(p) => {
                    let data = fs::read(p).map_err(|e| format!("--stdin {}: {e}", p.display()))?;
                    let f = stdio_memfd("patina-stdin", Some(&data))?;
                    let raw = f.as_raw_fd();
                    owned_stdin = Some(f);
                    raw
                }
                None => w.ensure_stdin_empty()?,
            };
            (
                log_fd,
                opmeta_fd,
                opdata_fd,
                sandbox_log_fd,
                None,
                stdin_fd,
                stdout_fd,
                stderr_fd,
            )
        };

    let shm_fd = if start.shm >= 0 {
        start.shm
    } else if let Some(w) = bw.as_deref_mut() {
        let fd = w.shm_fd()?;
        if start.k == 0 {
            reset_memfd_empty(fd, "shm")?;
        }
        fd
    } else {
        return Err("missing FD_SHM".into());
    };

    let effective_cov: Option<RawFd> = if start.coverage.is_some() {
        start.coverage
    } else if c.coverage {
        if let Some(w) = bw.as_deref_mut() {
            let fd = w.coverage_fd()?;
            if start.k == 0 {
                // `ptr::write_bytes` (`memset` / arm64 `DC ZVA`) zeros 1 MiB in ~15 µs vs
                // ~220–750 µs for `fallocate(PUNCH_HOLE)` (due to subsequent minor page faults).
                unsafe {
                    std::ptr::write_bytes(w.cov_ptr, 0, proto::plan::COVERAGE_SIZE as usize);
                }
            }
            Some(fd)
        } else {
            None
        }
    } else {
        None
    };

    let cmplog_active = c.cmplog;
    let mut owned_cmplog_fd: Option<OwnedFd> = None;
    let effective_cmplog: Option<RawFd> = if cmplog_active {
        if let Some(w) = bw.as_deref_mut() {
            let fd = w.cmplog_fd()?;
            if start.k == 0 {
                // Zero only the 64-byte header (`traps` + `count` + reserved); entries are only
                // read up to `count`.
                unsafe {
                    std::ptr::write_bytes(w.cmplog_ptr, 0, proto::plan::CMPLOG_HEADER_BYTES);
                }
            }
            Some(fd)
        } else {
            let fd = make_memfd("patina-cmplog")?;
            cvt_i(unsafe { libc::ftruncate(fd.as_raw_fd(), proto::plan::CMPLOG_SIZE as i64) })
                .map_err(|e| format!("ftruncate cmplog: {e}"))?;
            let raw = fd.as_raw_fd();
            owned_cmplog_fd = Some(fd);
            Some(raw)
        }
    } else {
        None
    };

    // Control region: reused per `BatchWorker`, or fresh per boot otherwise.
    let mut owned_ctl_fd: Option<OwnedFd> = None;
    let (ctl_fd, ctl_ptr, ctl_owned) = if let Some(w) = bw.as_deref_mut() {
        let (fd, ptr) = w.ensure_ctl()?;
        (fd, ptr, false)
    } else {
        let fd = make_memfd("patina-ctl")?;
        cvt_i(unsafe { libc::ftruncate(fd.as_raw_fd(), CTL_SIZE as i64) })
            .map_err(|e| format!("ftruncate ctl: {e}"))?;
        let ptr = map_shared(fd.as_raw_fd(), CTL_SIZE).map_err(|e| format!("map ctl: {e}"))?;
        let raw = fd.as_raw_fd();
        owned_ctl_fd = Some(fd);
        (raw, ptr, true)
    };
    struct CtlUnmap {
        ptr: *mut u8,
        owned: bool,
    }
    impl Drop for CtlUnmap {
        fn drop(&mut self) {
            if self.owned && !self.ptr.is_null() {
                unsafe { libc::munmap(self.ptr.cast(), CTL_SIZE) };
            }
        }
    }
    let _ctl_unmap = CtlUnmap {
        ptr: ctl_ptr,
        owned: ctl_owned,
    };

    let mut cfg = Config::default_with_seed(c.seed ^ replay_perturb());
    cfg.preempt_permille = c.preempt_permille;
    cfg.vtime_limit_ns = c.time_limit * 1_000_000_000;
    cfg.stall_ms = c.stall_ms;
    cfg.tmpfs_bytes = c.tmpfs_bytes;
    cfg.cpu_count = c.cpus;
    cfg.spin_charge_ns = cfg.trap_charge_ns;
    cfg.compute_gap = o.plan.compute_gap;
    cfg.compute_budget = o.plan.compute_budget as u64;
    cfg.compute_walk = o.plan.compute_walk;
    cfg.compute_walk_forced = c.compute_walk.is_some() as u64;
    cfg.compute_charge_ns = proto::compute::CHARGE_NS;
    cfg.log_limit = (c.log_limit << 20).saturating_sub(start.log_used);
    // Lean log (`--lean-log`): only active on ephemeral (`out: null`) runs so persisted disk runs and
    // replay reruns of failing seeds always keep full logs (`log_paths = 1`, `lean_log = 0`).
    let lean_log = c.lean_log && bdir.is_none();
    cfg.lean_log = u64::from(lean_log);
    // Every call's path and argument strings are in the log, for checkers and `explain`,
    // unless `--lean-log` is active on an ephemeral run.
    cfg.log_paths = u64::from(!lean_log);
    cfg.observe = c.observe as u64;
    cfg.debug = c.debug_at.unwrap_or(0);
    cfg.profile_cpu_interval = c.profile_cpu_interval;
    cfg.coverage = u64::from(c.coverage) | (u64::from(cmplog_active) << 1);
    if c.pause_points {
        cfg.sched |= proto::ctl::SCHED_PAUSE_POINTS;
    }
    if c.emulate_rndr {
        cfg.insn |= proto::ctl::INSN_EMULATE_RNDR;
    }
    if c.preempt.points() {
        cfg.sched |= proto::ctl::SCHED_POINTS;
    }
    // Where the host cannot make spin probes work they are off (`host::spin_probes`).
    if c.spin_probes {
        cfg.sched |= if cached_spin_ok() {
            proto::ctl::SCHED_SPIN_PROBE
        } else {
            proto::ctl::SCHED_SPIN_HOST_OFF
        };
    }
    cfg.work[..c.disk_path().len()].copy_from_slice(c.disk_path().as_bytes());
    if !c.machines.is_empty() {
        cfg.machines = c.machines.len() as u64 + 1;
    }
    if effective_log_policy == LogPolicy::Discard {
        cfg.log_discard = 1;
    }
    unsafe { Ctl::init(ctl_ptr as *mut Ctl, cfg) };
    // Seed carried ScanTab entries into the fresh control region (touching only the
    // active prefix so untouched pages are never faulted in).
    let scan_flags = (cfg.insn, cfg.sched & proto::ctl::SCHED_PAUSE_POINTS);
    let use_scan_cache = scan_cache_enabled();
    if use_scan_cache {
        if let Some(w) = bw.as_deref_mut() {
            if w.scan_cache_flags != Some(scan_flags) {
                w.scan_cache = alloc_empty_scan_tab();
                w.scan_cache_flags = Some(scan_flags);
            }
            if !w.scan_cache.is_empty() {
                unsafe { Ctl::seed_scan_tab(ctl_ptr, &w.scan_cache) };
            }
        }
    }
    if !c.machines.is_empty() {
        let t = unsafe { proto::machine::MachineTab::at(ctl_ptr) };
        t.set(
            std::iter::once(proto::machine::MAIN)
                .chain(c.machines.iter().map(|n| n.name.as_bytes())),
        );
        // Each machine's restart policy, boots and ok-exit statuses, and the run's kill and
        // down-time settings (`sup::machines`); main's pauses and clock skew.
        let p = &o.plan;
        t.conf[0] = proto::machine::MachineConf {
            pause_gap_min_ns: p.machine_pause[0][0],
            pause_gap_max_ns: p.machine_pause[0][1],
            pause_min_ns: p.machine_pause[0][2],
            pause_max_ns: p.machine_pause[0][3],
            skew_min_ns: p.machine_skew[0].0,
            skew_max_ns: p.machine_skew[0].1,
            ..Default::default()
        };
        for (i, n) in c.machines.iter().enumerate() {
            let k = i + 1;
            let w = n.disk_path().as_bytes();
            t.work[k][..w.len()].copy_from_slice(w);
            let mut ok_exit = [0u64; 4];
            for s in n.ok_exit.as_deref().unwrap_or(&[0]) {
                ok_exit[(*s / 64) as usize] |= 1 << (s % 64);
            }
            t.conf[k] = proto::machine::MachineConf {
                restart: match n.restart.as_deref() {
                    Some("always") => proto::machine::RESTART_ALWAYS,
                    Some("never") => proto::machine::RESTART_NEVER,
                    _ => proto::machine::RESTART_CRASH,
                },
                max_boots: n
                    .max_boots
                    .unwrap_or(p.max_boots)
                    .min(proto::machine::BOOTS_MAX as u64),
                crash: if (p.machine_crash >> k) & 1 != 0 {
                    p.machine_crash_kind
                } else {
                    0
                },
                ok_exit,
                pause_gap_min_ns: p.machine_pause[k][0],
                pause_gap_max_ns: p.machine_pause[k][1],
                pause_min_ns: p.machine_pause[k][2],
                pause_max_ns: p.machine_pause[k][3],
                skew_min_ns: p.machine_skew[k].0,
                skew_max_ns: p.machine_skew[k].1,
            };
        }
        t.fs_model = (o.fs_model == crate::durability::materialise::Model::PosixStrict) as u64;
        (t.crash_gap_min_ns, t.crash_gap_max_ns) = p.crash_gap_ns;
        (t.down_min_ns, t.down_max_ns) = p.down_ns;
        for (f, cfg) in t.faults.iter_mut().zip(p.machine_faults).skip(1) {
            unsafe { std::ptr::write_volatile(std::ptr::addr_of_mut!(f.cfg), cfg) };
        }
        for (d, cfg) in t.sdk.iter_mut().zip(p.machine_sdk).skip(1) {
            *d = proto::sdk::SdkCfg {
                boot: start.k,
                ..cfg
            };
        }
    }
    let ctl = unsafe { Ctl::at(ctl_ptr) };
    ctl.log_cap.store(LOG_INIT, Relaxed);
    if start.k > 0 {
        ctl.seq.store(start.seq0, Relaxed);
        ctl.vclock_ns.store(start.vclock0, Relaxed);
    }
    unsafe {
        std::ptr::write_volatile(
            std::ptr::addr_of!(ctl.faults.cfg) as *mut proto::faults::FaultCfg,
            start.faults,
        )
    };
    // Network fault configuration, read by the supervisor's wire.
    unsafe { proto::wire::WireTab::at(ctl_ptr).cfg = o.plan.net };
    // SDK fault points (`proto::sdk`), read by the runtime.
    unsafe {
        proto::sdk::SdkTab::at(ctl_ptr).cfg = proto::sdk::SdkCfg {
            boot: start.k,
            ..o.plan.sdk
        }
    };

    // Outcome pipe.
    let mut p = [0i32; 2];
    cvt_i(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) })
        .map_err(|e| format!("pipe: {e}"))?;
    let (outcome_r, outcome_w) = unsafe { (File::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) };
    let t_files_ready = crate::profile::stamp();

    // The supervisor runs directly in PID 1 after sandbox setup (no second exec of patina).
    let work = c.disk_path();
    let personality = !no_personality;
    let perturb = PERTURB.load(Relaxed);
    // SandboxWorker reuse is enabled with `--coverage` (`FD_COVERAGE`) and crash-restart
    // boots `start.k > 0` (`FD_RESTORE` carrying the encoded `Tree` archive via `SCM_RIGHTS`).
    // Set `PATINA_NO_SANDBOX_REUSE=1` to force cold sandbox spawn for parity tests.
    let has_worker_slot = bw.is_some() || legacy_worker.is_some();
    // A worker started without `--disk` has no `/.patina/in` bind mount, whereas cold
    // crash-restart (`start.k > 0`) adds `/.patina/in` before `/work`, shifting `/work`'s mount
    // table index (and thus virtual `st_dev`). Require `start.k == 0 || c.disk.is_some()` so
    // reused-worker boots match cold `patina replay` bit-for-bit on every `stat`/`fstat`.
    let reuse_eligible = has_worker_slot
        && (start.k == 0 || c.disk.is_some())
        && c.machines.is_empty()
        && !no_personality
        && !perturb
        && c.debug_at.is_none()
        && c.profile_cpu_interval == 0
        && std::env::var_os("PATINA_NO_SANDBOX_REUSE").is_none();

    let mut owned_restore_fd: Option<OwnedFd> = None;
    let restore_fd: Option<RawFd> = if reuse_eligible && start.k > 0 {
        let tree = match start.root {
            Some(dir) => crate::durability::tree::Tree::from_dir(dir)
                .map_err(|e| format!("reading {}: {e}", dir.display()))?,
            None => crate::durability::tree::Tree::default(),
        };
        let encoded = tree.encode();
        if let Some(w) = bw.as_deref_mut() {
            Some(w.prepare_restore(&encoded)?)
        } else {
            let f = sandbox::data_fd(&encoded)?;
            let raw = f.as_raw_fd();
            owned_restore_fd = Some(f);
            Some(raw)
        }
    } else {
        None
    };

    // Split `bw` into independent borrows of `sandbox`, `broker`, and `last_used_zygote` when
    // present so we can hold them simultaneously across dispatch and execution.
    let (worker_slot, broker_slot, used_zygote_slot) = match bw.as_deref_mut() {
        Some(w) => (
            Some(&mut w.sandbox),
            Some(&mut w.broker),
            Some(&mut w.last_used_zygote),
        ),
        None => (legacy_worker, None, None),
    };

    // Reuse an already-started worker's `copies` list without rebuilding `Layout` (avoids cloning
    // `/etc/ld.so.cache` and `/etc/alternatives` and re-opening `rt_file` on every hot batch job).
    // When starting a worker lazily on `k > 0`, build its static layout from `c.disk` (not
    // `start.root`) so its `/.patina/in` bind mount matches `k == 0` for future jobs while `k > 0`
    // restores via `FD_RESTORE`.
    let mut cached_layout: Option<Layout> = None;
    let copies_ref: &[String] = if reuse_eligible {
        if let Some(Some(w)) = worker_slot.as_deref() {
            w.copies()
        } else {
            cached_layout = Some(layout(o, c.disk.as_deref())?);
            &cached_layout.as_ref().unwrap().copies
        }
    } else {
        cached_layout = Some(layout(o, start.root)?);
        &cached_layout.as_ref().unwrap().copies
    };

    let mut sup_args: Vec<String> = vec![];
    for cp in copies_ref {
        sup_args.extend(["--copy".into(), cp.clone()]);
    }
    sup_args.extend(["--exe".into(), o.program.guest.clone()]);
    for e in c.env.iter().chain(&c.main_env) {
        sup_args.extend(["--env".into(), e.clone()]);
    }
    // The `ready` probes, at the first boot only (`sup::ready`): each machine's number, then
    // its probe's words.
    if start.k == 0 {
        let probes = std::iter::once(&c.ready).chain(c.machines.iter().map(|m| &m.ready));
        for (k, w) in probes.enumerate().filter(|(_, w)| !w.is_empty()) {
            sup_args.extend(["--ready".into(), k.to_string()]);
            for x in w {
                sup_args.extend(["--ready-arg".into(), x.clone()]);
            }
        }
    }
    if !c.machines.is_empty() {
        sup_args.push("--machines".into());
    }
    sup_args.extend(["--env".into(), "PATINA_MACHINE=main".into()]);
    sup_args.extend(["--env".into(), format!("PATINA_BOOT={}", start.k + 1)]);
    sup_args.push("--".into());
    // argv[0]: a copied program is named by where it runs from.
    sup_args.push(if o.program.copied {
        o.program.guest.clone()
    } else {
        c.cmd[0].clone()
    });
    sup_args.extend(c.cmd[1..].iter().cloned());
    // As root, the user namespace is joined from a descriptor at FD_USERNS.
    let userns = userns()?;

    // Reuse the worker's persistent plan broker when available; otherwise allocate a
    // one-shot socketpair + `Broker` per boot.
    let mut persistent_guard: Option<BrokerGuard<'_>> = None;
    let mut oneshot_plan_sandbox: Option<OwnedFd> = None;
    let mut oneshot_plan_ours: Option<OwnedFd> = None;
    let plan_sandbox_fd: Option<RawFd> = match (&start.planner, broker_slot) {
        (Some(p), Some(bslot)) => {
            if bslot.as_ref().is_none_or(|b| b.cpu != cpu) {
                *bslot = Some(PersistentBroker::start(cpu)?);
            }
            let b = bslot.as_ref().unwrap();
            let fd = b.sandbox_fd();
            b.begin(
                p.clone(),
                &ctl.compute.planning as *const std::sync::atomic::AtomicU64,
            );
            persistent_guard = Some(BrokerGuard::new(bslot));
            Some(fd)
        }
        (Some(_), None) => {
            let (a, b) = crate::launcher::plans::pair()?;
            let fd = a.as_raw_fd();
            oneshot_plan_sandbox = Some(a);
            oneshot_plan_ours = Some(b);
            Some(fd)
        }
        (None, _) => None,
    };
    let t_spec_ready = crate::profile::stamp();

    let mut machine_stdio = vec![];
    let mut verdict_text = String::new();
    let mut outcome_r = outcome_r;

    let zygote_meta = if reuse_eligible
        && zygote_enabled()
        && !o.program.copied
        && !c.observe
        && c.ready.is_empty()
    {
        parse_sha256_hex(&o.program.sha256).map(|exe_sha| {
            let static_cfg = proto::zygote::ZygoteStaticCfg::from_config(
                &cfg,
                coverage_filter_hash(c.coverage_filter.as_deref()),
                exe_sha,
            );
            let mut guest_env: Vec<String> =
                crate::sup::BASE_ENV.iter().map(|s| s.to_string()).collect();
            let set_env = |env: &mut Vec<String>, kv: &str| {
                let k = kv.split('=').next().unwrap_or("");
                env.retain(|e| e.split('=').next() != Some(k));
                env.push(kv.to_string());
            };
            for kv in c.env.iter().chain(&c.main_env) {
                set_env(&mut guest_env, kv);
            }
            set_env(&mut guest_env, "PATINA_MACHINE=main");
            set_env(&mut guest_env, &format!("PATINA_BOOT={}", start.k + 1));
            let mut guest_argv = Vec::with_capacity(c.cmd.len());
            guest_argv.push(c.cmd[0].clone());
            guest_argv.extend(c.cmd[1..].iter().cloned());
            sandbox::ZygoteJobMeta {
                exe: o.program.guest.clone(),
                sched_bits: static_cfg.sched_bits,
                insn_bits: static_cfg.insn_bits,
                coverage: static_cfg.coverage,
                filter_hash: static_cfg.filter_hash,
                exe_sha: static_cfg.exe_sha,
                guest_argv,
                guest_env,
            }
        })
    } else {
        None
    };

    let reuse_req = if reuse_eligible {
        let req = sandbox::JobReq {
            sup_args: sup_args.clone(),
            chdir: work.into(),
            main_disk_bytes: c.main_disk_bytes()?,
            has_export: export_fd.is_some(),
            has_plan: plan_sandbox_fd.is_some(),
            has_coverage: effective_cov.is_some(),
            has_restore: restore_fd.is_some(),
            has_cmplog: effective_cmplog.is_some(),
            zygote: zygote_meta,
        };
        let bytes = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
        (bytes.len() <= sandbox::WORKER_REQ_MAX).then_some(bytes)
    } else {
        None
    };

    let (t_spawn, t_verdict, t_waited, sandbox_status, timed_out, worker_dirty) =
        if let (Some(slot), Some(req_bytes)) = (worker_slot, reuse_req) {
            let mut job_fds = Vec::with_capacity(15);
            job_fds.extend_from_slice(&[
                ctl_fd,
                log_fd,
                opmeta_fd,
                opdata_fd,
                outcome_w.as_raw_fd(),
                stdin_fd,
                stdout_fd,
                stderr_fd,
                shm_fd,
                sandbox_log_fd,
            ]);
            if let Some(fd) = export_fd {
                job_fds.push(fd);
            }
            if let Some(fd) = plan_sandbox_fd {
                job_fds.push(fd);
            }
            if let Some(fd) = effective_cov {
                job_fds.push(fd);
            }
            if let Some(fd) = restore_fd {
                job_fds.push(fd);
            }
            if let Some(fd) = effective_cmplog {
                job_fds.push(fd);
            }

            let t_spawn = mono_ns();
            let mut dispatched = false;
            if let Some(w) = slot.as_ref() {
                if w.dispatch(&req_bytes, &job_fds).is_ok() {
                    dispatched = true;
                } else {
                    *slot = None;
                }
            }
            if !dispatched {
                let lay = match cached_layout.take() {
                    Some(l) => l,
                    None => layout(o, c.disk.as_deref())?,
                };
                let rt_file = rt_file()?;
                let w = sandbox::SandboxWorker::start(
                    &lay.ops,
                    &lay.data,
                    lay.copies,
                    work,
                    rt_file.as_raw_fd(),
                    userns,
                    cpu,
                )?;
                w.dispatch(&req_bytes, &job_fds)?;
                *slot = Some(w);
            }
            drop(outcome_w);
            drop(oneshot_plan_sandbox);
            drop(owned_restore_fd);

            let plan_broker = match (oneshot_plan_ours, &start.planner) {
                (Some(ours), Some(p)) => Some(crate::launcher::plans::Broker::start(
                    ours,
                    p.clone(),
                    cpu,
                    // The control region outlives the broker (`stop` below, before the unmap).
                    &unsafe { Ctl::at(ctl_ptr) }.compute.planning,
                )?),
                _ => None,
            };
            let waited = wait_fd(outcome_r.as_raw_fd(), start.deadline);
            let timed_out = waited != Waited::Ready;
            if timed_out {
                if let Some(w) = slot.as_ref() {
                    w.cancel();
                }
            } else {
                let _ = outcome_r.read_to_string(&mut verdict_text);
            }
            let t_verdict = mono_ns();
            let finish_res = slot
                .as_ref()
                .ok_or_else(|| "sandbox worker missing".to_string())
                .and_then(|w| w.finish());
            let (code, dirty, used_zygote) = match finish_res {
                Ok(v) => v,
                Err(_) => {
                    *slot = None;
                    (1, true, false)
                }
            };
            if used_zygote {
                if let Some(flag) = used_zygote_slot {
                    *flag = true;
                }
            }
            if dirty || waited == Waited::Terminated {
                *slot = None;
            }
            if timed_out || dirty {
                if let Some(g) = persistent_guard.as_mut() {
                    g.mark_dirty();
                }
            }
            drop(persistent_guard);
            if waited == Waited::Terminated {
                if crate::sys::in_process_cancel() {
                    return Err("interrupted".into());
                }
                exit_terminated();
            }
            if timed_out {
                verdict_text = Verdict::new(
                    "timeout",
                    format!(
                        "--timeout: {} s of wall time passed (boot {})",
                        o.cfg.timeout,
                        start.k + 1
                    ),
                )
                .encode();
            }
            if let Some(b) = plan_broker {
                b.stop();
            }
            let t_waited = mono_ns();
            (
                t_spawn,
                t_verdict,
                t_waited,
                format!("exit status: {code}"),
                timed_out,
                dirty,
            )
        } else {
            drop(owned_restore_fd);
            let lay = match cached_layout
                .take()
                .filter(|_| start.k == 0 || !reuse_eligible)
            {
                Some(l) => l,
                None => layout(o, start.root)?,
            };
            let rt_file = rt_file()?;
            let spec = sandbox::Spec {
                ops: lay.ops,
                join_userns: userns.is_some(),
                chdir: work.into(),
                env: vec![],
                argv: vec![],
                exe: None,
                after: sandbox::After::Sup { args: sup_args },
                machines: lay.machines,
            };
            let spec_fd = sandbox::data_fd(&serde_json::to_vec(&spec).map_err(|e| e.to_string())?)?;
            let mut etc_fds = vec![];
            for d in &lay.data {
                etc_fds.push(sandbox::data_fd(d)?);
            }

            // Descriptors to place at fixed numbers in the child.
            let mut place: Vec<(i32, i32)> = vec![
                (ctl_fd, FD_CTL),
                (log_fd, FD_LOG),
                (opmeta_fd, FD_OPLOG_META),
                (opdata_fd, FD_OPLOG_DATA),
                (rt_file.as_raw_fd(), FD_RT),
                (outcome_w.as_raw_fd(), FD_OUTCOME),
                (stdin_fd, FD_STDIN),
                (stdout_fd, FD_STDOUT),
                (stderr_fd, FD_STDERR),
                (shm_fd, FD_SHM),
            ];
            if let Some(fd) = export_fd {
                place.push((fd, FD_EXPORT));
            }
            for (i, f) in etc_fds.iter().enumerate() {
                place.push((f.as_raw_fd(), sandbox::FD_DATA0 + i as i32));
            }
            place.push((spec_fd.as_raw_fd(), sandbox::FD_SPEC));
            if let Some(fd) = userns {
                place.push((fd, sandbox::FD_USERNS));
            }
            // Each machine's stdio: memfds as main's (an empty stdin).
            for (k, n) in c.machines.iter().enumerate() {
                let fds = [
                    stdio_memfd(&format!("patina-{}-stdin", n.name), Some(&[]))?,
                    stdio_memfd(&format!("patina-{}-stdout", n.name), None)?,
                    stdio_memfd(&format!("patina-{}-stderr", n.name), None)?,
                ];
                for (j, f) in fds.iter().enumerate() {
                    place.push((
                        f.as_raw_fd(),
                        sandbox::FD_MACHINE_STDIO0 + 3 * k as i32 + j as i32,
                    ));
                }
                machine_stdio.push(fds);
            }
            if let Some(fd) = plan_sandbox_fd {
                place.push((fd, FD_PLAN));
            }
            let cpu_profile = if c.profile_cpu_interval > 0 {
                let path = bdir_buf.as_ref().unwrap().join("cpu_profile.bin");
                let mut f = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .map_err(|e| format!("create cpu_profile.bin: {e}"))?;
                #[cfg(target_arch = "x86_64")]
                let arch: u32 = 62;
                #[cfg(target_arch = "aarch64")]
                let arch: u32 = 183;
                f.write_all(&proto::guest_profile::encode_header(arch))
                    .map_err(|e| format!("write cpu_profile.bin header: {e}"))?;
                drop(f);
                let af = OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .map_err(|e| format!("open cpu_profile.bin: {e}"))?;
                place.push((af.as_raw_fd(), FD_CPU_PROFILE));
                Some(af)
            } else {
                None
            };
            if let Some(fd) = effective_cov {
                place.push((fd, FD_COVERAGE));
            }
            if let Some(fd) = effective_cmplog {
                place.push((fd, proto::zygote::FD_CMPLOG));
            }

            let mut cmd = sandbox::command(place, move || unsafe {
                if perturb {
                    perturb_child();
                }
                // The whole persona is set, not a flag added to the caller's (setarch -R/-X
                // and friends are inherited). umask, limits, signals and the rest: sup::inherit.
                let pers = if personality {
                    libc::ADDR_NO_RANDOMIZE as libc::c_ulong
                } else {
                    0
                };
                if libc::personality(pers) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(cpu, &mut set);
                if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
            cmd.stdin(Stdio::null())
                .stdout(dup_cloexec_file(sandbox_log_fd, "sandbox.log")?)
                .stderr(dup_cloexec_file(sandbox_log_fd, "sandbox.log")?);
            let t_spawn = mono_ns();
            let mut child = cmd.spawn().map_err(|e| format!("sandbox: {e}"))?;
            drop(outcome_w);
            drop(etc_fds);
            drop(spec_fd);
            drop(oneshot_plan_sandbox);
            drop(cpu_profile);
            let plan_broker = match (oneshot_plan_ours, &start.planner) {
                (Some(ours), Some(p)) => Some(crate::launcher::plans::Broker::start(
                    ours,
                    p.clone(),
                    cpu,
                    // The control region outlives the broker (`stop` below, before the unmap).
                    &unsafe { Ctl::at(ctl_ptr) }.compute.planning,
                )?),
                _ => None,
            };
            // `patina debug`: the stop, the user's debugger, the release (`debug::Watch`).
            let watch = c.debug_at.map(|_| {
                crate::debug::Watch::start(
                    ctl_ptr as usize,
                    child.id() as i32,
                    bdir_buf
                        .as_deref()
                        .and_then(Path::parent)
                        .unwrap_or(Path::new(".")),
                )
            });
            let waited = wait_fd(outcome_r.as_raw_fd(), start.deadline);
            if let Some(w) = watch {
                w.finish(waited == Waited::Ready);
            }
            let timed_out = waited != Waited::Ready;
            if timed_out {
                end_sandbox(&mut child);
            } else {
                let _ = outcome_r.read_to_string(&mut verdict_text);
            }
            let t_verdict = mono_ns();
            let status = child
                .wait()
                .map_err(|e| format!("wait for the sandbox: {e}"))?;
            if timed_out {
                if let Some(g) = persistent_guard.as_mut() {
                    g.mark_dirty();
                }
            }
            drop(persistent_guard);
            if waited == Waited::Terminated {
                // Stopped (a sweep interrupted): the sandbox is gone; no result is written.
                if crate::sys::in_process_cancel() {
                    return Err("interrupted".into());
                }
                exit_terminated();
            }
            if timed_out {
                verdict_text = Verdict::new(
                    "timeout",
                    format!(
                        "--timeout: {} s of wall time passed (boot {})",
                        o.cfg.timeout,
                        start.k + 1
                    ),
                )
                .encode();
            }
            if let Some(b) = plan_broker {
                b.stop();
            }
            let t_waited = mono_ns();
            (
                t_spawn,
                t_verdict,
                t_waited,
                status.to_string(),
                timed_out,
                false,
            )
        };
    let stdio_max = std::env::var("PATINA_TEST_STDIO_MAX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(STDIO_MAX);
    let mut truncated = vec![];
    if let Some(dir) = &bdir_buf {
        let create = |name: &str| -> Res<File> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(dir.join(name))
                .map_err(|e| format!("create {name}: {e}"))
        };
        for (mem, name) in [
            (owned_stdout.as_ref().unwrap(), "stdout"),
            (owned_stderr.as_ref().unwrap(), "stderr"),
        ] {
            if copy_stdio(mem, &create(name)?, stdio_max)
                .map_err(|e| format!("copy {name}: {e}"))?
            {
                truncated.push(name);
            }
        }
        // Each machine's stdio: `machine/NAME/boot-K/` for its boot K (main's is `boot-1/`), each
        // the part of the machine's output from where the boot started to where the next did.
        let tab: Option<&proto::machine::MachineTab> =
            (!c.machines.is_empty()).then(|| &*unsafe { proto::machine::MachineTab::at(ctl_ptr) });
        for (i, (n, fds)) in c.machines.iter().zip(&machine_stdio).enumerate() {
            let k = i + 1;
            let boots = tab.map_or(1, |t| {
                (t.boots[k] as usize).clamp(1, proto::machine::BOOTS_MAX)
            });
            for b in 0..boots {
                let mdir = dir
                    .parent()
                    .unwrap_or(Path::new("."))
                    .join("machine")
                    .join(&n.name)
                    .join(crate::durability::check::boot_dir(b as u64));
                fs::create_dir_all(&mdir).map_err(|e| format!("create {}: {e}", mdir.display()))?;
                let off = |b: usize, j: usize| -> u64 {
                    match tab {
                        Some(t) if b < boots => [t.boot[k][b].out_off, t.boot[k][b].err_off][j],
                        _ if b == 0 => 0,
                        _ => u64::MAX,
                    }
                };
                for (j, (mem, name)) in [(&fds[1], "stdout"), (&fds[2], "stderr")]
                    .into_iter()
                    .enumerate()
                {
                    let f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(mdir.join(name))
                        .map_err(|e| format!("create machine {} {name}: {e}", n.name))?;
                    if copy_stdio_part(mem, &f, off(b, j), off(b + 1, j), stdio_max)
                        .map_err(|e| format!("copy {name}: {e}"))?
                    {
                        truncated.push(name);
                    }
                }
            }
        }
        drop(machine_stdio);
        // Truncate preallocated oplog files back to their written lengths before any reader sees them.
        disk_opmeta
            .as_ref()
            .unwrap()
            .set_len(ctl.oplog_len.load(Relaxed))
            .map_err(|e| format!("truncate oplog.meta: {e}"))?;
        disk_opdata
            .as_ref()
            .unwrap()
            .set_len(ctl.opdata_len.load(Relaxed))
            .map_err(|e| format!("truncate oplog.data: {e}"))?;
        // Each machine's disks: their parts of the shared operation log (`machine/NAME/boot-K/`, K the
        // boot a disk began with).
        if !c.machines.is_empty() {
            let run = dir.parent().unwrap_or(Path::new("."));
            crate::durability::log::split_machines(dir, |k, b| {
                c.machines.get(k.wrapping_sub(1)).map(|n| {
                    run.join("machine")
                        .join(&n.name)
                        .join(crate::durability::check::boot_dir(b))
                })
            })?;
        }
    } else {
        drop(machine_stdio);
        if fd_size(stdout_fd) > stdio_max {
            truncated.push("stdout");
        }
        if fd_size(stderr_fd) > stdio_max {
            truncated.push("stderr");
        }
    }

    let read_stderr = || -> String {
        if let Some(dir) = &bdir_buf {
            fs::read_to_string(dir.join("stderr")).unwrap_or_default()
        } else {
            read_fd_string(stderr_fd, stdio_max.min(64 << 20) as usize)
        }
    };
    let read_sandbox_log = || -> String {
        if let Some(dir) = &bdir_buf {
            fs::read_to_string(dir.join("sandbox.log")).unwrap_or_default()
        } else {
            read_fd_string(sandbox_log_fd, 4 << 20)
        }
    };

    let mut verdict = Verdict::decode(&verdict_text).unwrap_or_else(|| {
        let err = read_stderr() + &read_sandbox_log();
        let last = err
            .lines()
            .rev()
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .to_string();
        Verdict::new(
            "infra",
            format!(
                "no verdict from the supervisor (sandbox {sandbox_status}): {last}{}",
                // The keeper's or PID 1's own refusal: the host's to fix.
                if last.starts_with("patina")
                    && (last.contains("(os error 1)") || last.contains("(os error 13)"))
                {
                    " (`patina doctor` says what this host needs)"
                } else {
                    ""
                }
            ),
        )
    });
    if verdict.class == "failed" {
        let err = read_stderr();
        if let Some(l) = err.lines().find(|l| l.starts_with("INVARIANT ")) {
            verdict.detail = l.to_string();
        }
    }

    if !truncated.is_empty() && !matches!(verdict.class.as_str(), "infra" | "disk-full") {
        // More output than the run directory takes: the comparison would miss the rest.
        verdict = Verdict::new(
            "output-limit",
            format!(
                "guest {} larger than {stdio_max} bytes",
                truncated.join(" and ")
            ),
        );
    }
    let log_len = ctl.log_len.load(Relaxed);
    if let (Some(dir), Some(f)) = (&bdir_buf, disk_log.as_ref()) {
        f.set_len(log_len)
            .map_err(|e| format!("truncate boundary.log: {e}"))?;
        if c.observe {
            crate::log::take_observations(dir)?;
        }
    } else if let Some(w) = bw.as_deref_mut() {
        if effective_log_policy == LogPolicy::Discard {
            w.last_log_len = 0;
        } else {
            let log_cap = ctl.log_cap.load(Relaxed);
            w.finalize_ephemeral_log(log_len as usize, log_cap, timed_out || worker_dirty)?;
        }
    }
    // Capture any newly scanned RO mappings into the worker's carried ScanTab.
    if use_scan_cache && !timed_out && !worker_dirty && verdict.class != "infra" {
        if let Some(w) = bw {
            unsafe { Ctl::capture_scan_tab(ctl_ptr, &mut w.scan_cache) };
        }
    }
    drop(disk_export);
    drop(disk_sandbox_log);
    drop(owned_stdin);
    let t_stdio_done = crate::profile::stamp();
    let mut refused: Vec<String> = ctl
        .denied_nrs()
        .map(|n| proto::table::name(n).to_string())
        .collect();
    let vfs = unsafe { proto::vfs::Vfs::at(ctl_ptr) };
    refused.extend(
        vfs.refused()
            .map(|p| String::from_utf8_lossy(p).into_owned()),
    );
    let missing = vfs
        .missing()
        .map(|(w, p)| (w, String::from_utf8_lossy(p).into_owned()))
        .collect();
    let end = BootEnd {
        verdict,
        digest: ctl.log_hash.load(Relaxed),
        traps: ctl.stats.traps.load(Relaxed),
        switches: ctl.stats.switches.load(Relaxed),
        refused,
        missing,
        seq: ctl.seq.load(Relaxed),
        vclock_ns: ctl.vclock_ns.load(Relaxed),
        io: [
            ctl.io.parks.load(Relaxed),
            ctl.io.reattempts.load(Relaxed),
            ctl.io.spurious.load(Relaxed),
            ctl.io.blocking_done.load(Relaxed),
            ctl.io.blocking_parked.load(Relaxed),
        ],
        insn: crate::result::InsnCounts::read(&ctl.insn),
        net: crate::result::net_read(unsafe { &proto::wire::WireTab::at(ctl_ptr).counters }),
        unix_sockets: ctl.stats.unix_sockets_sent.load(Relaxed),
        tmpfs_full: ctl.stats.tmpfs_full.load(Relaxed),
        passive_sdk_dropped: ctl.stats.passive_sdk_dropped.load(Relaxed),
        shadow_bytes: unsafe { proto::oplog::Dur::at(ctl_ptr).shadows.peak },
        sdk: crate::result::SdkReport::read(unsafe { proto::sdk::SdkTab::at(ctl_ptr) }),
        fault_after_seq: ctl.faults.cfg.fault_after_seq,
        fault_until_seq: ctl.faults.cfg.fault_until_seq,
        settle: [ctl.settle.seq.load(Relaxed), ctl.settle.ns.load(Relaxed)],
        ready_ns: unsafe { proto::machine::MachineTab::at(ctl_ptr) }.ready_ns,
        sched: ctl.sched.read(),
        compute: ctl.compute.read(),
        plans: ctl.compute.plans(),
        compute_images: crate::result::ComputeImages::read(unsafe {
            proto::ctl::ComputeTab::at(ctl_ptr)
        }),
        // Every machine's eligible calls with main's (a run without machines has none).
        eligible: std::array::from_fn(|i| {
            let t = unsafe { proto::machine::MachineTab::at(ctl_ptr) };
            ctl.faults.eligible[i].load(Relaxed)
                + t.faults
                    .iter()
                    .map(|f| f.eligible[i].load(Relaxed))
                    .sum::<u64>()
        }),
        crash_points: ctl.faults.crash_points.load(Relaxed),
        log_bytes: ctl.log_used(),
        machines: (!c.machines.is_empty()).then(|| {
            crate::result::machines_json(unsafe { proto::machine::MachineTab::at(ctl_ptr) })
        }),
        timing: if crate::profile::enabled() {
            let tm = |i: usize| ctl.timing[i].load(Relaxed);
            #[cfg(feature = "profile")]
            let rt = Some(crate::profile::RtProfileSnapshot::read_from_ctl(ctl_ptr));
            #[cfg(not(feature = "profile"))]
            let rt = None;
            Some(crate::profile::BootTiming {
                boot: start.k + 1,
                t_boot_start: t_launch,
                t_files_ready,
                t_spec_ready,
                t_spawn,
                t_sandbox_pid1: tm(TM_SANDBOX_PID1),
                t_sandbox_setup: tm(TM_SANDBOX_SETUP),
                t_sup_start: tm(TM_SUP_START),
                t_copied: tm(TM_COPIED),
                t_first_hello: tm(TM_FIRST_HELLO),
                t_main_exit: tm(TM_MAIN_EXIT),
                t_finish: tm(TM_FINISH),
                t_exported: tm(TM_EXPORTED),
                t_verdict,
                t_waited,
                t_stdio_done,
                t_boot_done: mono_ns(),
                traps: ctl.stats.traps.load(Relaxed),
                switches: ctl.stats.switches.load(Relaxed),
                rt,
            })
        } else {
            None
        },
    };
    if std::env::var_os("PATINA_TEST_TIMING").is_some() {
        // cost measurement start-up breakdown: host CLOCK_MONOTONIC ns, launcher and supervisor marks.
        let tm = |i: usize| ctl.timing[i].load(Relaxed);
        eprintln!(
            "patina-timing boot={} launch={t_launch} spawn={t_spawn} sup_start={} copied={} first_hello={} main_exit={} finish={} exported={} verdict={t_verdict} waited={t_waited} done={}",
            start.k + 1,
            tm(TM_SUP_START),
            tm(TM_COPIED),
            tm(TM_FIRST_HELLO),
            tm(TM_MAIN_EXIT),
            tm(TM_FINISH),
            tm(TM_EXPORTED),
            mono_ns()
        );
    }
    drop(_ctl_unmap);
    drop(owned_ctl_fd);
    drop(owned_cmplog_fd);
    Ok(end)
}

/// Default cap on what the launcher copies from each guest stdio memfd into the run directory.
const STDIO_MAX: u64 = 1 << 30;

/// A memfd for the guest's stdio. `stdin` (its contents): sealed and reopened read-only
/// (reads give the contents then end of file, writes `EBADF`, as for a redirect from a file).
fn stdio_memfd(name: &str, stdin: Option<&[u8]>) -> Res<OwnedFd> {
    let n = CString::new(name).unwrap();
    let flags = libc::MFD_CLOEXEC
        | if stdin.is_some() {
            libc::MFD_ALLOW_SEALING
        } else {
            0
        };
    let fd = cvt_i(unsafe { libc::memfd_create(n.as_ptr(), flags) })
        .map_err(|e| format!("memfd {name}: {e}"))?;
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // The guest's fstat shows its owner: as root, the sandbox's user, as for an ordinary user.
    if let Some((uid, gid)) = root_user() {
        cvt_i(unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) })
            .map_err(|e| format!("chown {name}: {e}"))?;
    }
    let Some(data) = stdin else {
        return Ok(fd);
    };
    write_fd(fd.as_raw_fd(), data).map_err(|e| format!("write {name}: {e}"))?;
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    cvt_i(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) })
        .map_err(|e| format!("seal {name}: {e}"))?;
    let p = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
    let ro = cvt_i(unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) })
        .map_err(|e| format!("reopen {name}: {e}"))?;
    Ok(unsafe { OwnedFd::from_raw_fd(ro) })
}

/// Copy a stdio memfd into `to`, data extents only (a guest that `ftruncate`s its stdout to a
/// huge size leaves a sparse file, not a disk full of zeros), at most `max` bytes. Returns
/// whether it was cut short.
fn copy_stdio(mem: &OwnedFd, to: &File, max: u64) -> std::io::Result<bool> {
    copy_stdio_part(mem, to, 0, u64::MAX, max)
}

/// `copy_stdio` of the bytes `from..until` of `mem` (a machine's boot's part of its output).
fn copy_stdio_part(
    mem: &OwnedFd,
    to: &File,
    from: u64,
    until: u64,
    max: u64,
) -> std::io::Result<bool> {
    let fd = mem.as_raw_fd();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    cvt_i(unsafe { libc::fstat(fd, &mut st) })?;
    let all = (st.st_size as u64).min(until);
    let from = from.min(all);
    let size = all - from;
    if size == 0 {
        return Ok(false);
    }
    let end = from + size.min(max);
    let mut off = from;
    let mut buf = vec![0u8; ((end - from) as usize).min(1 << 20)];
    while off < end {
        let d = unsafe { libc::lseek(fd, off as i64, libc::SEEK_DATA) };
        if d < 0 {
            break; // no data after off: a hole to the end
        }
        let d = d as u64;
        if d >= end {
            break;
        }
        let h = (unsafe { libc::lseek(fd, d as i64, libc::SEEK_HOLE) } as u64).min(end);
        let mut p = d;
        while p < h {
            let n = ((h - p) as usize).min(buf.len());
            let r = unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut _, n, p as i64) };
            if r <= 0 {
                return Err(std::io::Error::last_os_error());
            }
            let w = unsafe {
                libc::pwrite(
                    to.as_raw_fd(),
                    buf.as_ptr() as *const _,
                    r as usize,
                    (p - from) as i64,
                )
            };
            if w != r {
                return Err(std::io::Error::last_os_error());
            }
            p += r as u64;
        }
        off = h;
    }
    to.set_len(end - from)?;
    Ok(size > max)
}

/// Host `CLOCK_MONOTONIC` in ns (the clock the supervisor's `timing` marks use).
pub(crate) fn mono_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Wait until `f` is readable (the supervisor's verdict, or its end) or `deadline` passes.
/// False when the deadline passed.
/// End a sandbox so that its processes are gone when its keeper is reaped: kill its PID 1 (the
/// supervisor, the keeper's child), not the keeper. The kernel ends every process of a PID
/// namespace whose first process exits, and that process's exit completes only once they are all
/// gone; the keeper, its parent, reaps it and exits. Killing the keeper instead leaves the
/// supervisor to its parent-death signal, and the guests dying after `wait` returned.
fn end_sandbox(child: &mut std::process::Child) {
    let pid = child.id();
    for _ in 0..2500 {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        match fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")) {
            Ok(k) if !k.trim().is_empty() => {
                for p in k.split_whitespace().filter_map(|p| p.parse::<i32>().ok()) {
                    unsafe { libc::kill(p, libc::SIGKILL) };
                }
                return;
            }
            // The keeper has not started PID 1 yet: look again.
            Ok(_) => std::thread::sleep(std::time::Duration::from_millis(2)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
}

/// Test hook for replay: `PATINA_TEST_REPLAY_PERTURB=1` changes the seed every draw is keyed
/// on (the recorded one is unchanged), so a replay must report the first differing record.
pub fn replay_perturb() -> u64 {
    if PERTURB_DRAWS.load(Relaxed) {
        1 << 63
    } else {
        0
    }
}

/// Set by `replay` when `PATINA_TEST_REPLAY_PERTURB` is set.
pub static PERTURB_DRAWS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `patina __native [run options] -- CMD ARGS...`: CMD run natively (no runtime, no supervisor)
/// in the sandbox a run with those options gets, after the copies the supervisor would make and
/// with its environment: the twin a check compares a run against. Exits with CMD's status.
pub fn native_main(args: &[String]) -> Res<std::process::ExitCode> {
    let a = crate::cli::parse(crate::cli::Cmd::Run, args)?;
    let o = crate::config::resolve(&a)?.opts()?;
    let c = &o.cfg;
    if !c.machines.is_empty() {
        return Err("a native twin of a run with machines: not available yet".into());
    }
    let lay = layout(&o, c.disk.as_deref())?;
    let mut env: Vec<String> = crate::sup::BASE_ENV.iter().map(|s| s.to_string()).collect();
    for kv in c.env.iter().chain(&c.main_env) {
        let k = kv.split('=').next().unwrap_or("");
        env.retain(|e| e.split('=').next() != Some(k));
        env.push(kv.clone());
    }
    let mut argv = vec![if o.program.copied {
        o.program.guest.clone()
    } else {
        c.cmd[0].clone()
    }];
    argv.extend(c.cmd[1..].iter().cloned());
    let copies = lay
        .copies
        .iter()
        .filter_map(|cp| cp.split_once(':'))
        .map(|(h, d)| (h.to_string(), d.to_string()))
        .collect();
    let spec = sandbox::Spec {
        ops: lay.ops,
        join_userns: false,
        chdir: c.disk_path().into(),
        env,
        argv,
        exe: Some(o.program.guest.clone()),
        machines: None,
        after: sandbox::After::Native {
            copies,
            work: Some(c.disk_path().into()),
        },
    };
    // The supervisor's umask, whatever the caller's.
    let r = sandbox::ready(spec, &lay.data, || {
        unsafe { libc::umask(0o022) };
        Ok(())
    })?;
    let mut cmd = r.cmd;
    let st = cmd.status().map_err(|e| format!("sandbox: {e}"))?;
    Ok(std::process::ExitCode::from(st.code().unwrap_or(1) as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rt_id_is_hash_bytes() {
        let h = proto::rec::hash_bytes(0x7274, super::RT);
        assert_eq!(super::RT_ID, format!("{h:016x}"));
    }

    #[test]
    fn batch_worker_ctl_reset_and_scan_tab_carryover() {
        let mut bw = BatchWorker::new();
        let (_fd1, ptr1) = bw.ensure_ctl().expect("ensure_ctl 1");
        let cfg = Config::default_with_seed(42);
        unsafe { Ctl::init(ptr1 as *mut Ctl, cfg) };
        let key = proto::ctl::ScanKey {
            dev: 1,
            ino: 2,
            off: 0,
            len: 4096,
            zero: 4096,
            size: 4096,
            mtime_ns: 123,
            ctime_ns: 456,
        };
        unsafe {
            let st = proto::ctl::ScanTab::at(ptr1);
            assert!(st.record(0, (0x10 << 8) | 4));
            st.commit(key, 1);
            assert_eq!(Ctl::capture_scan_tab(ptr1, &mut bw.scan_cache), 1);
        }
        assert_eq!(bw.scan_cache.len(), 1);

        // Second boot on same BatchWorker: ctl must be zeroed, then ScanTab seeded back.
        let (_fd2, ptr2) = bw.ensure_ctl().expect("ensure_ctl 2");
        assert_eq!(ptr1, ptr2);
        unsafe {
            // Ctl magic must be cleared before Ctl::init.
            assert_eq!(Ctl::at(ptr2).magic.load(Relaxed), 0);
            assert_eq!(proto::ctl::ScanTab::at(ptr2).len(), 0);
            Ctl::init(ptr2 as *mut Ctl, cfg);
            Ctl::seed_scan_tab(ptr2, &bw.scan_cache);
            assert_eq!(
                proto::ctl::ScanTab::at(ptr2).find(&key),
                Some(&[(0x10 << 8) | 4][..])
            );
        }
    }

    #[test]
    fn batch_worker_ephemeral_log_and_coverage_reuse() {
        let mut bw = BatchWorker::new();
        let log_fd = bw.prepare_ephemeral_log().expect("prepare log 1");
        let sample = b"hello-boundary-log";
        unsafe {
            std::ptr::copy_nonoverlapping(sample.as_ptr(), bw.log_ptr, sample.len());
        }
        bw.finalize_ephemeral_log(sample.len(), LOG_INIT, false)
            .expect("finalize log 1");
        assert_eq!(bw.boundary_log(), sample);

        // Next boot clears the buffer and reuses the same memfd.
        let log_fd2 = bw.prepare_ephemeral_log().expect("prepare log 2");
        assert_eq!(log_fd, log_fd2);
        assert_eq!(bw.boundary_log(), b"");
        let first_bytes = unsafe { std::slice::from_raw_parts(bw.log_ptr, sample.len()) };
        assert!(first_bytes.iter().all(|&b| b == 0));

        // Coverage memfd is persistently mmapped and zeroable in place.
        let cov_fd = bw.coverage_fd().expect("cov fd");
        assert_eq!(
            bw.coverage_bytes().len(),
            proto::plan::COVERAGE_SIZE as usize
        );
        unsafe { *bw.cov_ptr = 7 };
        assert_eq!(bw.coverage_bytes()[0], 7);
        assert_eq!(bw.coverage_fd().expect("cov fd 2"), cov_fd);
    }

    #[test]
    fn persistent_broker_clean_cycle() {
        let cpu = default_cpu();
        let b = PersistentBroker::start(cpu).expect("start broker");
        assert!(b.end());
        drop(b);
    }

    #[test]
    fn batch_worker_restore_memfd_reuse_and_decode() {
        use crate::durability::content::Content;
        use crate::durability::tree::{Kind, Node, Tree};
        use std::collections::BTreeMap;

        let mut bw = BatchWorker::new();
        let mut t1 = Tree::default();
        t1.nodes.insert(
            b"a.txt".to_vec(),
            Node {
                kind: Kind::File,
                mode: 0o644,
                uid: 1000,
                gid: 1000,
                ino: 2,
                data: Content::from_slice(b"first-boot-state"),
                xattrs: BTreeMap::new(),
                mtime: None,
            },
        );
        let enc1 = t1.encode();
        let fd1 = bw.prepare_restore(&enc1).expect("prepare_restore 1");
        assert_eq!(fd_size(fd1), enc1.len() as u64);

        // Reuse the same memfd for a smaller second tree (verifies truncation + offset reset).
        let t2 = Tree::default();
        let enc2 = t2.encode();
        assert!(enc2.len() < enc1.len());
        let fd2 = bw.prepare_restore(&enc2).expect("prepare_restore 2");
        assert_eq!(fd1, fd2);
        assert_eq!(fd_size(fd2), enc2.len() as u64);

        let mut buf = vec![0u8; enc2.len()];
        let n = unsafe { libc::pread(fd2, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert_eq!(n as usize, enc2.len());
        assert_eq!(Tree::decode(&buf).expect("decode t2"), t2);
    }

    #[test]
    fn batch_worker_cmplog_memfd_and_sha256_parse() {
        let mut bw = BatchWorker::new();
        assert!(bw.cmplog_bytes().is_empty());
        let fd1 = bw.cmplog_fd().expect("cmplog fd 1");
        assert_eq!(bw.cmplog_bytes().len(), proto::plan::CMPLOG_SIZE as usize);
        unsafe { *bw.cmplog_ptr.add(4) = 3 };
        assert_eq!(bw.cmplog_bytes()[4], 3);
        assert_eq!(bw.cmplog_fd().expect("cmplog fd 2"), fd1);

        let hex = "0123456789abcdefABCDEF01234567890123456789abcdef0123456789abcdef";
        let sha = parse_sha256_hex(hex).expect("valid sha256");
        assert_eq!(sha[0], 0x01);
        assert_eq!(sha[1], 0x23);
        assert_eq!(sha[8], 0xab);
        assert_eq!(sha[31], 0xef);
        assert!(parse_sha256_hex("short").is_none());
        assert!(parse_sha256_hex(&"z".repeat(64)).is_none());
    }
}
