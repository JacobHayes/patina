//! The wire: one reserved system call (`sdk/c/patina.h` in the Patina repository is the
//! reference), optional `HYP_RIG_SOCKET` JSON-lines transport, optional in-process observer
//! hooks, and the per-site byte that keeps passing assertions to one load.

use core::fmt::{self, Write as _};
use core::sync::atomic::{AtomicU8, Ordering::Relaxed};

pub const SYSCALL: u64 = 0x7061;
const VERSION: i64 = 1;
const HELLO_BUGGIFY: i64 = 1 << 16;

const OP_HELLO: u64 = 1;
const OP_ASSERT: u64 = 2;
const OP_BUGGIFY: u64 = 3;
const OP_KNOB: u64 = 4;
const OP_DELAY: u64 = 5;
const OP_MARK: u64 = 6;
const OP_CONTROL: u64 = 10;
const OP_EVENT: u64 = 11;
const OP_REGISTER: u64 = 12;
const OP_QUIET_BEGIN: u64 = 13;
const OP_QUIET_END: u64 = 14;

pub const KIND_ALWAYS: u8 = 1;
pub const KIND_SOMETIMES: u8 = 2;
pub const KIND_REACHABLE: u8 = 3;
pub const KIND_BUGGIFY: u8 = 4;
pub const KIND_KNOB: u8 = 5;
pub const KIND_DELAY: u8 = 6;
pub const KIND_UNREACHABLE: u8 = 7;
pub const KIND_EVENT: u8 = 8;
pub const KIND_DEADLINE: u8 = 9;

const NEVER: i64 = 2;
const HDR: usize = 32;
const LABEL_MAX: usize = 255;
const TEXT_MAX: usize = 4096;

/// Process state: 0 not asked yet, else `ASKED` plus `ON` (under Patina), `BUGGIFY`, and `HYP`.
static STATE: AtomicU8 = AtomicU8::new(0);
const ASKED: u8 = 1;
const ON: u8 = 2;
const BUGGIFY: u8 = 4;
const HYP: u8 = 8;

/// Attribute value for typed events (`string | i64 | bool`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    Str(&'a str),
    I64(i64),
    Bool(bool),
}

impl<'a> From<&'a str> for Value<'a> {
    fn from(s: &'a str) -> Self {
        Value::Str(s)
    }
}

impl From<i64> for Value<'_> {
    fn from(v: i64) -> Self {
        Value::I64(v)
    }
}

impl From<i32> for Value<'_> {
    fn from(v: i32) -> Self {
        Value::I64(i64::from(v))
    }
}

impl From<u32> for Value<'_> {
    fn from(v: u32) -> Self {
        Value::I64(i64::from(v))
    }
}

impl From<u64> for Value<'_> {
    fn from(v: u64) -> Self {
        Value::I64(i64::try_from(v).unwrap_or(i64::MAX))
    }
}

impl From<usize> for Value<'_> {
    fn from(v: usize) -> Self {
        Value::I64(i64::try_from(v).unwrap_or(i64::MAX))
    }
}

impl From<bool> for Value<'_> {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}

/// Inline rule kind (`always`, `sometimes`, `unreachable`, `deadline`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InlineKind {
    Always,
    Sometimes,
    Unreachable,
    Deadline,
}

impl InlineKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            InlineKind::Always => "always",
            InlineKind::Sometimes => "sometimes",
            InlineKind::Unreachable => "unreachable",
            InlineKind::Deadline => "deadline",
        }
    }

    const fn wire_kind(self) -> u8 {
        match self {
            InlineKind::Always => KIND_ALWAYS,
            InlineKind::Sometimes => KIND_SOMETIMES,
            InlineKind::Unreachable => KIND_UNREACHABLE,
            InlineKind::Deadline => KIND_DEADLINE,
        }
    }
}

/// Error returned when inline rule registration fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// Deadline duration was `0` or exceeded `i64::MAX` ns.
    InvalidDeadline,
    /// Rule `id` was already registered with a different kind or deadline bound.
    Conflict,
    /// Transport I/O error or timeout.
    Transport,
    /// Peer rejected the registration request.
    Rejected,
}

#[cfg(feature = "std")]
mod std_hooks {
    extern crate std;
    use super::{InlineKind, RegisterError, Value};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::string::{String, ToString};
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    const HYP_SOCKET_TIMEOUT: Duration = Duration::from_secs(2);

    /// In-process observer hook for unit tests and property-based test runners.
    pub trait Observer {
        fn register(&mut self, id: &str, kind: InlineKind, deadline_ns: u64);
        fn emit(&mut self, event_type: &str, attrs: &[(&str, Value<'_>)]);
        fn buggify(&mut self, _label: &str) -> bool {
            false
        }
    }

    std::thread_local! {
        static OBSERVER: RefCell<Option<*mut dyn Observer>> = const { RefCell::new(None) };
    }

    struct ResetGuard(Option<*mut dyn Observer>);
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            OBSERVER.with(|slot| {
                *slot.borrow_mut() = self.0;
            });
        }
    }

    /// Run `f` with `observer` installed as the thread-local in-process event/rule sink.
    pub fn with_observer<O: Observer, R>(observer: &mut O, f: impl FnOnce() -> R) -> R {
        // SAFETY: `ResetGuard` restores the previous pointer before `observer` goes out of scope,
        // and the pointer is only dereferenced synchronously on this thread inside `f`.
        let ptr: *mut dyn Observer = unsafe {
            core::mem::transmute::<*mut (dyn Observer + '_), *mut (dyn Observer + 'static)>(
                observer as *mut dyn Observer,
            )
        };
        let prev = OBSERVER.with(|slot| slot.borrow_mut().replace(ptr));
        let _guard = ResetGuard(prev);
        f()
    }

    pub fn has_observer() -> bool {
        OBSERVER.with(|slot| slot.borrow().is_some())
    }

    pub fn observer_register(id: &str, kind: InlineKind, deadline_ns: u64) -> bool {
        OBSERVER.with(|slot| {
            let ptr = *slot.borrow();
            if let Some(p) = ptr {
                // SAFETY: valid for the duration of `with_observer` on this thread.
                unsafe { (*p).register(id, kind, deadline_ns) };
                true
            } else {
                false
            }
        })
    }

    pub fn observer_emit(event_type: &str, attrs: &[(&str, Value<'_>)]) -> bool {
        OBSERVER.with(|slot| {
            let ptr = *slot.borrow();
            if let Some(p) = ptr {
                // SAFETY: valid for the duration of `with_observer` on this thread.
                unsafe { (*p).emit(event_type, attrs) };
                true
            } else {
                false
            }
        })
    }

    pub fn observer_emit_with_extra(
        event_type: &str,
        extra: (&str, Value<'_>),
        attrs: &[(&str, Value<'_>)],
    ) {
        let mut v = std::vec::Vec::with_capacity(attrs.len() + 1);
        v.push(extra);
        v.extend_from_slice(attrs);
        observer_emit(event_type, &v);
    }

    pub fn observer_buggify(label: &str) -> Option<bool> {
        OBSERVER.with(|slot| {
            let ptr = *slot.borrow();
            ptr.map(|p| unsafe { (*p).buggify(label) })
        })
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct RegEntry {
        pub(crate) kind: InlineKind,
        pub(crate) deadline_ns: u64,
    }

    pub(crate) enum CacheLookup {
        Miss,
        Hit,
        Conflict,
    }

    pub(crate) struct RegCache {
        map: Mutex<BTreeMap<String, RegEntry>>,
    }

    impl RegCache {
        pub(crate) const fn new() -> Self {
            Self {
                map: Mutex::new(BTreeMap::new()),
            }
        }

        pub(crate) fn check(&self, id: &str, entry: RegEntry) -> CacheLookup {
            let Ok(guard) = self.map.lock() else {
                return CacheLookup::Miss;
            };
            match guard.get(id) {
                None => CacheLookup::Miss,
                Some(&existing) if existing == entry => CacheLookup::Hit,
                Some(_) => CacheLookup::Conflict,
            }
        }

        pub(crate) fn insert_after_ack(
            &self,
            id: &str,
            entry: RegEntry,
        ) -> Result<(), RegisterError> {
            let Ok(mut guard) = self.map.lock() else {
                return Ok(());
            };
            match guard.get(id) {
                Some(&existing) if existing != entry => Err(RegisterError::Conflict),
                Some(_) => Ok(()),
                None => {
                    guard.insert(id.to_string(), entry);
                    Ok(())
                }
            }
        }
    }

    static REGISTERED: RegCache = RegCache::new();

    pub(crate) fn check_registration(id: &str, kind: InlineKind, deadline_ns: u64) -> CacheLookup {
        let norm = if kind == InlineKind::Deadline {
            deadline_ns
        } else {
            0
        };
        REGISTERED.check(
            id,
            RegEntry {
                kind,
                deadline_ns: norm,
            },
        )
    }

    pub(crate) fn cache_registration(
        id: &str,
        kind: InlineKind,
        deadline_ns: u64,
    ) -> Result<(), RegisterError> {
        let norm = if kind == InlineKind::Deadline {
            deadline_ns
        } else {
            0
        };
        REGISTERED.insert_after_ack(
            id,
            RegEntry {
                kind,
                deadline_ns: norm,
            },
        )
    }

    static HYP_SOCKET_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

    pub fn probe_hyp() -> bool {
        HYP_SOCKET_PATH
            .get_or_init(|| {
                let raw = std::env::var_os("HYP_RIG_SOCKET")?;
                if raw.is_empty() {
                    return None;
                }
                let path = PathBuf::from(raw);
                path.exists().then_some(path)
            })
            .is_some()
    }

    pub(crate) fn hyp_send_to(path: &Path, line: &[u8]) -> Result<(), RegisterError> {
        let mut stream = UnixStream::connect(path).map_err(|_| RegisterError::Transport)?;
        let _ = stream.set_read_timeout(Some(HYP_SOCKET_TIMEOUT));
        let _ = stream.set_write_timeout(Some(HYP_SOCKET_TIMEOUT));
        stream
            .write_all(line)
            .map_err(|_| RegisterError::Transport)?;
        stream
            .write_all(b"\n")
            .map_err(|_| RegisterError::Transport)?;
        stream.flush().map_err(|_| RegisterError::Transport)?;

        let mut reader = BufReader::new(stream);
        let mut reply = String::new();
        let n = reader
            .read_line(&mut reply)
            .map_err(|_| RegisterError::Transport)?;
        if n == 0 {
            return Err(RegisterError::Transport);
        }
        parse_hyp_ack(&reply)
    }

    pub fn hyp_send_line(line: &[u8]) -> Result<(), RegisterError> {
        let Some(Some(path)) = HYP_SOCKET_PATH.get() else {
            return Err(RegisterError::Transport);
        };
        hyp_send_to(path, line)
    }

    /// Parse a single-line JSON ACK (`{"accepted":true}` or `{"error":"..."}`) without external deps.
    pub(crate) fn parse_hyp_ack(reply: &str) -> Result<(), RegisterError> {
        let trimmed = reply.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return Err(RegisterError::Rejected);
        }
        if contains_json_key_with_non_null(trimmed, "\"error\"") {
            return Err(RegisterError::Rejected);
        }
        if has_accepted_true(trimmed) {
            Ok(())
        } else {
            Err(RegisterError::Rejected)
        }
    }

    fn contains_json_key_with_non_null(json: &str, key: &str) -> bool {
        let Some(idx) = json.find(key) else {
            return false;
        };
        let rest = json[idx + key.len()..].trim_start();
        let Some(val) = rest.strip_prefix(':') else {
            return false;
        };
        let val = val.trim_start();
        !val.starts_with("null") && !val.starts_with("\"\"")
    }

    fn has_accepted_true(json: &str) -> bool {
        let key = "\"accepted\"";
        let Some(idx) = json.find(key) else {
            return false;
        };
        let rest = json[idx + key.len()..].trim_start();
        let Some(val) = rest.strip_prefix(':') else {
            return false;
        };
        let val = val.trim_start();
        val.starts_with("true")
            && val[4..]
                .chars()
                .next()
                .is_none_or(|c| matches!(c, ',' | '}' | ' ' | '\t' | '\r' | '\n'))
    }
}

#[cfg(feature = "std")]
pub use std_hooks::{Observer, with_observer};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[inline(never)]
#[unsafe(link_section = ".patina_sdk")]
fn sys(op: u64, p: *const u8, len: usize) -> i64 {
    let r: i64;
    // SAFETY: a system call the kernel answers ENOSYS (or a sandbox EPERM) outside Patina;
    // under Patina the runtime reads `len` bytes at `p` and may write bytes 8..16 (a knob).
    unsafe {
        core::arch::asm!("syscall", inlateout("rax") SYSCALL as i64 => r, in("rdi") op,
            in("rsi") p, in("rdx") len, lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    r
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[inline(never)]
#[unsafe(link_section = ".patina_sdk")]
fn sys(op: u64, p: *const u8, len: usize) -> i64 {
    let r: i64;
    // SAFETY: as above; the kernel preserves every register but x0.
    unsafe {
        core::arch::asm!("svc #0", in("x8") SYSCALL, inlateout("x0") op as i64 => r,
            in("x1") p, in("x2") len, options(nostack));
    }
    r
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[inline(always)]
fn sys(_op: u64, _p: *const u8, _len: usize) -> i64 {
    -38
}

/// In-section byte copy (volatile store prevents lowering to a libc `memcpy` call outside
/// `.patina_sdk`).
#[inline(never)]
#[cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    unsafe(link_section = ".patina_sdk")
)]
fn copy_bytes(dst: &mut [u8], src: &[u8]) {
    let n = dst.len().min(src.len());
    let dp = dst.as_mut_ptr();
    let sp = src.as_ptr();
    let mut i = 0usize;
    while i < n {
        // SAFETY: `i < n <= dst.len()` and `i < n <= src.len()`.
        unsafe {
            core::ptr::write_volatile(dp.add(i), *sp.add(i));
        }
        i += 1;
    }
}

#[inline(never)]
#[cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    unsafe(link_section = ".patina_sdk")
)]
fn quiet_begin_raw() {
    let _ = sys(OP_QUIET_BEGIN, core::ptr::null(), 0);
}

#[inline(never)]
#[cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    unsafe(link_section = ".patina_sdk")
)]
fn quiet_end_raw() {
    let _ = sys(OP_QUIET_END, core::ptr::null(), 0);
}

/// Suspend Patina's compute-point cell so observation-only work never perturbs the deterministic
/// schedule. Nestable; pair with [`quiet_end`].
#[inline]
pub fn quiet_begin() {
    if state() & ON != 0 {
        quiet_begin_raw();
    }
}

/// Resume Patina's compute-point cell after [`quiet_begin`].
#[inline]
pub fn quiet_end() {
    if STATE.load(Relaxed) & ON != 0 {
        quiet_end_raw();
    }
}

struct QuietGuard(bool);

impl QuietGuard {
    #[inline]
    fn enter(active: bool) -> Self {
        if active {
            quiet_begin_raw();
        }
        Self(active)
    }
}

impl Drop for QuietGuard {
    #[inline]
    fn drop(&mut self) {
        if self.0 {
            quiet_end_raw();
        }
    }
}

#[inline]
fn state() -> u8 {
    let s = STATE.load(Relaxed);
    if s != 0 { s } else { hello() }
}

#[cold]
#[inline(never)]
#[cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    unsafe(link_section = ".patina_sdk")
)]
fn hello() -> u8 {
    let r = sys(OP_HELLO, core::ptr::null(), 0);
    let ok = r >= 0 && r & 0xffff == VERSION;
    if r >= 0 && !ok {
        let m = b"patina: unknown SDK protocol version; the SDK is inert\n";
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        // SAFETY: write(2) of a static buffer to stderr.
        unsafe {
            core::arch::asm!("syscall", inlateout("rax") 1i64 => _, in("rdi") 2, in("rsi") m.as_ptr(),
                in("rdx") m.len(), lateout("rcx") _, lateout("r11") _, options(nostack));
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        // SAFETY: write(2) of a static buffer to stderr.
        unsafe {
            core::arch::asm!("svc #0", in("x8") 64u64, inlateout("x0") 2u64 => _,
                in("x1") m.as_ptr(), in("x2") m.len(), options(nostack));
        }
        let _ = m;
    }
    #[allow(unused_mut)]
    let mut s = ASKED
        | if ok { ON } else { 0 }
        | if ok && r & HELLO_BUGGIFY != 0 {
            BUGGIFY
        } else {
            0
        };
    #[cfg(feature = "std")]
    if !ok && std_hooks::probe_hyp() {
        s |= HYP;
    }
    STATE.store(s, Relaxed);
    s
}

/// Whether this process runs under Patina, an in-process observer, or `HYP_RIG_SOCKET`.
pub fn is_simulated() -> bool {
    #[cfg(feature = "std")]
    if std_hooks::has_observer() {
        return true;
    }
    state() & (ON | HYP) != 0
}

/// A detail being formatted: at most `TEXT_MAX` bytes, the rest cut.
pub struct Text {
    b: [u8; TEXT_MAX],
    n: usize,
}

impl Text {
    fn new() -> Self {
        Self {
            b: [0; TEXT_MAX],
            n: 0,
        }
    }
    fn as_bytes(&self) -> &[u8] {
        &self.b[..self.n]
    }
}

impl fmt::Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        // Cut on a character boundary, as the report shows it.
        let mut k = s.len().min(TEXT_MAX - self.n);
        while !s.is_char_boundary(k) {
            k -= 1;
        }
        self.b[self.n..self.n + k].copy_from_slice(&s.as_bytes()[..k]);
        self.n += k;
        Ok(())
    }
}

fn write_json_str(w: &mut Text, s: &str) {
    let _ = w.write_char('"');
    for ch in s.chars() {
        match ch {
            '"' => {
                let _ = w.write_str("\\\"");
            }
            '\\' => {
                let _ = w.write_str("\\\\");
            }
            '\n' => {
                let _ = w.write_str("\\n");
            }
            '\r' => {
                let _ = w.write_str("\\r");
            }
            '\t' => {
                let _ = w.write_str("\\t");
            }
            c if (c as u32) < 0x20 => {
                let _ = write!(w, "\\u{:04x}", c as u32);
            }
            c => {
                let _ = w.write_char(c);
            }
        }
    }
    let _ = w.write_char('"');
}

fn write_json_value(w: &mut Text, v: Value<'_>) {
    match v {
        Value::Str(s) => write_json_str(w, s),
        Value::I64(n) => {
            let _ = write!(w, "{n}");
        }
        Value::Bool(b) => {
            let _ = w.write_str(if b { "true" } else { "false" });
        }
    }
}

fn format_attrs_json(w: &mut Text, extra: Option<(&str, Value<'_>)>, attrs: &[(&str, Value<'_>)]) {
    let _ = w.write_char('{');
    let mut first = true;
    if let Some((k, v)) = extra {
        write_json_str(w, k);
        let _ = w.write_char(':');
        write_json_value(w, v);
        first = false;
    }
    for &(k, v) in attrs {
        if !first {
            let _ = w.write_char(',');
        }
        write_json_str(w, k);
        let _ = w.write_char(':');
        write_json_value(w, v);
        first = false;
    }
    let _ = w.write_char('}');
}

/// Format an inline rule registration payload.
/// Only includes `"deadline_ns"` when `kind == InlineKind::Deadline`.
fn format_register_json(
    w: &mut Text,
    id: &str,
    kind: InlineKind,
    deadline_ns: u64,
    envelope: bool,
) {
    if envelope {
        let _ = w.write_str("{\"register\":");
    }
    let _ = w.write_str("{\"id\":");
    write_json_str(w, id);
    let _ = write!(w, ",\"kind\":\"{}\"", kind.as_str());
    if kind == InlineKind::Deadline {
        let _ = write!(w, ",\"deadline_ns\":{deadline_ns}");
    }
    let _ = w.write_char('}');
    if envelope {
        let _ = w.write_char('}');
    }
}

#[cfg(feature = "std")]
fn format_event_envelope(
    w: &mut Text,
    event_type: &str,
    extra: Option<(&str, Value<'_>)>,
    attrs: &[(&str, Value<'_>)],
) {
    let _ = w.write_str("{\"event\":{\"type\":");
    write_json_str(w, event_type);
    let _ = w.write_str(",\"attrs\":");
    format_attrs_json(w, extra, attrs);
    let _ = w.write_str("}}");
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
#[cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    unsafe(link_section = ".patina_sdk")
)]
fn call(
    op: u64,
    kind: u8,
    cond: bool,
    label: &str,
    text: &[u8],
    a: &mut i64,
    b: i64,
    c: i64,
) -> i64 {
    // Use MaybeUninit + in-section `copy_bytes` so LLVM never lowers stack init or slice copies
    // into libc `memset`/`memcpy` calls outside `.patina_sdk`.
    let mut buf = core::mem::MaybeUninit::<[u8; HDR + LABEL_MAX + TEXT_MAX]>::uninit();
    let base = buf.as_mut_ptr() as *mut u8;
    let label = &label.as_bytes()[..label.len().min(LABEL_MAX)];
    let text = &text[..text.len().min(TEXT_MAX)];
    let mut hdr = [0u8; HDR];
    hdr[0] = kind;
    hdr[1] = cond as u8;
    copy_bytes(&mut hdr[2..4], &(label.len() as u16).to_le_bytes());
    copy_bytes(&mut hdr[4..8], &(text.len() as u32).to_le_bytes());
    copy_bytes(&mut hdr[8..16], &a.to_le_bytes());
    copy_bytes(&mut hdr[16..24], &b.to_le_bytes());
    copy_bytes(&mut hdr[24..32], &c.to_le_bytes());
    // SAFETY: `HDR + label.len() + text.len() <= HDR + LABEL_MAX + TEXT_MAX`.
    unsafe {
        copy_bytes(core::slice::from_raw_parts_mut(base, HDR), &hdr);
        copy_bytes(
            core::slice::from_raw_parts_mut(base.add(HDR), label.len()),
            label,
        );
        copy_bytes(
            core::slice::from_raw_parts_mut(base.add(HDR + label.len()), text.len()),
            text,
        );
    }
    let r = sys(op, base as *const u8, HDR + label.len() + text.len());
    if r == 0 {
        let mut out = [0u8; 8];
        // SAFETY: bytes `8..16` were initialized above and may have been updated by `sys`.
        unsafe {
            copy_bytes(&mut out, core::slice::from_raw_parts(base.add(8), 8));
        }
        *a = i64::from_le_bytes(out);
    }
    r
}

/// Register an inline rule (`always`, `sometimes`, `unreachable`, `deadline`).
///
/// Validates deadline bounds (`0 < deadline_ns <= i64::MAX`), detects conflicting re-registration
/// for the same `id`, and caches the registration only after the transport acknowledges it.
pub fn register_inline(id: &str, kind: InlineKind, deadline_ns: u64) -> Result<(), RegisterError> {
    if kind == InlineKind::Deadline && (deadline_ns == 0 || deadline_ns > i64::MAX as u64) {
        return Err(RegisterError::InvalidDeadline);
    }
    #[cfg(feature = "std")]
    if std_hooks::observer_register(id, kind, deadline_ns) {
        return Ok(());
    }
    let s = state();
    if s & (ON | HYP) == 0 {
        return Ok(());
    }
    let _quiet = QuietGuard::enter(s & ON != 0);
    #[cfg(feature = "std")]
    match std_hooks::check_registration(id, kind, deadline_ns) {
        std_hooks::CacheLookup::Hit => return Ok(()),
        std_hooks::CacheLookup::Conflict => return Err(RegisterError::Conflict),
        std_hooks::CacheLookup::Miss => {}
    }
    if s & ON != 0 {
        let mut t = Text::new();
        format_register_json(&mut t, id, kind, deadline_ns, false);
        let mut a = if kind == InlineKind::Deadline {
            deadline_ns as i64
        } else {
            0
        };
        let r = call(
            OP_REGISTER,
            kind.wire_kind(),
            false,
            id,
            t.as_bytes(),
            &mut a,
            0,
            0,
        );
        if r == 0 {
            #[cfg(feature = "std")]
            std_hooks::cache_registration(id, kind, deadline_ns)?;
            Ok(())
        } else {
            Err(RegisterError::Transport)
        }
    } else if s & HYP != 0 {
        #[cfg(feature = "std")]
        {
            let mut t = Text::new();
            format_register_json(&mut t, id, kind, deadline_ns, true);
            std_hooks::hyp_send_line(t.as_bytes())?;
            std_hooks::cache_registration(id, kind, deadline_ns)?;
            Ok(())
        }
        #[cfg(not(feature = "std"))]
        {
            Ok(())
        }
    } else {
        Ok(())
    }
}

/// Emit a typed event (`event_type`, `attrs`) to the active runtime (in-process Observer, Patina, or Hyp).
pub fn emit_event(
    wire_kind: u8,
    cond: bool,
    event_type: &str,
    extra: Option<(&str, Value<'_>)>,
    attrs: &[(&str, Value<'_>)],
) {
    #[cfg(feature = "std")]
    if std_hooks::has_observer() {
        if let Some(ex) = extra {
            let mut stack_buf: [(&str, Value<'_>); 16] = [("", Value::Bool(false)); 16];
            if attrs.len() < stack_buf.len() {
                stack_buf[0] = ex;
                stack_buf[1..=attrs.len()].copy_from_slice(attrs);
                std_hooks::observer_emit(event_type, &stack_buf[..=attrs.len()]);
            } else {
                std_hooks::observer_emit_with_extra(event_type, ex, attrs);
            }
        } else {
            std_hooks::observer_emit(event_type, attrs);
        }
        return;
    }
    let s = state();
    if s & (ON | HYP) == 0 {
        return;
    }
    if s & ON != 0 {
        let _quiet = QuietGuard::enter(true);
        let mut t = Text::new();
        format_attrs_json(&mut t, extra, attrs);
        call(
            OP_EVENT,
            wire_kind,
            cond,
            event_type,
            t.as_bytes(),
            &mut 0,
            0,
            0,
        );
    } else if s & HYP != 0 {
        #[cfg(feature = "std")]
        {
            let mut t = Text::new();
            format_event_envelope(&mut t, event_type, extra, attrs);
            let _ = std_hooks::hyp_send_line(t.as_bytes());
        }
    }
}

/// A named point in the run's log, any `&str` (not declared ahead): `mark("ack 17")`.
#[inline(never)]
#[cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    unsafe(link_section = ".patina_sdk")
)]
pub fn mark(label: &str) {
    if state() & ON != 0 {
        call(OP_MARK, KIND_REACHABLE, false, label, b"", &mut 0, 0, 0);
    }
}

/// A control call (`sdk/c/patina.h` has the words): `Ok(())`, or the errno Patina answered.
pub fn control(words: &str) -> Result<(), i32> {
    if state() & ON == 0 {
        return Err(38); // ENOSYS: not inside a Patina run
    }
    if words.is_empty() || words.len() > TEXT_MAX {
        return Err(22);
    }
    loop {
        // EINTR: a signal ended `settle`'s wait (its handler has run); ask again.
        match sys(OP_CONTROL, words.as_ptr(), words.len()) {
            -4 => continue,
            r if r < 0 => return Err(-r as i32),
            _ => return Ok(()),
        }
    }
}

/// One site's byte: reported evaluated, reported held, never fires. Outside Patina all bits are
/// set at the first call, so every later call is one load and a branch.
pub struct Site(AtomicU8);

const EVAL: u8 = 1;
const HELD: u8 = 2;
const QUIET: u8 = 4;
const ALL: u8 = EVAL | HELD | QUIET;

impl Default for Site {
    fn default() -> Self {
        Self::new()
    }
}

impl Site {
    pub const fn new() -> Site {
        Site(AtomicU8::new(0))
    }

    #[inline]
    pub fn always(&self, cond: bool, label: &str, detail: impl FnOnce(&mut Text)) {
        #[cfg(feature = "std")]
        if std_hooks::has_observer() {
            let _ = register_inline(label, InlineKind::Always, 0);
            emit_event(
                KIND_ALWAYS,
                cond,
                label,
                Some(("hyp.cond", Value::Bool(cond))),
                &[],
            );
            return;
        }
        if cond && self.0.load(Relaxed) & EVAL != 0 {
            return;
        }
        self.report(KIND_ALWAYS, cond, label, detail);
    }

    /// A point that must not be reached was reached.
    #[inline]
    pub fn unreachable(&self, label: &str, detail: impl FnOnce(&mut Text)) {
        #[cfg(feature = "std")]
        if std_hooks::has_observer() {
            let _ = register_inline(label, InlineKind::Unreachable, 0);
            emit_event(KIND_UNREACHABLE, false, label, None, &[]);
            return;
        }
        self.report(KIND_UNREACHABLE, false, label, detail);
    }

    #[inline]
    pub fn sometimes(&self, cond: bool, label: &str) {
        #[cfg(feature = "std")]
        if std_hooks::has_observer() {
            let _ = register_inline(label, InlineKind::Sometimes, 0);
            emit_event(
                KIND_SOMETIMES,
                cond,
                label,
                Some(("hyp.cond", Value::Bool(cond))),
                &[],
            );
            return;
        }
        if self.0.load(Relaxed) & if cond { HELD } else { EVAL } != 0 {
            return;
        }
        self.report(KIND_SOMETIMES, cond, label, |_| {});
    }

    #[inline]
    pub fn reachable(&self, label: &str) {
        #[cfg(feature = "std")]
        if std_hooks::has_observer() {
            let _ = register_inline(label, InlineKind::Sometimes, 0);
            emit_event(
                KIND_SOMETIMES,
                true,
                label,
                Some(("hyp.cond", Value::Bool(true))),
                &[],
            );
            return;
        }
        if self.0.load(Relaxed) & EVAL != 0 {
            return;
        }
        self.report(KIND_REACHABLE, true, label, |_| {});
    }

    #[cold]
    #[inline(never)]
    fn report(&self, kind: u8, cond: bool, label: &str, detail: impl FnOnce(&mut Text)) {
        let s = state();
        if s & (ON | HYP) == 0 {
            self.0.store(ALL, Relaxed);
            return;
        }
        if s & ON == 0 && s & HYP != 0 {
            let ik = match kind {
                KIND_ALWAYS => InlineKind::Always,
                KIND_SOMETIMES | KIND_REACHABLE => InlineKind::Sometimes,
                KIND_UNREACHABLE => InlineKind::Unreachable,
                _ => return,
            };
            let _ = register_inline(label, ik, 0);
            let extra = match ik {
                InlineKind::Always | InlineKind::Sometimes => Some(("hyp.cond", Value::Bool(cond))),
                _ => None,
            };
            emit_event(kind, cond, label, extra, &[]);
            return;
        }
        self.0.fetch_or(EVAL | if cond { HELD } else { 0 }, Relaxed);
        let _quiet = QuietGuard::enter(true);
        let mut t = Text::new();
        if !cond {
            detail(&mut t);
        }
        call(OP_ASSERT, kind, cond, label, t.as_bytes(), &mut 0, 0, 0);
    }

    /// A fault point (`OP_BUGGIFY`) or delay (`OP_DELAY`, `a` the largest delay in ns).
    #[inline]
    pub fn point(&self, delay: bool, label: &str, a: i64) -> bool {
        #[cfg(feature = "std")]
        if !delay {
            if let Some(fired) = std_hooks::observer_buggify(label) {
                return fired;
            }
        }
        if self.0.load(Relaxed) & QUIET != 0 {
            return false;
        }
        self.ask(delay, label, a)
    }

    #[cold]
    #[inline(never)]
    #[cfg_attr(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        unsafe(link_section = ".patina_sdk")
    )]
    fn ask(&self, delay: bool, label: &str, mut a: i64) -> bool {
        if state() & BUGGIFY == 0 {
            self.0.store(ALL, Relaxed);
            return false;
        }
        let (op, kind) = if delay {
            (OP_DELAY, KIND_DELAY)
        } else {
            (OP_BUGGIFY, KIND_BUGGIFY)
        };
        let r = call(op, kind, false, label, b"", &mut a, 0, 0);
        if r == NEVER {
            self.0.fetch_or(QUIET, Relaxed);
        }
        r == 1
    }
}

/// A knob: `default` outside Patina or without the `buggify` class, else the run's value in `[lo, hi]`.
#[inline(never)]
#[cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    unsafe(link_section = ".patina_sdk")
)]
pub fn knob(label: &str, default: i64, lo: i64, hi: i64) -> i64 {
    if state() & BUGGIFY == 0 {
        return default;
    }
    let mut v = default;
    if call(OP_KNOB, KIND_KNOB, false, label, b"", &mut v, lo, hi) == 0 {
        v
    } else {
        default
    }
}

/// A failed assertion with a label computed at run time (not declared ahead).
#[inline(never)]
#[cfg_attr(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    unsafe(link_section = ".patina_sdk")
)]
pub fn violation(label: &str, detail: &str) {
    if state() & ON != 0 {
        call(
            OP_ASSERT,
            KIND_ALWAYS,
            false,
            label,
            detail.as_bytes(),
            &mut 0,
            0,
            0,
        );
    }
}

/// The record a literal-label macro places in the `patina_sites` section: a marker byte, the
/// kind, the two lengths, the label and the source location. No pointers: it needs no
/// relocation, and the runtime reads it from the executable file before the program runs.
#[repr(C)]
pub struct Rec<const N: usize, const M: usize> {
    h: [u8; 4],
    l: [u8; N],
    s: [u8; M],
}

impl<const N: usize, const M: usize> Rec<N, M> {
    pub const fn new(kind: u8, label: &str, loc: &str) -> Self {
        assert!(
            N == label.len() && N >= 1 && N <= LABEL_MAX,
            "a label is 1 to 255 bytes"
        );
        let (lb, sb) = (label.as_bytes(), loc.as_bytes());
        let mut l = [0u8; N];
        let mut i = 0;
        while i < N {
            l[i] = lb[i];
            i += 1;
        }
        // The end of a long path: the file name and the line.
        let mut s = [0u8; M];
        let skip = sb.len() - M;
        let mut j = 0;
        while j < M {
            s[j] = sb[skip + j];
            j += 1;
        }
        Rec {
            h: [0xb7, kind, N as u8, M as u8],
            l,
            s,
        }
    }
}

pub const fn loc_len(loc: &str) -> usize {
    if loc.len() > 120 { 120 } else { loc.len() }
}

pub fn nanos(d: core::time::Duration) -> i64 {
    i64::try_from(d.as_nanos()).unwrap_or(i64::MAX)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    extern crate std;
    use super::*;
    use crate::Deadline;
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixListener;
    use std::string::String;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use std::vec::Vec;

    #[test]
    fn register_json_omits_deadline_ns_for_non_deadline() {
        for kind in [
            InlineKind::Always,
            InlineKind::Sometimes,
            InlineKind::Unreachable,
        ] {
            let mut plain = Text::new();
            format_register_json(&mut plain, "r.one", kind, 0, false);
            let s = core::str::from_utf8(plain.as_bytes()).unwrap();
            assert!(!s.contains("deadline_ns"), "unexpected deadline_ns in {s}");
            assert!(s.contains(kind.as_str()));

            let mut env = Text::new();
            format_register_json(&mut env, "r.one", kind, 0, true);
            let se = core::str::from_utf8(env.as_bytes()).unwrap();
            assert!(
                !se.contains("deadline_ns"),
                "unexpected deadline_ns in {se}"
            );
            assert!(se.starts_with("{\"register\":{"));
        }

        let mut dl = Text::new();
        format_register_json(&mut dl, "tx.done", InlineKind::Deadline, 50_000_000, true);
        let sdl = core::str::from_utf8(dl.as_bytes()).unwrap();
        assert_eq!(
            sdl,
            "{\"register\":{\"id\":\"tx.done\",\"kind\":\"deadline\",\"deadline_ns\":50000000}}"
        );
    }

    #[test]
    fn deadline_duration_bounds_validated() {
        assert!(Deadline::try_new("z", Duration::ZERO).is_none());
        assert!(Deadline::try_new("max", Duration::MAX).is_none());
        assert!(Deadline::try_new("over", Duration::from_nanos(i64::MAX as u64 + 1)).is_none());
        let ok_min = Deadline::try_new("min", Duration::from_nanos(1)).unwrap();
        assert_eq!(ok_min.bound_ns(), 1);
        let ok_max = Deadline::try_new("i64max", Duration::from_nanos(i64::MAX as u64)).unwrap();
        assert_eq!(ok_max.bound_ns(), i64::MAX as u64);
        assert_eq!(
            register_inline("bad", InlineKind::Deadline, 0),
            Err(RegisterError::InvalidDeadline)
        );
        assert_eq!(
            register_inline("bad", InlineKind::Deadline, u64::MAX),
            Err(RegisterError::InvalidDeadline)
        );
    }

    #[test]
    fn hyp_socket_connect_write_read_close_and_cache_after_ack() {
        let dir = std::env::temp_dir();
        let sock_path = dir.join(std::format!(
            "patina-sdk-test-{}-{}.sock",
            std::process::id(),
            1u64
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let conns_srv = Arc::clone(&conns);

        let srv = std::thread::spawn(move || {
            let mut seen = Vec::new();
            // Request 1: reject with error; Request 2 & 3: accept.
            for idx in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                conns_srv.fetch_add(1, Ordering::SeqCst);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                seen.push(line);
                if idx == 0 {
                    stream.write_all(b"{\"error\":\"busy\"}\n").unwrap();
                } else {
                    stream.write_all(b"{\"accepted\":true}\n").unwrap();
                }
                stream.flush().unwrap();
            }
            seen
        });

        let cache = std_hooks::RegCache::new();
        let entry = std_hooks::RegEntry {
            kind: InlineKind::Always,
            deadline_ns: 0,
        };
        let mut msg = Text::new();
        format_register_json(&mut msg, "inv.a", InlineKind::Always, 0, true);

        // First request rejected -> NOT cached.
        assert_eq!(
            std_hooks::hyp_send_to(&sock_path, msg.as_bytes()),
            Err(RegisterError::Rejected)
        );
        assert!(matches!(
            cache.check("inv.a", entry),
            std_hooks::CacheLookup::Miss
        ));

        // Second request accepted -> cached.
        assert_eq!(std_hooks::hyp_send_to(&sock_path, msg.as_bytes()), Ok(()));
        assert_eq!(cache.insert_after_ack("inv.a", entry), Ok(()));
        assert!(matches!(
            cache.check("inv.a", entry),
            std_hooks::CacheLookup::Hit
        ));

        // Conflicting re-registration rejected by cache without hitting socket.
        let conflict = std_hooks::RegEntry {
            kind: InlineKind::Deadline,
            deadline_ns: 1000,
        };
        assert!(matches!(
            cache.check("inv.a", conflict),
            std_hooks::CacheLookup::Conflict
        ));
        assert_eq!(
            cache.insert_after_ack("inv.a", conflict),
            Err(RegisterError::Conflict)
        );

        // Third request: deadline registration includes `deadline_ns`.
        let mut dl_msg = Text::new();
        format_register_json(&mut dl_msg, "dl.b", InlineKind::Deadline, 5_000_000, true);
        assert_eq!(
            std_hooks::hyp_send_to(&sock_path, dl_msg.as_bytes()),
            Ok(())
        );

        let received = srv.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
        assert_eq!(conns.load(Ordering::SeqCst), 3);
        assert!(!received[0].contains("deadline_ns"));
        assert!(!received[1].contains("deadline_ns"));
        assert!(received[2].contains("\"deadline_ns\":5000000"));
    }

    #[test]
    fn parse_hyp_ack_variants() {
        assert_eq!(std_hooks::parse_hyp_ack("{\"accepted\":true}\n"), Ok(()));
        assert_eq!(std_hooks::parse_hyp_ack("{\"accepted\": true}"), Ok(()));
        assert_eq!(
            std_hooks::parse_hyp_ack("{\"accepted\":false}"),
            Err(RegisterError::Rejected)
        );
        assert_eq!(
            std_hooks::parse_hyp_ack("{\"error\":\"conflict\"}"),
            Err(RegisterError::Rejected)
        );
        assert_eq!(
            std_hooks::parse_hyp_ack("not json"),
            Err(RegisterError::Rejected)
        );
    }
}
