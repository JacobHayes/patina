//! The wire: one reserved system call (`sdk/c/patina.h` in the Patina repository is the
//! reference) and the per-site byte that keeps passing assertions to one load.

use core::fmt;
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
const OP_QUIET_BEGIN: u64 = 13;
const OP_QUIET_END: u64 = 14;

pub const KIND_ALWAYS: u8 = 1;
pub const KIND_SOMETIMES: u8 = 2;
pub const KIND_REACHABLE: u8 = 3;
pub const KIND_BUGGIFY: u8 = 4;
pub const KIND_KNOB: u8 = 5;
pub const KIND_DELAY: u8 = 6;
pub const KIND_UNREACHABLE: u8 = 7;

const NEVER: i64 = 2;
const HDR: usize = 32;
const LABEL_MAX: usize = 255;
const TEXT_MAX: usize = 4096;

/// Process state: 0 not asked yet, else `ASKED` plus `ON` (under Patina) and `BUGGIFY`.
static STATE: AtomicU8 = AtomicU8::new(0);
const ASKED: u8 = 1;
const ON: u8 = 2;
const BUGGIFY: u8 = 4;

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
    let s = ASKED
        | if ok { ON } else { 0 }
        | if ok && r & HELLO_BUGGIFY != 0 {
            BUGGIFY
        } else {
            0
        };
    STATE.store(s, Relaxed);
    s
}

/// Whether this process runs under Patina.
pub fn is_simulated() -> bool {
    state() & ON != 0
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
    #[cfg(feature = "enforce")]
    fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes())
            .expect("Text::write_str only writes UTF-8 sliced at char boundaries")
    }
}

#[cfg(feature = "enforce")]
#[cold]
#[inline(never)]
#[track_caller]
fn enforce_panic(label: &str, detail: impl FnOnce(&mut Text)) -> ! {
    let mut t = Text::new();
    detail(&mut t);
    enforce_panic_str(label, t.as_str());
}

#[cfg(feature = "enforce")]
#[cold]
#[inline(never)]
#[track_caller]
fn enforce_panic_str(label: &str, detail: &str) -> ! {
    if detail.is_empty() {
        panic!("patina invariant violated: {label}");
    } else {
        panic!("patina invariant violated: {label}: {detail}");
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
    #[track_caller]
    pub fn always(&self, cond: bool, label: &str, detail: impl FnOnce(&mut Text)) {
        if cond && self.0.load(Relaxed) & EVAL != 0 {
            return;
        }
        self.report(KIND_ALWAYS, cond, label, detail);
    }

    /// A point that must not be reached was reached.
    #[inline]
    #[track_caller]
    pub fn unreachable(&self, label: &str, detail: impl FnOnce(&mut Text)) {
        self.report(KIND_UNREACHABLE, false, label, detail);
    }

    #[inline]
    pub fn sometimes(&self, cond: bool, label: &str) {
        if self.0.load(Relaxed) & if cond { HELD } else { EVAL } != 0 {
            return;
        }
        self.report(KIND_SOMETIMES, cond, label, |_| {});
    }

    #[inline]
    pub fn reachable(&self, label: &str) {
        if self.0.load(Relaxed) & EVAL != 0 {
            return;
        }
        self.report(KIND_REACHABLE, true, label, |_| {});
    }

    #[cold]
    #[inline(never)]
    #[track_caller]
    fn report(&self, kind: u8, cond: bool, label: &str, detail: impl FnOnce(&mut Text)) {
        if state() & ON == 0 {
            self.0.store(ALL, Relaxed);
            #[cfg(feature = "enforce")]
            if !cond && matches!(kind, KIND_ALWAYS | KIND_UNREACHABLE) {
                enforce_panic(label, detail);
            }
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
#[track_caller]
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
    } else {
        #[cfg(feature = "enforce")]
        enforce_panic_str(label, detail);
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
