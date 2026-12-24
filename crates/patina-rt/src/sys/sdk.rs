//! The SDK channel (`proto::sdk`), answered here under the turn. Decisions are keyed draws of
//! the seed and the label; the site table is shared by every process of the run (it sits in
//! the control region) and read by the launcher after the run. The payload's hash is the trap
//! record's `in_hash`, so replay compares every label, condition and answer; the label (and a
//! mark's text) follows the trap record in clear (`proto::RecKind::Str`).

use super::*;
use crate::path::Global;
use crate::state::thread;
use proto::ctl::Op;
use proto::layout::PAGE;
use proto::rec::{STR_LABEL, STR_TEXT};
use proto::sdk::*;

const MAX_LEN: usize = HDR_LEN + LABEL_MAX + TEXT_MAX;

/// The last SDK trap's payload hash and strings, copied from the payload the handler read and
/// taken by `log::trap` for that trap's records. Set after the call is served (a `delay` gives
/// up the turn while it is served) and taken before the turn is given up again.
struct Last {
    hash: u64,
    /// Strings to write: none for a call whose payload was refused.
    set: bool,
    label: [u8; LABEL_MAX],
    label_len: usize,
    text: [u8; TEXT_MAX],
    text_len: usize,
}

static LAST: Global<Last> = Global::new(Last {
    hash: 0,
    set: false,
    label: [0; LABEL_MAX],
    label_len: 0,
    text: [0; TEXT_MAX],
    text_len: 0,
});

/// Keep the trap's hash, its label and (for a mark) its text.
fn keep(hash: u64, label: &[u8], text: &[u8]) {
    let l = LAST.get();
    l.hash = hash;
    l.set = true;
    l.label_len = label.len().min(LABEL_MAX);
    l.label[..l.label_len].copy_from_slice(&label[..l.label_len]);
    l.text_len = text.len().min(TEXT_MAX);
    l.text[..l.text_len].copy_from_slice(&text[..l.text_len]);
}

pub fn take_hash() -> u64 {
    core::mem::take(&mut LAST.get().hash)
}

/// Append the strings of the trap just recorded (`log::trap`, after its record).
pub fn log_strings() {
    let l = LAST.get();
    if !core::mem::take(&mut l.set) {
        return;
    }
    crate::log::strs(STR_LABEL, &l.label[..l.label_len], false);
    if l.text_len > 0 {
        crate::log::strs(STR_TEXT, &l.text[..l.text_len], false);
    }
}

fn tab() -> &'static mut SdkTab {
    unsafe { SdkTab::at(crate::state::ctl_base()) }
}

/// This machine's fault-point settings: the run's (main's), or the machine's own.
fn cfg() -> SdkCfg {
    match crate::state::machine() {
        0 => tab().cfg,
        k => {
            unsafe { proto::machine::MachineTab::at(crate::state::ctl_base()) }.sdk
                [k.min(proto::machine::MAX_MACHINES - 1)]
        }
    }
}

/// Copy guest memory with the kernel's checks: a bad pointer is `EFAULT`, never a fault in the
/// runtime.
fn vm(nr: u64, local: *mut u8, remote: u64, len: usize) -> Result<(), i64> {
    // The kernel's checks pass the runtime's own memory; the program's view of it is a hole.
    if crate::guest::in_region(remote, len as u64) {
        return Err(-e::EFAULT);
    }
    let l = [local as u64, len as u64];
    let r = [remote, len as u64];
    let n = unsafe {
        let pid = sc0(proto::nr::GETPID) as u64;
        sc6(nr, pid, l.as_ptr() as u64, 1, r.as_ptr() as u64, 1, 0)
    };
    if n == len as i64 {
        Ok(())
    } else {
        Err(-e::EFAULT)
    }
}

/// Zero-perturbation fast path for SDK quiet-region delimiters (`OP_QUIET_BEGIN`, `OP_QUIET_END`)
/// and structured rule telemetry (`OP_EVENT`, `OP_REGISTER`). Returns `Some(ret)` when served
/// passively without perturbing `CELL`, `seq`, `vclock_ns`, `log_hash`, or scheduling; returns
/// `None` for all boundary-logged core SDK calls (`OP_HELLO`, `OP_DECLARE`, `OP_ASSERT`,
/// `OP_MARK`, fault points, `OP_CONTROL`, `OP_COMPUTE_*`) and failing `OP_EVENT` assertions in
/// `SDK_ALWAYS_STOP` mode.
pub fn try_passive(frame: &crate::arch::Frame) -> Option<i64> {
    let [op, ptr, len, ..] = frame.args();
    match op {
        OP_QUIET_BEGIN => {
            crate::compute::quiet_begin();
            Some(0)
        }
        OP_QUIET_END => {
            crate::compute::quiet_end();
            Some(0)
        }
        OP_EVENT | OP_REGISTER => {
            let mut buf = [0u8; MAX_LEN];
            let h = match payload(ptr, len, &mut buf) {
                Ok(h) => h,
                Err(e) => {
                    crate::log::passive_sdk(op, ptr, len, e, 0, b"invalid", b"");
                    return Some(e);
                }
            };
            if op == OP_EVENT && fails(&h) && cfg().always_mode != SDK_ALWAYS_RECORD {
                // Failing invariant in Stop mode: fall through to normal path so `charge` +
                // `violation` writes the final trap record and halts via `Op::SdkViolation`.
                return None;
            }
            let n = len as usize;
            let (label, text) = buf[HDR_LEN..n].split_at(h.label_len);
            let r = serve_passive(op, &h, label, text);
            let hash = proto::rec::hash_bytes(op, &buf[..n]);
            crate::log::passive_sdk(op, ptr, len, r, hash, label, text);
            Some(r)
        }
        _ => None,
    }
}

fn serve_passive(op: u64, h: &Hdr, label: &[u8], text: &[u8]) -> i64 {
    let want = match op {
        OP_EVENT => matches!(
            h.kind,
            KIND_EVENT
                | KIND_ALWAYS
                | KIND_SOMETIMES
                | KIND_REACHABLE
                | KIND_UNREACHABLE
                | KIND_DEADLINE
        ),
        OP_REGISTER => matches!(
            h.kind,
            KIND_ALWAYS | KIND_SOMETIMES | KIND_REACHABLE | KIND_UNREACHABLE | KIND_DEADLINE
        ),
        _ => false,
    };
    if !want {
        return -e::EINVAL;
    }
    if op == OP_EVENT && matches!(h.kind, KIND_EVENT | KIND_DEADLINE) {
        return 0;
    }
    let t = tab();
    let machine = crate::state::machine() as u8;
    let Some(s) = t.site_on(h.kind, label, machine) else {
        if op == OP_EVENT && fails(h) {
            record_violation(t, label, text);
        }
        return 0;
    };
    match op {
        OP_REGISTER => 0,
        OP_EVENT => {
            s.evaluated += 1;
            let failed = fails(h);
            s.held += (h.kind == KIND_REACHABLE || (h.cond != 0 && !failed)) as u64;
            if failed {
                s.failed += 1;
                record_violation(t, label, text);
            }
            0
        }
        _ => -e::EINVAL,
    }
}
pub fn handle(call: &mut dyn Call) -> Action {
    let (op, ptr, len) = (call.arg(0), call.arg(1), call.arg(2));
    let r = match op {
        OP_QUIET_BEGIN => {
            crate::compute::quiet_begin();
            0
        }
        OP_QUIET_END => {
            crate::compute::quiet_end();
            0
        }
        OP_HELLO => {
            let b = if cfg().buggify != BUGGIFY_OFF {
                HELLO_BUGGIFY
            } else {
                0
            };
            (VERSION | b) as i64
        }
        OP_ASSERT..=OP_DECLARE | OP_EVENT | OP_REGISTER => {
            let mut buf = [0u8; MAX_LEN];
            match payload(ptr, len, &mut buf) {
                Ok(h) => {
                    let n = len as usize;
                    let r = serve(call, op, &h, &mut buf[..n], ptr);
                    let (label, text) = buf[HDR_LEN..n].split_at(h.label_len);
                    // A mark's, event's, or inline registration's text is kept in boundary.log;
                    // an assertion's detail reaches result.json.
                    let text = if matches!(op, OP_MARK | OP_EVENT | OP_REGISTER) {
                        text
                    } else {
                        &[]
                    };
                    keep(proto::rec::hash_bytes(op, &buf[..n]), label, text);
                    r
                }
                Err(e) => e,
            }
        }
        OP_COMPUTE_HELLO => {
            let pc = call.frame().map_or(0, |f| f.pc());
            crate::compute::hello(ptr, pc)
        }
        OP_CONTROL => control(ptr, len),
        _ => -e::EINVAL,
    };
    Action::Return(r)
}

/// A control call (`proto::machine`): the words are kept for the trap's records whatever the
/// answer; a network action is the supervisor's (its decision record follows the trap's).
fn control(ptr: u64, len: u64) -> i64 {
    if len == 0 || len > TEXT_MAX as u64 {
        return -e::EINVAL;
    }
    if ptr == 0 {
        return -e::EFAULT;
    }
    let mut buf = [0u8; TEXT_MAX];
    let words = &mut buf[..len as usize];
    if let Err(e) = vm(nr::PROCESS_VM_READV, words.as_mut_ptr(), ptr, len as usize) {
        return e;
    }
    let tab = unsafe { proto::machine::MachineTab::at(crate::state::ctl_base()) };
    let r = match proto::machine::parse(words, tab, crate::state::machine()) {
        Err(r) => -r.errno,
        Ok(proto::machine::Control::Net {
            verb,
            from,
            to,
            both,
        }) => crate::sup::call_sup(Op::Net, [verb, from, to, both as u64, 0, 0]).ret,
        Ok(proto::machine::Control::Machine { verb, machine }) => {
            crate::sup::call_sup(Op::Machine, [verb, machine as u64, 0, 0, 0, 0]).ret
        }
        Ok(proto::machine::Control::Clock { machine, delta }) => {
            let v = proto::machine::CLOCK_STEP;
            crate::sup::call_sup(Op::Machine, [v, machine as u64, delta as u64, 0, 0, 0]).ret
        }
        Ok(proto::machine::Control::Settle { limit_ns }) => settle(limit_ns),
    };
    keep(
        proto::rec::hash_bytes(OP_CONTROL, words),
        CONTROL_LABEL,
        words,
    );
    r
}

/// `settle`: ask the supervisor until every machine is ready, 100 ms of virtual time apart
/// (`ctl::Op::Settle`; past the limit it ends the run). A signal the sleep would take ends the
/// wait with `-EINTR`, so that its handler runs: the SDKs and `patina ctl` ask again.
fn settle(limit_ns: u64) -> i64 {
    loop {
        let a = [thread().seq, limit_ns, 0, 0, 0, 0];
        let r = crate::sup::call_sup(Op::Settle, a).ret;
        if r != -e::EAGAIN {
            return r;
        }
        let at = ctl().vclock_ns.load(Relaxed) + proto::ctl::SETTLE_POLL_NS;
        if crate::sup::call_sup(Op::Sleep, [at, 0, 0, 0, 0, 0]).ret != 0 {
            return -e::EINTR;
        }
    }
}

fn payload(ptr: u64, len: u64, buf: &mut [u8; MAX_LEN]) -> Result<Hdr, i64> {
    if !(HDR_LEN as u64..=MAX_LEN as u64).contains(&len) {
        return Err(-e::EINVAL);
    }
    if ptr == 0 {
        return Err(-e::EFAULT);
    }
    vm(nr::PROCESS_VM_READV, buf.as_mut_ptr(), ptr, len as usize)?;
    Hdr::parse(&buf[..], len as usize).ok_or(-e::EINVAL)
}

/// Fault points stay quiet outside the run's fault window (before every machine is ready,
/// after `settle`).
fn quiet() -> bool {
    !ctl().faults.cfg.in_window(thread().seq)
}

fn serve(call: &mut dyn Call, op: u64, h: &Hdr, buf: &mut [u8], ptr: u64) -> i64 {
    let (label, text) = buf[HDR_LEN..].split_at(h.label_len);
    let t = tab();
    let machine = crate::state::machine() as u8;
    let want = match op {
        OP_ASSERT => matches!(
            h.kind,
            KIND_ALWAYS | KIND_SOMETIMES | KIND_REACHABLE | KIND_UNREACHABLE
        ),
        OP_EVENT => matches!(
            h.kind,
            KIND_EVENT
                | KIND_ALWAYS
                | KIND_SOMETIMES
                | KIND_REACHABLE
                | KIND_UNREACHABLE
                | KIND_DEADLINE
        ),
        OP_REGISTER => matches!(
            h.kind,
            KIND_ALWAYS | KIND_SOMETIMES | KIND_REACHABLE | KIND_UNREACHABLE | KIND_DEADLINE
        ),
        OP_BUGGIFY => h.kind == KIND_BUGGIFY,
        OP_KNOB => h.kind == KIND_KNOB,
        OP_DELAY => h.kind == KIND_DELAY,
        _ => true,
    };
    if !want {
        return -e::EINVAL;
    }
    if op == OP_MARK || (op == OP_EVENT && matches!(h.kind, KIND_EVENT | KIND_DEADLINE)) {
        return 0;
    }
    let cfg = cfg();
    let run_fires = t.run_fires(machine);
    let Some(s) = t.site_on(h.kind, label, machine) else {
        // Table full (counted): the call is still answered.
        return match op {
            OP_ASSERT | OP_EVENT if fails(h) => {
                record_violation(t, label, text);
                if cfg.always_mode == SDK_ALWAYS_RECORD {
                    0
                } else {
                    violation(call, op, label, text)
                }
            }
            _ => 0,
        };
    };
    match op {
        OP_DECLARE => {
            SdkTab::locate(s, text);
            0
        }
        OP_REGISTER => 0,
        OP_ASSERT | OP_EVENT => {
            s.evaluated += 1;
            let failed = fails(h);
            s.held += (h.kind == KIND_REACHABLE || (h.cond != 0 && !failed)) as u64;
            if failed {
                s.failed += 1;
                record_violation(t, label, text);
                if cfg.always_mode != SDK_ALWAYS_RECORD {
                    violation(call, op, label, text)
                }
            }
            0
        }
        OP_BUGGIFY | OP_DELAY => {
            let n = s.evaluated;
            s.evaluated += 1;
            let asked = if op == OP_BUGGIFY { h.a } else { -1 };
            let Some(rate) = cfg.rate(s.label_hash, asked) else {
                return NEVER;
            };
            if cfg.fire_capped(s.held, run_fires) {
                return NEVER;
            }
            if quiet() || !cfg.fires(s.label_hash, rate, n, s.held, run_fires) {
                return 0;
            }
            s.held += 1;
            let label_hash = s.label_hash;
            t.note_fire(machine);
            if op == OP_DELAY {
                let d = cfg.delay_ns(label_hash, n, h.a.max(0) as u64);
                let now = ctl().vclock_ns.load(Relaxed);
                crate::sup::call_sup(Op::Sleep, [now.saturating_add(d), 0, 0, 0, 0, 0]);
            }
            1
        }
        OP_KNOB => {
            s.evaluated += 1;
            let v = cfg.knob(s.label_hash, h.a, h.b, h.c);
            s.value = v;
            buf[8..16].copy_from_slice(&v.to_le_bytes());
            match vm(nr::PROCESS_VM_WRITEV, buf[8..16].as_mut_ptr(), ptr + 8, 8) {
                Ok(()) => 0,
                Err(e) => e,
            }
        }
        _ => -e::EINVAL,
    }
}

/// A failed `always`, or an `unreachable` reached.
fn fails(h: &Hdr) -> bool {
    (h.kind == KIND_ALWAYS && h.cond == 0) || h.kind == KIND_UNREACHABLE
}

/// Record a failing invariant in `SdkTab`: increments `t.violations` and keeps the first
/// violation's `label: detail` message.
fn record_violation(t: &mut SdkTab, label: &[u8], detail: &[u8]) {
    t.violations += 1;
    if t.violation_len == 0 {
        let mut n = 0;
        for part in [label, b": ", detail] {
            let k = part.len().min(t.violation.len() - n);
            t.violation[n..n + k].copy_from_slice(&part[..k]);
            n += k;
        }
        // An empty detail: the message is the label alone.
        if detail.is_empty() {
            n = label.len().min(t.violation.len());
        }
        t.violation_len = n as u64;
        t.violation_label = label.len().min(t.violation.len()) as u64;
    }
}

/// A failed `always` in `SDK_ALWAYS_STOP` mode: write the trap's boundary record and end the run.
fn violation(call: &mut dyn Call, op: u64, label: &[u8], detail: &[u8]) -> ! {
    let t = tab();
    let a = call.guest_args();
    let logged_text = if op == OP_EVENT { detail } else { &[] };
    keep(
        proto::rec::hash_bytes(op, t.violation()),
        label,
        logged_text,
    );
    crate::log::trap(&proto::table::SDK_ROW, call, 0);
    crate::sup::call_sup(Op::SdkViolation, [a[0], a[1], a[2], 0, 0, 0]);
    crate::sup::hang()
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Shdr {
    name: u32,
    typ: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
}

const SHT_NOBITS: u32 = 8;
/// Largest section read: names (`.shstrtab`) and `patina_sites`.
const NAMES_MAX: u64 = 64 << 10;
const SITES_MAX: u64 = 16 << 20;

fn pread(fd: u64, buf: *mut u8, len: u64, off: u64) -> bool {
    unsafe { sc4(proto::nr::PREAD64, fd, buf as u64, len, off) == len as i64 }
}

/// Declare the sites an image's `patina_sites` section lists (see `proto::sdk::records`). Read
/// from the file, so nothing in the guest runs and relocations do not matter. A malformed
/// section declares what it can and nothing else; it is never an error.
pub fn declare_image(fd: u64, shoff: u64, shnum: u16, shentsize: u16, shstrndx: u16) {
    if shoff == 0 || shentsize as usize != core::mem::size_of::<Shdr>() || shstrndx >= shnum {
        return;
    }
    let sh = |i: u16| -> Option<Shdr> {
        let mut s = Shdr::default();
        let n = core::mem::size_of::<Shdr>() as u64;
        pread(fd, &mut s as *mut Shdr as *mut u8, n, shoff + i as u64 * n).then_some(s)
    };
    let Some(names) = sh(shstrndx) else { return };
    if names.size > NAMES_MAX || names.size == 0 {
        return;
    }
    let Some(names_map) = map(fd, names.offset, names.size) else {
        return;
    };
    let mut found = None;
    for i in 0..shnum {
        let Some(s) = sh(i) else { break };
        let at = s.name as usize;
        let nb = names_map.bytes();
        if s.typ != SHT_NOBITS
            && at + SECTION.len() < nb.len()
            && &nb[at..at + SECTION.len()] == SECTION
            && nb[at + SECTION.len()] == 0
        {
            found = Some(s);
            break;
        }
    }
    drop(names_map);
    let Some(s) = found else { return };
    if s.size == 0 || s.size > SITES_MAX {
        return;
    }
    let Some(m) = map(fd, s.offset, s.size) else {
        return;
    };
    let t = tab();
    for (kind, label, loc) in records(m.bytes()) {
        if let Some(site) = t.site(kind, label) {
            SdkTab::locate(site, loc);
        }
    }
}

/// A private read-only mapping of part of a file, in the runtime's private region.
struct Map {
    base: u64,
    len: u64,
    skip: u64,
    size: u64,
}

impl Map {
    fn bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts((self.base + self.skip) as *const u8, self.size as usize)
        }
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        unsafe { sc2(proto::nr::MUNMAP, self.base, self.len) };
    }
}

fn map(fd: u64, off: u64, size: u64) -> Option<Map> {
    let skip = off & (PAGE - 1);
    let len = (skip + size + PAGE - 1) & !(PAGE - 1);
    let base = crate::state::priv_alloc(len, PAGE);
    let r = unsafe {
        sc6(
            proto::nr::MMAP,
            base,
            len,
            PROT_READ,
            MAP_PRIVATE | MAP_FIXED_NOREPLACE,
            fd,
            off - skip,
        )
    };
    (r as u64 == base).then_some(Map {
        base,
        len,
        skip,
        size,
    })
}
