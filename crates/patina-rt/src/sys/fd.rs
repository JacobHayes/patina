//! Descriptors and file data.

use super::fs::{after_mutation, fstat_raw, vkey, Data, FsOp};
use super::*;
use crate::state::proc;
use crate::vtime::{self, Which};
use proto::layout::{FD_HIDDEN_MIN, FD_NEVER};

fn entropy(call: &mut dyn Call, buf: u64, len: u64) -> i64 {
    set_class(call, Class::Virt);
    if buf == 0 {
        return -e::EFAULT;
    }
    super::misc::write_entropy(call.thread().seq, buf, len)
}

fn readv_entropy(call: &mut dyn Call) -> i64 {
    set_class(call, Class::Virt);
    let (iov, cnt) = (call.arg(1), call.arg(2));
    let seq = call.thread().seq;
    let mut total = 0u64;
    for i in 0..cnt.min(1024) {
        let Ok([base, len]) = get::<[u64; 2]>(iov + i * 16) else {
            return if total == 0 { -e::EFAULT } else { total as i64 };
        };
        let r = super::misc::write_entropy(seq.wrapping_add(i << 48), base, len);
        if r < 0 {
            return if total == 0 { r } else { total as i64 };
        }
        total += r as u64;
        if (r as u64) < len {
            break;
        }
    }
    total as i64
}

/// A descriptor number a call reads as a value or from a structure (no table row marks it):
/// a hidden one becomes `FD_NEVER`, which no descriptor has, so the kernel answers as for any
/// closed number, in its own order of checks. The kernel takes it as an `int`.
pub fn unhidden(v: u64) -> u64 {
    if v as i32 >= FD_HIDDEN_MIN {
        FD_NEVER as u64
    } else {
        v
    }
}

const TERMINAL_TYPE: u64 = 0x54; // 'T'
const FICLONE: u64 = 0x4004_9409;
const FICLONERANGE: u64 = 0x4020_940d;
const FIDEDUPERANGE: u64 = 0xc018_9436;
const FIONREAD: u64 = 0x541B;
const FIONBIO: u64 = 0x5421;
const FIONCLEX: u64 = 0x5450;
const FIOCLEX: u64 = 0x5451;
/// Requests numbered among the terminal ones that are not terminal requests: the kernel
/// answers them for any descriptor (`FIOASYNC`), files and directories (`FIOQSIZE`), or
/// sockets (`TIOCOUTQ` is `SIOCOUTQ` there).
const FIOASYNC: u64 = 0x5452;
const FIOQSIZE: u64 = 0x5460;
const TIOCOUTQ: u64 = 0x5411;
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFL: u64 = 4;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;
const F_OFD_SETLK: u64 = 37;
const F_OFD_SETLKW: u64 = 38;
const F_DUPFD_QUERY: u64 = 1027;
const F_DUPFD_CLOEXEC: u64 = 1030;
const F_SETPIPE_SZ: u64 = 1031;
/// Pipe capacity set at creation, so the host's pipe limits are not an input.
const PIPE_SIZE: u64 = 65_536;
use proto::abi::open::O_DIRECT;

fn ioctl(call: &mut dyn Call) -> Action {
    let req = call.arg(1) & 0xffff_ffff;
    if super::procfs::kind_of(call.arg(0) as i32 as i64).is_some()
        && (req >> 8) & 0xff != TERMINAL_TYPE
        && !matches!(req, FIONREAD | FIONBIO | FIONCLEX | FIOCLEX)
    {
        return Action::Return(-e::ENOTTY);
    }
    let fd = call.arg(0) as i32 as i64;
    match req {
        // A datagram socket's queue holds headers the guest never sees.
        FIONREAD if super::inet::dgram_idx(fd).is_some() => {
            let i = super::inet::dgram_idx(fd).unwrap();
            Action::Return(super::udp::fionread(fd, i, call.arg(2)))
        }
        // The source descriptor of a clone and the destinations of a dedupe are values (in a
        // register or a structure) the table row does not mark.
        FICLONE | FICLONERANGE | FIDEDUPERANGE => {
            set_class(call, Class::Pass);
            Action::Return(clone_like(call, req))
        }
        FIONBIO => {
            set_class(call, Class::Pass);
            let r = raw(call);
            host_check(call, r);
            if r >= 0 {
                crate::state::bump_fl_gen();
            }
            Action::Return(r)
        }
        // The requests listed with their arguments (`proto::table::cmds::IOCTL`): FIONREAD,
        // FIONBIO, FIONCLEX, FIOCLEX, and those whose answer is a function of the file on a
        // sandbox or host-stable filesystem.
        r if proto::table::cmds::ioctl(r).is_some() => {
            set_class(call, Class::Pass);
            pass(call)
        }
        _ if (req >> 8) & 0xff == TERMINAL_TYPE
            && req != FIOASYNC
            && req != FIOQSIZE
            && !(req == TIOCOUTQ && super::unixsock::is_socket(call.arg(0))) =>
        {
            // No terminal exists in the sandbox: a valid descriptor answers ENOTTY.
            let ok = unsafe { sc2(nr::FCNTL, call.arg(0), F_GETFD) };
            Action::Return(if ok < 0 { ok } else { -e::ENOTTY })
        }
        _ => {
            // Any other request: refused as a kernel without it would (ENOTTY), on a
            // valid descriptor.
            let ok = unsafe { sc2(nr::FCNTL, call.arg(0), F_GETFD) };
            if ok < 0 {
                return Action::Return(ok);
            }
            Action::Return(refuse_request(call, b"ioctl", req, true, -e::ENOTTY))
        }
    }
}

/// `FICLONE`, `FICLONERANGE`, `FIDEDUPERANGE` with each descriptor they read `unhidden`. A
/// clone checks its source right after reading it (the kernel's `ioctl_file_clone`), so a
/// hidden one is `EBADF` there; a dedupe answers each destination in its own status, so a
/// hidden one is set to `FD_NEVER` for the call and put back after it (the kernel copies the
/// whole structure back). A structure the program cannot read is left to the kernel's `EFAULT`.
fn clone_like(call: &mut dyn Call, req: u64) -> i64 {
    let [fd, _, arg, ..] = args(call);
    let r = match req {
        FICLONE => unsafe { sc3(nr::IOCTL, fd, req, unhidden(arg)) },
        // `struct file_clone_range`: `src_fd` first.
        FICLONERANGE => match get::<u64>(arg) {
            Ok(v) if unhidden(v) != v => {
                // The destination is checked first (an `EBADF` too, for a closed one).
                let ok = unsafe { sc2(nr::FCNTL, fd, F_GETFD) };
                if ok < 0 {
                    ok
                } else {
                    -e::EBADF
                }
            }
            _ => unsafe { sc3(nr::IOCTL, fd, req, arg) },
        },
        _ => {
            // `struct file_dedupe_range`: `dest_count` at 16, then 32-byte records from 24,
            // each starting with `dest_fd`; the kernel takes at most a page of them.
            // A structure it cannot write back is the kernel's `EFAULT` too, after the work:
            // that is answered without the call.
            let mut at = [(0u64, 0u64); 128];
            let mut n = 0;
            let mut fault = false;
            let count = get::<u16>(arg + 16).map_or(0, |c| c as u64);
            for i in 0..count.min(at.len() as u64) {
                let p = arg + 24 + 32 * i;
                match get::<u64>(p) {
                    Ok(v) if unhidden(v) != v => {
                        if put(p, unhidden(v)).is_err() {
                            fault = true;
                            break;
                        }
                        at[n] = (p, v);
                        n += 1;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            let r = if fault {
                -e::EFAULT
            } else {
                unsafe { sc3(nr::IOCTL, fd, req, arg) }
            };
            for &(p, v) in &at[..n] {
                let _ = put(p, v);
            }
            r
        }
    };
    host_check(call, r);
    r
}

/// Carry the per-descriptor marks (entropy, synthesised /proc file) to a duplicate.
fn copy_marks(src: i64, dst: i64) {
    let u = proc().is_urandom(src);
    proc().set_urandom(dst, u);
    proc().copy_fd_meta(src, dst);
    super::procfs::mark(dst, super::procfs::kind_of(src));
    super::timerfd::copy(src, dst);
    super::signalfd::copy(src, dst);
    crate::oplog::dup_fd(src, dst);
}

fn clear_marks(fd: i64) {
    crate::oplog::closed_fd(fd);
    proc().set_urandom(fd, false);
    proc().clear_fd_meta(fd);
    super::procfs::mark(fd, None);
    super::timerfd::closed(fd);
    super::signalfd::closed(fd);
}

fn dup_like(call: &mut dyn Call) -> i64 {
    let src = call.arg(0) as i32 as i64;
    if super::procfs::vfork_dir(src) {
        return -e::EACCES;
    }
    // dup2/dup3 over a wire socket may close its last reference.
    let over = if call.nr() != nr::DUP && call.arg(0) != call.arg(1) {
        super::inet::wire_idx(call.arg(1) as i32 as i64)
    } else {
        None
    };
    let r = raw(call);
    if r >= 0 {
        if let Some(i) = over {
            super::inet::mark(i);
        }
    }
    host_check(call, r);
    if r >= 0 {
        copy_marks(src, r);
        if call.nr() != nr::DUP {
            super::io::bump(); // dup2/dup3 closed whatever was at the target number
        }
    }
    r
}

/// fcntl: descriptor flags and duplication pass; blocking lock requests become
/// one non-blocking attempt (a lock held elsewhere is blocking I/O's park); O_DIRECT is dropped.
fn fcntl(call: &mut dyn Call) -> i64 {
    let [fd, cmd, arg, ..] = args(call);
    // The commands let through are those listed with their arguments
    // (`proto::table::cmds::FCNTL`); any other answers EINVAL, as an unknown command does.
    if proto::table::cmds::fcntl(cmd).is_none() {
        return refuse_request(call, b"fcntl", cmd, false, -e::EINVAL);
    }
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            // The kernel takes the lowest number as an `int`.
            if arg as i32 >= FD_HIDDEN_MIN {
                return -e::EINVAL;
            }
            if super::procfs::vfork_dir(fd as i32 as i64) {
                return -e::EACCES;
            }
            let r = raw(call);
            host_check(call, r);
            if r >= 0 {
                copy_marks(fd as i32 as i64, r);
            }
            r
        }
        // Its argument is another descriptor, a value the table row does not mark: a hidden one
        // is closed to the program.
        F_DUPFD_QUERY => {
            let r = unsafe { sc3(nr::FCNTL, fd, cmd, unhidden(arg)) };
            host_check(call, r);
            r
        }
        F_SETFL if arg & O_DIRECT != 0 => {
            crate::path::refuse(b"O_DIRECT");
            let r = unsafe { sc3(nr::FCNTL, fd, cmd, arg & !O_DIRECT) };
            if r >= 0 {
                crate::state::bump_fl_gen();
            }
            r
        }
        F_SETFL => {
            let r = raw(call);
            host_check(call, r);
            if r >= 0 {
                crate::state::bump_fl_gen();
            }
            r
        }
        F_SETLKW | F_OFD_SETLKW | F_SETLK | F_OFD_SETLK => super::lock::fcntl_lock(fd, cmd, arg),
        F_SETPIPE_SZ => {
            let r = raw(call);
            host_check(call, r);
            if r == -e::EPERM && arg <= 1 << 20 {
                // Below the default pipe-max-size, EPERM means the host user's pipe page
                // accounting is over its soft limit (see pipe creation).
                crate::sup::host_error(r, call.nr(), proto::ctl::HE_HOST_LIMIT);
            }
            if r >= 0 {
                super::io::bump(); // capacity changes writability
            }
            r
        }
        // The others: descriptor and status flags, F_GETLK, F_OFD_GETLK, pipe size, seals,
        // write-life hints.
        _ => {
            let r = raw(call);
            host_check(call, r);
            r
        }
    }
}

/// close_range never reaches the hidden descriptors.
fn close_range(call: &mut dyn Call) -> i64 {
    let [first, last, flags, ..] = args(call);
    let max = FD_HIDDEN_MIN as u64 - 1;
    if first > last {
        return -e::EINVAL;
    }
    if first > max {
        return 0;
    }
    let last = last.min(max);
    let r = unsafe { sc3(nr::CLOSE_RANGE, first, last, flags) };
    const CLOSE_RANGE_CLOEXEC: u64 = 4;
    if r == 0 && flags & CLOSE_RANGE_CLOEXEC == 0 {
        for fd in first..=last {
            clear_marks(fd as i64);
        }
        super::inet::mark_all();
        super::io::bump();
    }
    r
}

/// After a successful write-like call on `fd`: file times and the operation record.
fn wrote(call_nr: u64, fd: i64, offset: Option<u64>, len: i64, data: Data) -> i64 {
    wrote_ex(call_nr, fd, offset, len, data, None, 0)
}

/// `append`: Some(true) the call wrote at the end (`RWF_APPEND`), Some(false) at its offset
/// (`RWF_NOAPPEND`), None as the descriptor's `O_APPEND` says. `rwf`: `pwritev2`'s flags.
/// Returns 0, or the error of the sync an `O_SYNC`/`O_DSYNC` description (or `RWF_SYNC`,
/// `RWF_DSYNC`) makes after the write, which is then the call's result.
fn wrote_ex(
    call_nr: u64,
    fd: i64,
    offset: Option<u64>,
    len: i64,
    data: Data,
    append: Option<bool>,
    rwf: u64,
) -> i64 {
    if len <= 0 {
        return 0;
    }
    let p = proc();
    let meta = match p.get_fd_meta(fd) {
        Some(m) if m.flags & crate::state::META_STAT != 0 => m,
        _ => {
            let Some(st) = fstat_raw(fd) else { return 0 };
            let work = crate::path::is_work(st.dev());
            let vk = vkey(&st);
            p.cache_fd_stat(fd, &st, work, vk)
        }
    };
    if meta.flags & crate::state::META_HAS_VKEY != 0 {
        let nlink_pos = meta.flags & crate::state::META_NLINK_POS != 0
            && meta.unlink_gen == ctl().unlink_gen.load(Relaxed);
        if nlink_pos {
            vtime::touch_with_names(meta.vkey, Which::Modify, 0);
        } else if let Some(st) = fstat_raw(fd) {
            if st.nlink() == 0 {
                vtime::touch_with_names(meta.vkey, Which::Modify, meta.dev);
            } else {
                vtime::touch_with_names(meta.vkey, Which::Modify, 0);
                p.mark_fd_nlink_pos(fd);
            }
        } else {
            vtime::touch(meta.vkey, Which::Modify);
        }
    }
    if meta.flags & crate::state::META_WORK == 0 {
        return 0;
    }
    // O_APPEND (or RWF_APPEND): the kernel wrote at the end, whatever the offset said.
    const O_APPEND: i64 = 0o2000;
    let fl = p.get_fd_fl(fd);
    let append = append.unwrap_or(fl >= 0 && fl & O_APPEND != 0);
    let offset = if append {
        let Some(st) = fstat_raw(fd) else { return 0 };
        Some((st.size() as i64 - len).max(0) as u64)
    } else {
        offset
    };
    let off = offset.unwrap_or_else(|| {
        let pos = unsafe { sc3(nr::LSEEK, fd as u64, 0, 1) }; // lseek(fd, 0, SEEK_CUR)
        (pos - len).max(0) as u64
    });
    after_mutation(&FsOp::Write {
        ino: meta.ino,
        offset: off,
        len: len as u64,
        data,
    });
    if meta.flags & crate::state::META_REG == 0 {
        return 0;
    }
    crate::oplog::write_sync(call_nr, fd, meta.ino, fl.max(0), rwf)
}

const RWF_NOWAIT: u64 = 8;

fn write_call(call: &mut dyn Call) -> i64 {
    let nr = call.nr();
    let mut a = args(call);
    if nr == nr::PWRITEV2 || nr == nr::PREADV2 {
        // preadv2/pwritev2: RWF_NOWAIT from the guest would expose page-cache state.
        a[5] &= !RWF_NOWAIT;
    }
    let fd = a[0] as i32 as i64;
    // Stores another process (or this one) made through a mapping of the pages written are
    // logged before the write's own record. The program's iovecs and offset are read
    // fault-safe, as the kernel has not checked them yet; one it will refuse writes nothing.
    const RWF_APPEND: u64 = 0x10;
    const RWF_NOAPPEND: u64 = 0x20;
    let v2_append = if a[5] & RWF_APPEND != 0 {
        Some(true)
    } else if a[5] & RWF_NOAPPEND != 0 {
        Some(false)
    } else {
        None
    };
    if crate::oplog::shadows_in_use() {
        use crate::oplog::{before_write, iov_bytes};
        match nr {
            nr::WRITE => before_write(fd, None, a[2], None),
            nr::PWRITE64 => before_write(fd, Some(a[3]), a[2], None),
            nr::WRITEV => {
                if let Some(n) = iov_bytes(a[1], a[2]) {
                    before_write(fd, None, n, None)
                }
            }
            nr::PWRITEV => {
                if let Some(n) = iov_bytes(a[1], a[2]) {
                    before_write(fd, Some(a[3]), n, None)
                }
            }
            nr::PWRITEV2 => {
                if let Some(n) = iov_bytes(a[1], a[2]) {
                    before_write(fd, (a[3] as i64 != -1).then_some(a[3]), n, v2_append)
                }
            }
            nr::COPY_FILE_RANGE => {
                let off = if a[3] == 0 {
                    Some(None)
                } else {
                    crate::guest::get::<u64>(a[3]).ok().map(Some)
                };
                if let Some(off) = off {
                    before_write(a[2] as i32 as i64, off, a[4], None)
                }
            }
            nr::SENDFILE => before_write(fd, None, a[3], None),
            _ => {}
        }
    }
    let r = unsafe { sc6(nr, a[0], a[1], a[2], a[3], a[4], a[5]) };
    host_check(call, r);
    let synced = match nr {
        nr::WRITE => wrote(nr, fd, None, r, Data::Buf(a[1])),
        nr::PWRITE64 => wrote(nr, fd, Some(a[3]), r, Data::Buf(a[1])),
        nr::WRITEV => wrote(nr, fd, None, r, Data::Iov(a[1], a[2])),
        nr::PWRITEV => wrote(nr, fd, Some(a[3]), r, Data::Iov(a[1], a[2])),
        nr::PWRITEV2 => wrote_ex(
            nr,
            fd,
            if a[3] as i64 == -1 { None } else { Some(a[3]) },
            r,
            Data::Iov(a[1], a[2]),
            v2_append,
            a[5],
        ),
        // copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)
        nr::COPY_FILE_RANGE => {
            let off = if a[3] != 0 {
                Some(unsafe { *(a[3] as *const u64) }.wrapping_sub(r.max(0) as u64))
            } else {
                None
            };
            wrote(
                nr,
                a[2] as i32 as i64,
                off,
                r,
                Data::InFile(a[2] as i32 as i64),
            )
        }
        // sendfile(out_fd, in_fd, offset, count)
        nr::SENDFILE => wrote(nr, fd, None, r, Data::InFile(fd)),
        _ => 0,
    };
    if synced < 0 {
        synced
    } else {
        r
    }
}

/// copy_file_range and sendfile pass between files that cannot block; with a pipe,
/// socket or anonymous object on either side they answer EINVAL (programs fall back to
/// read and write, which are attempts), and the refusal is listed in the outcome.
fn file_to_file(call: &mut dyn Call) -> i64 {
    if call.nr() == nr::SENDFILE {
        if let Some(i) = super::inet::wire_idx(call.arg(0) as i32 as i64) {
            if !super::io::can_block(super::io::kind_of(call.arg(1) as i32 as i64)) {
                set_class(call, Class::Attempt);
                return super::inet::sendfile(call, i); // sendfile to a wire socket
            }
        }
    }
    let (a, b) = match call.nr() {
        nr::COPY_FILE_RANGE => (call.arg(0), call.arg(2)),
        _ => (call.arg(1), call.arg(0)),
    };
    for fd in [a, b] {
        if super::io::can_block(super::io::kind_of(fd as i32 as i64)) {
            ctl().note_denied(call.nr());
            set_class(call, Class::Deny(e::EINVAL as i32));
            return -e::EINVAL;
        }
    }
    write_call(call)
}

/// splice, tee, vmsplice: SPLICE_F_NONBLOCK attempts plus park (`io::splice`).
fn splice(call: &mut dyn Call) -> i64 {
    let a = args(call);
    let r = super::io::splice(call);
    host_check(call, r);
    if call.nr() == nr::SPLICE && r > 0 {
        let out = a[2] as i32 as i64;
        let off = if a[3] != 0 {
            Some(unsafe { *(a[3] as *const u64) }.wrapping_sub(r as u64))
        } else {
            None
        };
        if fstat_raw(out).is_some_and(|st| st.mode() & 0o170000 == 0o100000) {
            let synced = wrote(nr::SPLICE, out, off, r, Data::InFile(out));
            if synced < 0 {
                return synced;
            }
        }
    }
    r
}

/// fsync family: durability is the tracker's; the kernel call would do nothing on tmpfs.
fn sync_call(call: &mut dyn Call) -> i64 {
    set_class(call, Class::Virt);
    crate::oplog::sync_call(call.nr(), args(call))
}

pub fn handle(call: &mut dyn Call) -> Action {
    let fd = call.arg(0) as i32 as i64;
    if matches!(
        call.nr(),
        nr::READ | nr::WRITE | nr::READV | nr::WRITEV | nr::PREADV2 | nr::PWRITEV2
    ) {
        // Attempt rows; on files, directories and devices they are plain passes.
        set_class(call, Class::Pass);
    }
    let (a1, a2) = (call.arg(1), call.arg(2));
    let r = match call.nr() {
        nr::READ if proc().is_urandom(fd) => entropy(call, a1, a2),
        nr::PREAD64 if proc().is_urandom(fd) => entropy(call, a1, a2),
        nr::READV | nr::PREADV | nr::PREADV2 if proc().is_urandom(fd) => readv_entropy(call),
        nr::CLOSE => {
            let kind = proc().get_fd_kind(fd);
            let ino = crate::oplog::before_close(fd);
            let wire = super::inet::wire_idx(fd);
            let r = raw(call);
            if let (0, Some(i)) = (r, wire) {
                super::inet::mark(i); // the last close shows as EOF at the hidden end
            }
            if let (0, Some(ino)) = (r, ino) {
                crate::oplog::closed(ino);
            }
            if r == 0 {
                clear_marks(fd);
                // Closing a known-plain regular file can only release flock/fcntl locks;
                // skip bumping the global I/O generation when no thread is parked on a lock.
                if kind != 1 || ctl().io.lock_waiters.load(Relaxed) != 0 {
                    super::io::bump();
                }
            } else if r != -e::EBADF {
                proc().clear_fd_meta(fd);
            }
            r
        }
        nr::DUP | nr::DUP2 | nr::DUP3 => dup_like(call),
        nr::FCNTL => fcntl(call),
        nr::FLOCK => super::lock::flock(call),
        nr::CLOSE_RANGE => close_range(call),
        nr::IOCTL => return ioctl(call),
        nr::POLL | nr::PPOLL => super::poll::poll(call),
        nr::SELECT | nr::PSELECT6 => super::poll::select(call),
        nr::EPOLL_WAIT | nr::EPOLL_PWAIT | nr::EPOLL_PWAIT2 => super::poll::epoll_wait(call),
        nr::EPOLL_CTL => super::poll::epoll_ctl(call),
        nr::TIMERFD_CREATE | nr::TIMERFD_SETTIME | nr::TIMERFD_GETTIME => {
            super::timerfd::handle(call)
        }
        nr::READ | nr::READV if super::signalfd::is_signalfd(fd) => super::signalfd::read(call, fd),
        nr::PREADV2 if super::signalfd::is_signalfd(fd) && call.arg(3) as i64 == -1 => {
            super::signalfd::read(call, fd)
        }
        nr::READ | nr::WRITE | nr::READV | nr::WRITEV | nr::PREADV2 | nr::PWRITEV2 => {
            if let Some(k) = super::io::kind_of(fd).filter(|&k| super::io::can_block(Some(k))) {
                match (k, super::inet::wire_idx(fd)) {
                    (super::io::Kind::Sock, Some(i)) => super::inet::rw(call, i),
                    _ => super::io::rw(call, k),
                }
            } else {
                match call.nr() {
                    nr::WRITE | nr::WRITEV | nr::PWRITEV2 => write_call(call),
                    nr::PREADV2 => {
                        let mut a = args(call);
                        a[5] &= !RWF_NOWAIT;
                        let r = unsafe { sc6(nr::PREADV2, a[0], a[1], a[2], a[3], a[4], a[5]) };
                        host_check(call, r);
                        r
                    }
                    _ => {
                        let r = raw(call);
                        host_check(call, r);
                        r
                    }
                }
            }
        }
        nr::PWRITE64 | nr::PWRITEV => write_call(call),
        nr::COPY_FILE_RANGE | nr::SENDFILE => file_to_file(call),
        nr::SPLICE | nr::TEE | nr::VMSPLICE => splice(call),
        nr::FSYNC | nr::FDATASYNC | nr::SYNC | nr::SYNCFS | nr::SYNC_FILE_RANGE => sync_call(call),
        nr::FTRUNCATE
        | nr::FALLOCATE
        | nr::FCHMOD
        | nr::FCHOWN
        | nr::FSETXATTR
        | nr::FREMOVEXATTR => {
            let r = raw(call);
            host_check(call, r);
            super::fs::fd_mutation(call, r);
            r
        }
        nr::PIPE | nr::PIPE2 => {
            let r = raw(call);
            host_check(call, r);
            if r == 0 {
                if let Ok(p) = get::<[i32; 2]>(call.arg(0)) {
                    let sz = unsafe { sc3(nr::FCNTL, p[0] as u64, F_SETPIPE_SZ, PIPE_SIZE) };
                    if sz != PIPE_SIZE as i64 {
                        // The kernel accounts pipe pages per host user (every process of the
                        // launching user, other sandboxes included); past pipe-user-pages-soft a new
                        // pipe gets 2 pages and cannot grow. Not a sandbox answer.
                        crate::sup::host_error(
                            if sz < 0 { sz } else { -e::EPERM },
                            call.nr(),
                            proto::ctl::HE_HOST_LIMIT,
                        );
                    }
                }
            }
            r
        }
        nr::EVENTFD | nr::EVENTFD2 | nr::MEMFD_CREATE | nr::EPOLL_CREATE | nr::EPOLL_CREATE1 => {
            let r = raw(call);
            host_check(call, r);
            r
        }
        nr::PREAD64
        | nr::PREADV
        | nr::LSEEK
        | nr::FGETXATTR
        | nr::FLISTXATTR
        | nr::FADVISE64
        | nr::READAHEAD => {
            let r = raw(call);
            host_check(call, r);
            r
        }
        _ => return stop_here(call),
    };
    Action::Return(r)
}
