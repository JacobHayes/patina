//! Thin wrappers over libc used by the launcher and the supervisor.

use std::io;

pub fn cvt(r: libc::c_long) -> io::Result<libc::c_long> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

pub fn cvt_i(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// Shared mapping of a whole descriptor.
pub fn map_shared(fd: i32, len: usize) -> io::Result<*mut u8> {
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else {
        Ok(p as *mut u8)
    }
}

/// Wait while `*addr == val`, at most `ms` milliseconds (shared futex).
pub fn futex_wait_ms(addr: *const u32, val: u32, ms: u64) {
    let ts = libc::timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            addr,
            libc::FUTEX_WAIT,
            val,
            &ts as *const libc::timespec,
        );
    }
}

pub fn futex_wake(addr: *const u32, n: u32) {
    unsafe {
        libc::syscall(libc::SYS_futex, addr, libc::FUTEX_WAKE, n);
    }
}

pub fn pidfd_open(pid: i32) -> io::Result<i32> {
    cvt(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) }).map(|r| r as i32)
}

/// Default soft `RLIMIT_NOFILE` target for in-process multi-worker commands (`patina sweep`,
/// `patina batch`) so high `-j` worker pools with pipes, sockets, memfds, and shared `.plan`
/// descriptors do not trip Linux's default 1024 soft limit.
pub const WORKER_NOFILE_TARGET: u64 = 65_536;

/// Best-effort raise of this process's soft `RLIMIT_NOFILE` up to `min(rlim_max, target)`.
///
/// Never lowers `rlim_cur` when it is already at least `want` (or `RLIM_INFINITY`). Returns the
/// active soft limit when `getrlimit` succeeds, or `None` otherwise.
///
/// Determinism-safe: sandboxes raise their own soft `RLIMIT_NOFILE` to `rlim_max`
/// (`sandbox::Worker`) and `patina-rt` virtualizes guest `RLIMIT_NOFILE` (`fdlim`).
/// Compute the new soft `RLIMIT_NOFILE` value if raising `cur` toward `min(max, target)` is
/// needed; returns `None` when `cur` is already at least `min(max, target)` (never lowers).
fn nofile_raise_target(
    cur: libc::rlim_t,
    max: libc::rlim_t,
    target: libc::rlim_t,
) -> Option<libc::rlim_t> {
    let want = if max == libc::RLIM_INFINITY {
        target
    } else {
        max.min(target)
    };
    if cur == libc::RLIM_INFINITY || cur >= want {
        return None;
    }
    Some(want)
}

pub fn raise_nofile_soft_limit(target: libc::rlim_t) -> Option<libc::rlim_t> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        return None;
    }
    let Some(want) = nofile_raise_target(lim.rlim_cur, lim.rlim_max, target) else {
        return Some(lim.rlim_cur);
    };
    let new = libc::rlimit {
        rlim_cur: want,
        rlim_max: lim.rlim_max,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &new) } == 0 {
        Some(want)
    } else {
        Some(lim.rlim_cur)
    }
}

/// SIGTERM (a sweep stopping its runs) as a descriptor: once the signal came it stays
/// readable, so every later wait sees it. Whoever waits on a sandbox or a checker then ends it,
/// waits until its processes are gone, and exits (`exit_terminated`): patina never leaves a
/// process behind when it is stopped. Installed on first use.
static TERM_FD: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
static TERM_WRITE: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
static IN_PROCESS_CANCEL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static TERM_SIGNALED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn init_term_pipe(install_sigterm: bool) -> i32 {
    extern "C" fn on_term(_: libc::c_int) {
        signal_term();
    }
    *TERM_FD.get_or_init(|| unsafe {
        let mut p = [-1i32; 2];
        if libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) != 0 {
            return -1;
        }
        TERM_WRITE.store(p[1], std::sync::atomic::Ordering::Relaxed);
        if install_sigterm {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_term as *const () as libc::sighandler_t;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        }
        p[0]
    })
}

pub fn term_fd() -> i32 {
    init_term_pipe(!IN_PROCESS_CANCEL.load(std::sync::atomic::Ordering::Relaxed))
}

/// Enable cooperative in-process cancellation (used by `patina sweep` when running jobs on
/// worker threads instead of spawning a child `patina run` per seed): initializes `term_fd()`
/// without installing the default `SIGTERM` handler (the caller's handler calls `signal_term()`),
/// and lets `launch`/`check` kill their child processes and return cleanly instead of calling
/// `std::process::exit`.
pub fn enable_in_process_cancel() {
    IN_PROCESS_CANCEL.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = init_term_pipe(false);
}

/// Wake all in-flight `wait_fd` / `wait_fd_out` calls as `Waited::Terminated`. Async-signal-safe.
pub fn signal_term() {
    TERM_SIGNALED.store(true, std::sync::atomic::Ordering::Relaxed);
    let fd = TERM_WRITE.load(std::sync::atomic::Ordering::Relaxed);
    if fd >= 0 {
        unsafe { libc::write(fd, b"t".as_ptr().cast(), 1) };
    }
}

pub fn in_process_cancel() -> bool {
    IN_PROCESS_CANCEL.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn term_signaled() -> bool {
    TERM_SIGNALED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Exit as SIGTERM asked, once what this process started is gone.
pub fn exit_terminated() -> ! {
    std::process::exit(128 + libc::SIGTERM)
}

/// What `wait_fd` saw.
#[derive(PartialEq, Eq)]
pub enum Waited {
    Ready,
    Timeout,
    /// SIGTERM came (`sys::term_fd`).
    Terminated,
}

/// Wait until `fd` is readable, `deadline` passes or SIGTERM comes (`term_fd`).
pub fn wait_fd(fd: i32, deadline: std::time::Instant) -> Waited {
    wait_for(fd, libc::POLLIN, deadline)
}

/// Wait until `fd` can be written, `deadline` passes or SIGTERM comes.
pub fn wait_fd_out(fd: i32, deadline: std::time::Instant) -> Waited {
    wait_for(fd, libc::POLLOUT, deadline)
}

fn wait_for(fd: i32, events: libc::c_short, deadline: std::time::Instant) -> Waited {
    let term = term_fd();
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Waited::Timeout;
        }
        let mut p = [
            libc::pollfd {
                fd,
                events,
                revents: 0,
            },
            libc::pollfd {
                fd: term,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let ms = left.as_millis().clamp(1, i32::MAX as u128) as i32;
        let r = unsafe { libc::poll(p.as_mut_ptr(), 2, ms) };
        if r > 0 && p[1].revents != 0 {
            return Waited::Terminated;
        }
        if r > 0 {
            return Waited::Ready;
        }
        if r < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return Waited::Ready;
        }
    }
}

/// Is the descriptor readable within `ms` (0: just look)?
pub fn readable(fd: i32, ms: i32) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut p, 1, ms) > 0 }
}

pub fn write_fd(fd: i32, data: &[u8]) -> io::Result<()> {
    let mut off = 0;
    while off < data.len() {
        let r = unsafe { libc::write(fd, data[off..].as_ptr() as *const _, data.len() - off) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        off += r as usize;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofile_raise_target_respects_bounds_and_never_lowers() {
        assert_eq!(nofile_raise_target(1024, 524_288, 65_536), Some(65_536));
        assert_eq!(nofile_raise_target(1024, 4096, 65_536), Some(4096));
        assert_eq!(nofile_raise_target(65_536, 524_288, 65_536), None);
        assert_eq!(nofile_raise_target(131_072, 524_288, 65_536), None);
        assert_eq!(
            nofile_raise_target(1024, libc::RLIM_INFINITY, 65_536),
            Some(65_536)
        );
        assert_eq!(
            nofile_raise_target(libc::RLIM_INFINITY, libc::RLIM_INFINITY, 65_536),
            None
        );
    }

    #[test]
    fn raise_nofile_soft_limit_never_lowers_live_limit() {
        let mut before = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) },
            0
        );
        let got = raise_nofile_soft_limit(1).expect("getrlimit works");
        assert_eq!(got, before.rlim_cur);
        let mut after = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) },
            0
        );
        assert_eq!(after.rlim_cur, before.rlim_cur);
        assert_eq!(after.rlim_max, before.rlim_max);
    }
}
