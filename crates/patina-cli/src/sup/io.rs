//! Blocking I/O in the supervisor.
//!
//! - `Park`: a thread whose non-blocking attempt would have waited parks on the global
//!   I/O generation (`Ctl::io.gen`). The runtime of the thread holding the turn increments
//!   `gen` after any call that can change readiness, and the supervisor increments it at
//!   timerfd expiries and signalfd deliveries.
//! - Targeted wakeups: when `gen` moves, `sync()` probes kernel readiness instead of
//!   blindly waking every parked thread (which causes O(N) spurious wakeups on multi-thread
//!   apps with many idle `epoll_wait` / pipe / socket waiters):
//!   - `epoll_*wait` waiters are watched via a supervisor-owned master `sup_epfd` (nested
//!     `epoll`, which checks readiness without draining the guest epoll's ready list or
//!     consuming `EPOLLET`/`EPOLLONESHOT`), queried in O(ready) with one `epoll_wait(0)`.
//!   - Single-fd blocking I/O waiters (`read`/`write`/`recv*`/`send*`/`accept*`/`sendfile`/
//!     `poll(nfds=1)`) are probed transiently inside `sync()` via `pidfd_getfd` + `poll(0)` +
//!     `close` (holding zero file references while guest threads run so EOF/HUP/EPIPE are
//!     never delayed).
//!   - Multi-fd / non-kernel-poll waiters (`connect`, `splice`/`tee`, `select`, `poll(nfds>1)`,
//!     `flock`/`fcntl`, FIFO `open`, `signalfd::read`, or any fallback if `pidfd_getfd`/
//!     `epoll_ctl` fails) wake conservatively on every generation bump.
//!   - All ready waiters are made runnable in strict ascending slot order for determinism.
//! - The `Park` request carries the generation the runtime saw *before* its attempt: if
//!   it moved in between (a timer delivered by the supervisor while handling this very
//!   request), the thread is not parked but re-attempts at once. That closes the only
//!   window in which a change could be missed.
//! - timerfd: the guest's descriptor is an eventfd made by the runtime; the supervisor
//!   holds a duplicate (`pidfd_getfd`) and writes the expiry count at virtual expiry.

use super::sched::{Event, EventId, Sched, State, Wait, WakeReason};
use super::signal::MayPark;
use proto::ctl::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering::*;

/// What a parked thread was attempting (for the deadlock detail).
#[derive(Clone, Copy, Debug)]
pub struct ParkInfo {
    pub fd: i64,
    pub dir: u64,
    pub nr: u64,
    pub nfds: u64,
}

/// How `sync()` checks whether a parked I/O waiter is ready to wake.
enum WaiterKind {
    /// Guest is parked in `epoll_wait`/`epoll_pwait`/`epoll_pwait2`. `dup_fd` is a
    /// supervisor duplicate of the guest's epoll fd registered in `Io::sup_epfd` with
    /// `data.u64 = slot as u64`. Removed and closed as soon as the waiter leaves `Wait::Io`.
    Epoll { dup_fd: i32 },
    /// Guest is parked on a single kernel-pollable descriptor (`read`/`write`/`recv*`/
    /// `send*`/`accept*`/`sendfile`/`poll(nfds=1)`). Probed transiently during `sync()`.
    SingleFd { pid: i32, fd: i32, events: i16 },
    /// Always woken on any generation bump (multi-fd waits, `connect`, locks, FIFO open,
    /// `signalfd::read`, or fallback when `pidfd_getfd`/`epoll_ctl` fails).
    Broadcast,
}

struct TimerFd {
    /// The supervisor's duplicate of the guest's eventfd.
    fd: i32,
    /// Next expiry (virtual monotonic ns), None when disarmed.
    next: Option<u64>,
    interval: u64,
    event: Option<EventId>,
    /// Processes holding a descriptor of it (`fork` copies descriptors).
    holders: BTreeSet<i32>,
    /// `CLOCK_*` it was created on.
    clock: u64,
    /// The machine of the process that created it; whether it is armed on an absolute realtime
    /// time (a step of the machine's clock moves it), and with `TFD_TIMER_CANCEL_ON_SET` (a step
    /// makes it readable and cancels its next read).
    machine: usize,
    rt_abs: bool,
    cancel: bool,
    /// Expiries a step of the clock passed over beyond `next` (delivered with it).
    extra: u64,
}

pub struct Io {
    waiters: Vec<usize>,
    info: BTreeMap<usize, ParkInfo>,
    kinds: BTreeMap<usize, WaiterKind>,
    /// Number of active `WaiterKind::Epoll` entries in `kinds`.
    epoll_count: usize,
    /// Supervisor-owned master epoll watching parked guest epoll fds (`-1` until created).
    sup_epfd: i32,
    /// Cached `pidfd_open` descriptors keyed by guest pid, closed on process exit and `Drop`.
    pidfds: BTreeMap<i32, i32>,
    /// Processes that received a signal matching a registered `signalfd` mask since the last
    /// `sync()`. Because `signalfd` updates its backing eventfd lazily on guest entry, all
    /// I/O waiters of these processes must be woken on the next `sync()`.
    sigfd_pids: BTreeSet<i32>,
    /// Keyed by a number handed out in creation order (every eventfd has the same inode, so
    /// the file names no timer); the runtimes of every process and image use the key.
    timers: BTreeMap<u64, TimerFd>,
    /// The last key handed out.
    last_key: u64,
}

impl Default for Io {
    fn default() -> Self {
        Self {
            waiters: Vec::new(),
            info: BTreeMap::new(),
            kinds: BTreeMap::new(),
            epoll_count: 0,
            sup_epfd: -1,
            pidfds: BTreeMap::new(),
            sigfd_pids: BTreeSet::new(),
            timers: BTreeMap::new(),
            last_key: 0,
        }
    }
}

impl Drop for Io {
    fn drop(&mut self) {
        let kinds = std::mem::take(&mut self.kinds);
        for (_, k) in kinds {
            if let WaiterKind::Epoll { dup_fd } = k {
                if self.sup_epfd >= 0 {
                    unsafe {
                        libc::epoll_ctl(
                            self.sup_epfd,
                            libc::EPOLL_CTL_DEL,
                            dup_fd,
                            std::ptr::null_mut(),
                        );
                    }
                }
                unsafe { libc::close(dup_fd) };
            }
        }
        self.epoll_count = 0;
        if self.sup_epfd >= 0 {
            unsafe { libc::close(self.sup_epfd) };
            self.sup_epfd = -1;
        }
        for (_, pidfd) in std::mem::take(&mut self.pidfds) {
            unsafe { libc::close(pidfd) };
        }
    }
}

fn bump(ctl: &Ctl) {
    ctl.io.gen.store(ctl.io.gen.load(Relaxed) + 1, Relaxed);
}

fn inc(c: &std::sync::atomic::AtomicU64) {
    c.store(c.load(Relaxed) + 1, Relaxed);
}

impl Io {
    /// Record that a signal matching one of `pid`'s `signalfd` descriptors arrived.
    pub fn mark_sigfd(&mut self, pid: i32) {
        self.sigfd_pids.insert(pid);
    }

    fn ensure_epfd(&mut self) -> Option<i32> {
        if self.sup_epfd < 0 {
            let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            if fd < 0 {
                return None;
            }
            self.sup_epfd = fd;
        }
        Some(self.sup_epfd)
    }

    /// Duplicate descriptor `fd` of process `pid` using a cached `pidfd`.
    fn getfd(&mut self, pid: i32, fd: i32) -> std::io::Result<i32> {
        if pid <= 0 || fd < 0 {
            return Err(std::io::Error::from_raw_os_error(libc::EBADF));
        }
        for attempt in 0..2 {
            let pidfd = match self.pidfds.get(&pid).copied() {
                Some(p) => p,
                None => {
                    let p = crate::sys::pidfd_open(pid)?;
                    self.pidfds.insert(pid, p);
                    p
                }
            };
            let r = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd, fd, 0) };
            if r >= 0 {
                return Ok(r as i32);
            }
            let e = std::io::Error::last_os_error();
            if attempt == 0 && e.raw_os_error() == Some(libc::ESRCH) {
                if let Some(stale) = self.pidfds.remove(&pid) {
                    unsafe { libc::close(stale) };
                }
                continue;
            }
            return Err(e);
        }
        Err(std::io::Error::from_raw_os_error(libc::ESRCH))
    }

    fn remove_kind(&mut self, slot: usize) {
        if let Some(WaiterKind::Epoll { dup_fd }) = self.kinds.remove(&slot) {
            self.epoll_count -= 1;
            if self.sup_epfd >= 0 {
                unsafe {
                    libc::epoll_ctl(
                        self.sup_epfd,
                        libc::EPOLL_CTL_DEL,
                        dup_fd,
                        std::ptr::null_mut(),
                    );
                }
            }
            unsafe { libc::close(dup_fd) };
        }
    }

    fn register_epoll(&mut self, slot: usize, pid: i32, fd: i32) -> Option<WaiterKind> {
        let epfd = self.ensure_epfd()?;
        let dup_fd = self.getfd(pid, fd).ok()?;
        let mut ev = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: slot as u64,
        };
        let r = unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, dup_fd, &mut ev) };
        if r < 0 {
            unsafe { libc::close(dup_fd) };
            return None;
        }
        self.epoll_count += 1;
        Some(WaiterKind::Epoll { dup_fd })
    }

    fn classify_waiter(
        &mut self,
        slot: usize,
        pid: i32,
        fd: i64,
        dir: u64,
        nr: u64,
        nfds: u64,
    ) -> WaiterKind {
        let base_dir = dir & 0xffff;
        let force_broadcast = (dir & PARK_BROADCAST) != 0;
        if force_broadcast || fd < 0 || fd > i32::MAX as i64 {
            return WaiterKind::Broadcast;
        }
        if nr == proto::nr::EPOLL_WAIT
            || nr == proto::nr::EPOLL_PWAIT
            || nr == proto::nr::EPOLL_PWAIT2
        {
            return self
                .register_epoll(slot, pid, fd as i32)
                .unwrap_or(WaiterKind::Broadcast);
        }
        if (nr == proto::nr::POLL || nr == proto::nr::PPOLL) && nfds == 1 {
            let ev = ((dir >> 32) & 0xffff) as i16;
            return WaiterKind::SingleFd {
                pid,
                fd: fd as i32,
                events: ev,
            };
        }
        if nfds == 1
            && (base_dir == PARK_IN || base_dir == PARK_OUT)
            && nr != proto::nr::CONNECT
            && nr != proto::nr::SPLICE
            && nr != proto::nr::TEE
            && nr != proto::nr::SELECT
            && nr != proto::nr::PSELECT6
            && nr != proto::nr::POLL
            && nr != proto::nr::PPOLL
        {
            let events = if base_dir == PARK_IN {
                libc::POLLIN | libc::POLLRDHUP | libc::POLLPRI
            } else {
                libc::POLLOUT
            };
            return WaiterKind::SingleFd {
                pid,
                fd: fd as i32,
                events,
            };
        }
        WaiterKind::Broadcast
    }

    /// Transiently probe a single-fd waiter via `pidfd_getfd` + `poll(0)` + `close`.
    /// Returns `true` (wake) if the descriptor is ready or if probing fails (conservative).
    fn probe_single_fd(&mut self, pid: i32, fd: i32, events: i16) -> bool {
        let Ok(dup_fd) = self.getfd(pid, fd) else {
            return true;
        };
        let mut pfd = libc::pollfd {
            fd: dup_fd,
            events,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 0) };
        unsafe { libc::close(dup_fd) };
        r != 0 || pfd.revents != 0
    }

    fn poll_ready_epolls(&self) -> BTreeSet<usize> {
        let mut ready = BTreeSet::new();
        if self.epoll_count == 0 || self.sup_epfd < 0 {
            return ready;
        }
        if self.epoll_count <= 64 {
            let mut buf = [libc::epoll_event { events: 0, u64: 0 }; 64];
            let n = unsafe { libc::epoll_wait(self.sup_epfd, buf.as_mut_ptr(), 64, 0) };
            if n > 0 {
                for ev in &buf[..n as usize] {
                    ready.insert(ev.u64 as usize);
                }
            } else if n < 0 {
                // Conservative fallback: wake all epoll waiters on unexpected error.
                for (&s, k) in &self.kinds {
                    if matches!(k, WaiterKind::Epoll { .. }) {
                        ready.insert(s);
                    }
                }
            }
        } else {
            let mut buf = vec![libc::epoll_event { events: 0, u64: 0 }; self.epoll_count];
            let n =
                unsafe { libc::epoll_wait(self.sup_epfd, buf.as_mut_ptr(), buf.len() as i32, 0) };
            if n > 0 {
                for ev in &buf[..n as usize] {
                    ready.insert(ev.u64 as usize);
                }
            } else if n < 0 {
                for (&s, k) in &self.kinds {
                    if matches!(k, WaiterKind::Epoll { .. }) {
                        ready.insert(s);
                    }
                }
            }
        }
        ready
    }

    /// `Park` from `idx`. Returns `Some(ret)` when the caller continues at once (the
    /// generation moved since its attempt, or the deadline has passed: 0, re-attempt; no
    /// leave to park, `ok` None: -EINTR), None when parked.
    pub fn park(
        &mut self,
        sched: &mut Sched,
        ctl: &Ctl,
        idx: usize,
        a: [u64; 6],
        now: u64,
        ok: Option<MayPark>,
    ) -> Option<i64> {
        inc(&ctl.io.parks);
        let cur = ctl.io.gen.load(Relaxed);
        if cur != a[0] {
            return Some(0);
        }
        let deadline = if a[1] == NO_DEADLINE {
            None
        } else {
            Some(a[1])
        };
        if deadline.is_some_and(|d| d <= now) {
            return Some(0);
        }
        let Some(ok) = ok else {
            return Some(-4); // EINTR
        };
        sched.park(idx, Wait::Io { gen: cur }, deadline, ok);
        if let Err(pos) = self.waiters.binary_search(&idx) {
            self.waiters.insert(pos, idx);
        }
        let fd = a[2] as i64;
        let dir = a[3];
        let nr = a[4];
        let nfds = a[5];
        self.info.insert(idx, ParkInfo { fd, dir, nr, nfds });
        self.remove_kind(idx);
        let pid = sched.entries[idx].pid;
        let kind = self.classify_waiter(idx, pid, fd, dir, nr, nfds);
        self.kinds.insert(idx, kind);
        None
    }

    /// If the generation moved (or a signalfd signal arrived), wake ready I/O waiters
    /// in ascending slot order.
    pub fn sync(&mut self, sched: &mut Sched, ctl: &Ctl) {
        let g = ctl.io.gen.load(Relaxed);
        let has_sigfd = !self.sigfd_pids.is_empty();
        if g != sched.io_generation || has_sigfd {
            sched.io_generation = g;
            let sigfd_pids = std::mem::take(&mut self.sigfd_pids);
            if !self.waiters.is_empty() {
                let ready_epolls = self.poll_ready_epolls();
                let mut write = 0;
                for i in 0..self.waiters.len() {
                    let s = self.waiters[i];
                    match sched.entries[s].state {
                        State::Parked {
                            wait: Wait::Io { gen },
                            ..
                        } => {
                            let pid = sched.entries[s].pid;
                            let wake = if sigfd_pids.contains(&pid) {
                                true
                            } else if gen < g {
                                match self.kinds.get(&s) {
                                    Some(WaiterKind::Epoll { .. }) => ready_epolls.contains(&s),
                                    Some(&WaiterKind::SingleFd { pid, fd, events }) => {
                                        self.probe_single_fd(pid, fd, events)
                                    }
                                    Some(WaiterKind::Broadcast) | None => true,
                                }
                            } else {
                                false
                            };
                            if wake {
                                self.remove_kind(s);
                                sched.make_runnable(s, WakeReason::Recheck);
                            } else {
                                self.waiters[write] = s;
                                write += 1;
                            }
                        }
                        _ => {
                            self.remove_kind(s);
                        }
                    }
                }
                self.waiters.truncate(write);
            }
        }
        self.refresh(sched, ctl);
    }

    /// Forget waiters that are no longer parked on I/O (deadline, signal, exit) and
    /// publish the counts the runtime looks at.
    pub fn refresh(&mut self, sched: &Sched, ctl: &Ctl) {
        if self.waiters.is_empty() {
            if !self.info.is_empty() {
                self.info.clear();
            }
            if !self.kinds.is_empty() {
                let stale: Vec<usize> = self.kinds.keys().copied().collect();
                for s in stale {
                    self.remove_kind(s);
                }
            }
            if ctl.io.waiters.load(Relaxed) != 0 {
                ctl.io.waiters.store(0, Relaxed);
            }
            if ctl.io.lock_waiters.load(Relaxed) != 0 {
                ctl.io.lock_waiters.store(0, Relaxed);
            }
            return;
        }
        let before = self.waiters.len();
        self.waiters.retain(|&s| {
            matches!(
                sched.entries[s].state,
                State::Parked {
                    wait: Wait::Io { .. },
                    ..
                }
            )
        });
        if self.waiters.len() != before
            || self.info.len() != self.waiters.len()
            || self.kinds.len() != self.waiters.len()
        {
            let w = &self.waiters;
            self.info.retain(|s, _| w.binary_search(s).is_ok());
            let stale: Vec<usize> = self
                .kinds
                .keys()
                .copied()
                .filter(|s| w.binary_search(s).is_err())
                .collect();
            for s in stale {
                self.remove_kind(s);
            }
        }
        let n = self.waiters.len() as u64;
        if ctl.io.waiters.load(Relaxed) != n {
            ctl.io.waiters.store(n, Relaxed);
        }
        let locks = self
            .info
            .values()
            .filter(|p| (p.dir & 0xffff) == PARK_LOCK)
            .count() as u64;
        if ctl.io.lock_waiters.load(Relaxed) != locks {
            ctl.io.lock_waiters.store(locks, Relaxed);
        }
    }

    pub fn describe(&self, slot: usize) -> String {
        match self.info.get(&slot) {
            Some(p) => {
                let dir = match p.dir & 0xffff {
                    PARK_IN => "in",
                    PARK_OUT => "out",
                    PARK_LOCK => "lock",
                    PARK_OPEN => "open",
                    _ => "?",
                };
                format!(
                    " fd={} dir={dir} call={} nfds={}",
                    p.fd,
                    proto::table::name(p.nr),
                    p.nfds
                )
            }
            None => String::new(),
        }
    }

    /// `TimerFdSet` from a thread of process `pid` of machine `machine`, its `Slot::clock_flags`
    /// `flags`.
    /// The machine of timer `key`'s creator.
    pub fn timer_machine(&self, key: u64) -> Option<usize> {
        self.timers.get(&key).map(|t| t.machine)
    }

    pub fn timer_set(
        &mut self,
        sched: &mut Sched,
        pid: i32,
        machine: usize,
        flags: u64,
        a: [u64; 6],
    ) -> i64 {
        let key = a[1];
        match a[0] {
            TFD_CREATE => {
                let fd = match self.getfd(pid, a[2] as i32) {
                    Ok(fd) => fd,
                    Err(e) => return -(e.raw_os_error().unwrap_or(libc::EIO) as i64),
                };
                self.last_key += 1;
                let t = TimerFd {
                    fd,
                    next: None,
                    interval: 0,
                    event: None,
                    holders: BTreeSet::from([pid]),
                    clock: a[3],
                    machine,
                    rt_abs: false,
                    cancel: false,
                    extra: 0,
                };
                self.timers.insert(self.last_key, t);
                self.last_key as i64
            }
            TFD_ARM => {
                let Some(t) = self.timers.get_mut(&key) else {
                    return -(libc::EINVAL as i64);
                };
                if let Some(id) = t.event.take() {
                    sched.cancel(id);
                }
                t.interval = a[3];
                t.next = if a[2] == 0 { None } else { Some(a[2]) };
                t.rt_abs = flags & proto::ctl::CLK_REALTIME_ABS != 0;
                t.cancel = flags & proto::ctl::CLK_CANCEL_ON_SET != 0;
                t.extra = 0;
                if let Some(at) = t.next {
                    t.event = Some(sched.schedule(at, Event::TimerFd { key }));
                }
                0
            }
            TFD_RELEASE => {
                // The last descriptor in process `pid` closed: the timer lives on while another
                // process holds one.
                let gone = match self.timers.get_mut(&key) {
                    Some(t) => {
                        t.holders.remove(&pid);
                        t.holders.is_empty()
                    }
                    None => false,
                };
                if gone {
                    release(sched, self.timers.remove(&key).unwrap());
                }
                0
            }
            TFD_FIND => {
                // A new image of `pid` looks for the timer its descriptor a[2] is a copy of.
                // On a kcmp error the runtime ends the run.
                let me = std::process::id() as u64;
                for (k, t) in &self.timers {
                    if !t.holders.contains(&pid) {
                        continue;
                    }
                    match kcmp_file(me, pid, t.fd, a[2] as i32) {
                        Err(e) => return -(e as i64),
                        Ok(true) => return *k as i64,
                        Ok(false) => {}
                    }
                }
                -(libc::ENOENT as i64)
            }
            _ => -(libc::EINVAL as i64),
        }
    }

    /// `child` was forked from `parent`: it holds copies of the parent's descriptors.
    pub fn timers_forked(&mut self, parent: i32, child: i32) {
        for t in self.timers.values_mut() {
            if t.holders.contains(&parent) {
                t.holders.insert(child);
            }
        }
    }

    /// Process `pid` passed its exit barrier: its descriptors are closed.
    pub fn timers_exited(&mut self, sched: &mut Sched, pid: i32) {
        if let Some(pidfd) = self.pidfds.remove(&pid) {
            unsafe { libc::close(pidfd) };
        }
        self.sigfd_pids.remove(&pid);
        let gone: Vec<u64> = self
            .timers
            .iter_mut()
            .filter_map(|(k, t)| (t.holders.remove(&pid) && t.holders.is_empty()).then_some(*k))
            .collect();
        for k in gone {
            release(sched, self.timers.remove(&k).unwrap());
        }
    }

    /// Process `pid` is about to `execve`: it stops holding the timers that no descriptor
    /// the exec keeps (one without close-on-exec) names. Its descriptors are read from the
    /// kernel, not from the runtime's marks, which a `vfork` child shares with its parent
    /// (a `posix_spawn` file action moves descriptors without them). A process with no timer
    /// costs nothing here.
    /// Err: kcmp's errno (the host cannot compare open files; the run ends).
    pub fn timers_exec(&mut self, sched: &mut Sched, pid: i32) -> Result<(), i32> {
        if !self.timers.values().any(|t| t.holders.contains(&pid)) {
            return Ok(());
        }
        let kept = kept_fds(pid);
        let me = std::process::id() as u64;
        let mut gone = vec![];
        for (k, t) in self.timers.iter_mut() {
            if !t.holders.contains(&pid) {
                continue;
            }
            let mut named = false;
            for &fd in &kept {
                if kcmp_file(me, pid, t.fd, fd)? {
                    named = true;
                    break;
                }
            }
            if !named && t.holders.remove(&pid) && t.holders.is_empty() {
                gone.push(*k);
            }
        }
        for k in gone {
            release(sched, self.timers.remove(&k).unwrap());
        }
        Ok(())
    }

    /// `TimerFdGet`: next expiry (0 when disarmed), interval or clock.
    pub fn timer_get(&self, a: [u64; 6]) -> i64 {
        let Some(t) = self.timers.get(&a[0]) else {
            return -(libc::EINVAL as i64);
        };
        match a[1] {
            0 => t.next.unwrap_or(0) as i64,
            1 => t.interval as i64,
            _ => t.clock as i64,
        }
    }

    /// Machine `k`'s realtime clock moved by `delta` ns: its absolute realtime timers move with
    /// it (one now past is due now, with the expiries it passed counted), and those set with
    /// `TFD_TIMER_CANCEL_ON_SET` become readable (the runtime answers their next read
    /// `ECANCELED`).
    pub fn timers_clock_set(
        &mut self,
        sched: &mut Sched,
        ctl: &Ctl,
        k: usize,
        delta: i64,
        now: u64,
    ) {
        let mut readable = false;
        for (&key, t) in self.timers.iter_mut() {
            if t.machine != k {
                continue;
            }
            if t.cancel {
                let v = 1u64.to_ne_bytes();
                unsafe { libc::write(t.fd, v.as_ptr() as *const _, 8) };
                readable = true;
            }
            if !t.rt_abs {
                continue;
            }
            let Some(next) = t.next else { continue };
            if let Some(id) = t.event.take() {
                sched.cancel(id);
            }
            // In i128: a step ahead may put the expiry before virtual time 0.
            let at = next as i128 - delta as i128;
            let at = if at >= now as i128 {
                at as u64
            } else if t.interval == 0 {
                now
            } else {
                // The last expiry at or before now; the ones before it are overruns.
                let periods = (now as i128 - at) / t.interval as i128;
                t.extra += periods as u64;
                (at + periods * t.interval as i128) as u64
            };
            t.next = Some(at);
            t.event = Some(sched.schedule(at.max(now), Event::TimerFd { key }));
        }
        if readable {
            bump(ctl);
        }
    }

    /// Deliver the timer expiries that fired by `now`: add the expiry count (with overruns
    /// of periodic timers) to the eventfd, re-arm periodic timers, move the generation.
    /// Returns (key, count) per delivery, in firing order, for the decision records.
    pub fn deliver_timers(&mut self, sched: &mut Sched, ctl: &Ctl, now: u64) -> Vec<(u64, u64)> {
        let mut done = vec![];
        for key in std::mem::take(&mut sched.fired_timers) {
            let Some(t) = self.timers.get_mut(&key) else {
                continue;
            };
            let Some(next) = t.next else { continue };
            t.event = None;
            let late = now.saturating_sub(next);
            let periods = late.checked_div(t.interval).map_or(1, |n| n + 1);
            let count = periods + std::mem::take(&mut t.extra);
            let v = count.to_ne_bytes();
            unsafe { libc::write(t.fd, v.as_ptr() as *const _, 8) };
            if t.interval > 0 {
                let at = next + periods * t.interval;
                t.next = Some(at);
                t.event = Some(sched.schedule(at, Event::TimerFd { key }));
            } else {
                t.next = None;
            }
            bump(ctl);
            done.push((key, count));
        }
        done
    }
}

/// `kcmp` type: the two descriptors name one open file.
const KCMP_FILE: u64 = 0;

/// Whether the supervisor's descriptor `mine` and `pid`'s `theirs` name one open file. Only
/// kcmp's equality is used (its order compares kernel addresses). Err: its errno, on a host
/// where it fails (a kernel without it, a container's seccomp profile), which cannot tell.
fn kcmp_file(me: u64, pid: i32, mine: i32, theirs: i32) -> Result<bool, i32> {
    let r = unsafe { libc::syscall(libc::SYS_kcmp, me, pid, KCMP_FILE, mine, theirs) };
    if r < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO));
    }
    Ok(r == 0)
}

/// The guest descriptors of `pid` an `execve` keeps: those without close-on-exec, below the
/// hidden ones. Only membership is used, so the order of the listing does not matter.
fn kept_fds(pid: i32) -> Vec<i32> {
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return vec![];
    };
    let mut kept = vec![];
    for e in dir.flatten() {
        let Some(fd) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        if fd >= proto::layout::FD_HIDDEN_MIN {
            continue;
        }
        let Ok(info) = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")) else {
            continue;
        };
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|v| u64::from_str_radix(v.trim(), 8).ok());
        if flags.is_some_and(|f| f & libc::O_CLOEXEC as u64 == 0) {
            kept.push(fd);
        }
    }
    kept
}

fn release(sched: &mut Sched, t: TimerFd) {
    if let Some(id) = t.event {
        sched.cancel(id);
    }
    unsafe { libc::close(t.fd) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctl() -> Vec<u64> {
        vec![0u64; CTL_HEADER_SIZE / 8]
    }

    #[test]
    fn park_and_wake_on_generation() {
        let mem = ctl();
        let c = unsafe { Ctl::at(mem.as_ptr() as *mut u8) };
        let mut s = Sched::new(1, 8);
        let mut io = Io::default();
        for i in 0..3 {
            s.add(i, 10 + i as i32, 2, 0);
        }
        // Parks at the generation it saw.
        assert_eq!(
            io.park(
                &mut s,
                c,
                1,
                [0, NO_DEADLINE, 5, PARK_IN, 0, 1],
                100,
                Some(MayPark::for_test(1))
            ),
            None
        );
        assert_eq!(
            io.park(
                &mut s,
                c,
                2,
                [0, 500, 6, PARK_OUT, 1, 1],
                100,
                Some(MayPark::for_test(2))
            ),
            None
        );
        io.refresh(&s, c);
        assert_eq!(c.io.waiters.load(Relaxed), 2);
        assert!(!s.is_runnable(1) && !s.is_runnable(2));
        // Nothing moved: nothing wakes.
        io.sync(&mut s, c);
        assert!(!s.is_runnable(1));
        // The generation moves: both re-attempt.
        bump(c);
        io.sync(&mut s, c);
        assert!(s.is_runnable(1) && s.is_runnable(2));
        assert_eq!(s.entries[1].woke, Some(WakeReason::Recheck));
        assert_eq!(c.io.waiters.load(Relaxed), 0);
        // A park carrying an old generation is not parked: it re-attempts at once.
        assert_eq!(
            io.park(
                &mut s,
                c,
                1,
                [0, NO_DEADLINE, 5, PARK_IN, 0, 1],
                100,
                Some(MayPark::for_test(1))
            ),
            Some(0)
        );
        assert!(s.is_runnable(1));
        // A deadline wakes it with reply 0 (the runtime decides it timed out).
        assert_eq!(
            io.park(
                &mut s,
                c,
                2,
                [1, 500, 6, PARK_IN, 0, 1],
                100,
                Some(MayPark::for_test(2))
            ),
            None
        );
        s.fire_due(500);
        assert!(s.is_runnable(2));
        assert_eq!(s.entries[2].woke, Some(WakeReason::Timeout));
        assert_eq!(s.entries[2].reply, 0);
        io.refresh(&s, c);
        assert_eq!(c.io.waiters.load(Relaxed), 0);
    }

    #[test]
    fn periodic_timer_counts_overruns() {
        let mem = ctl();
        let c = unsafe { Ctl::at(mem.as_ptr() as *mut u8) };
        let mut s = Sched::new(1, 8);
        let mut io = Io::default();
        let mut p = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        io.timers.insert(
            7,
            TimerFd {
                fd: p[1],
                next: None,
                interval: 0,
                event: None,
                holders: BTreeSet::from([0]),
                clock: 1,
                machine: 0,
                rt_abs: false,
                cancel: false,
                extra: 0,
            },
        );
        assert_eq!(
            io.timer_set(&mut s, 0, 0, 0, [TFD_ARM, 7, 1_000, 100, 0, 0]),
            0
        );
        assert_eq!(s.next_deadline(), Some(1_000));
        s.fire_due(1_000);
        assert_eq!(io.deliver_timers(&mut s, c, 1_000), vec![(7, 1)]);
        assert_eq!(io.timer_get([7, 0, 0, 0, 0, 0]), 1_100);
        // Delivered 250 ns late: two more periods have passed.
        s.fire_due(1_350);
        assert_eq!(io.deliver_timers(&mut s, c, 1_350), vec![(7, 3)]);
        assert_eq!(io.timer_get([7, 0, 0, 0, 0, 0]), 1_400);
        assert_eq!(c.io.gen.load(Relaxed), 2);
        let mut buf = [0u8; 16];
        assert_eq!(
            unsafe { libc::read(p[0], buf.as_mut_ptr() as *mut _, 16) },
            16
        );
        assert_eq!(u64::from_ne_bytes(buf[..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_ne_bytes(buf[8..].try_into().unwrap()), 3);
        // Disarm: no event left.
        assert_eq!(io.timer_set(&mut s, 0, 0, 0, [TFD_ARM, 7, 0, 0, 0, 0]), 0);
        assert_eq!(s.next_deadline(), None);
        assert_eq!(io.timer_get([7, 0, 0, 0, 0, 0]), 0);
        unsafe { libc::close(p[0]) };
        io.timer_set(&mut s, 0, 0, 0, [TFD_RELEASE, 7, 0, 0, 0, 0]);
    }

    #[test]
    fn a_clock_step_moves_absolute_realtime_timers_of_its_machine() {
        let mem = ctl();
        let c = unsafe { Ctl::at(mem.as_ptr() as *mut u8) };
        let mut s = Sched::new(1, 8);
        let mut io = Io::default();
        let mut p = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        let t = |machine| TimerFd {
            fd: p[1],
            next: None,
            interval: 0,
            event: None,
            holders: BTreeSet::from([0]),
            clock: 0,
            machine,
            rt_abs: false,
            cancel: false,
            extra: 0,
        };
        io.timers.insert(1, t(2));
        io.timers.insert(2, t(2));
        io.timers.insert(3, t(3));
        let abs = proto::ctl::CLK_REALTIME_ABS;
        let cancel = abs | proto::ctl::CLK_CANCEL_ON_SET;
        // Machine 2: an absolute timer at 10_000 (period 1_000) and a relative one; machine 3's
        // absolute one is another machine's.
        io.timer_set(&mut s, 0, 2, cancel, [TFD_ARM, 1, 10_000, 1_000, 0, 0]);
        io.timer_set(&mut s, 0, 2, 0, [TFD_ARM, 2, 10_000, 0, 0, 0]);
        io.timer_set(&mut s, 0, 3, abs, [TFD_ARM, 3, 10_000, 0, 0, 0]);
        // Machine 2's clock steps 12_500 ahead at 1_000: its absolute timer's expiry, 10_000 of
        // the old clock, is 3_500 past (at -2_500 of the new): 4 expiries are due.
        io.timers_clock_set(&mut s, c, 2, 12_500, 1_000);
        assert_eq!(io.timer_get([1, 0, 0, 0, 0, 0]), 500);
        s.fire_due(1_000);
        let d = io.deliver_timers(&mut s, c, 1_000);
        assert_eq!(d, vec![(1, 4)]);
        assert_eq!(io.timer_get([2, 0, 0, 0, 0, 0]), 10_000);
        assert_eq!(io.timer_get([3, 0, 0, 0, 0, 0]), 10_000);
        // The cancel-on-set timer was made readable (1), then delivered its 4 expiries.
        let mut buf = [0u8; 16];
        assert_eq!(
            unsafe { libc::read(p[0], buf.as_mut_ptr() as *mut _, 16) },
            16
        );
        assert_eq!(u64::from_ne_bytes(buf[..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_ne_bytes(buf[8..].try_into().unwrap()), 4);
        // A step back moves the next expiry (500 + 1_000) later by as much.
        io.timers_clock_set(&mut s, c, 2, -4_000, 1_000);
        assert_eq!(io.timer_get([1, 0, 0, 0, 0, 0]), 5_500);
        unsafe { libc::close(p[0]) };
        unsafe { libc::close(p[1]) };
    }

    #[test]
    fn targeted_single_fd_wakes_only_ready_pipe() {
        let mem = ctl();
        let c = unsafe { Ctl::at(mem.as_ptr() as *mut u8) };
        let mut s = Sched::new(1, 8);
        let mut io = Io::default();
        let pid = std::process::id() as i32;
        for i in 0..3 {
            s.add(i, pid + i as i32, pid, 0);
        }
        let mut p1 = [0i32; 2];
        let mut s2 = [0i32; 2];
        assert_eq!(unsafe { libc::pipe2(p1.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // Use a UNIX socketpair for the EOF check so `shutdown(SHUT_WR)` delivers
        // EOF immediately even if a parallel unit test concurrently calls `fork()`.
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                    0,
                    s2.as_mut_ptr(),
                )
            },
            0
        );

        assert_eq!(
            io.park(
                &mut s,
                c,
                1,
                [0, NO_DEADLINE, p1[0] as u64, PARK_IN, proto::nr::READ, 1],
                100,
                Some(MayPark::for_test(1)),
            ),
            None
        );
        assert_eq!(
            io.park(
                &mut s,
                c,
                2,
                [0, NO_DEADLINE, s2[0] as u64, PARK_IN, proto::nr::READ, 1],
                100,
                Some(MayPark::for_test(2)),
            ),
            None
        );
        io.refresh(&s, c);
        assert_eq!(c.io.waiters.load(Relaxed), 2);
        assert_eq!(c.io.lock_waiters.load(Relaxed), 0);

        // Unrelated generation bump: neither fd is readable, neither wakes.
        bump(c);
        io.sync(&mut s, c);
        assert!(!s.is_runnable(1) && !s.is_runnable(2));
        assert_eq!(c.io.waiters.load(Relaxed), 2);

        // Write to pipe 1 only: slot 1 wakes, slot 2 stays parked.
        let b = [1u8];
        assert_eq!(unsafe { libc::write(p1[1], b.as_ptr() as *const _, 1) }, 1);
        bump(c);
        io.sync(&mut s, c);
        assert!(s.is_runnable(1));
        assert!(!s.is_runnable(2));
        assert_eq!(c.io.waiters.load(Relaxed), 1);

        // Shutting down the peer write half delivers EOF (POLLIN | POLLRDHUP): slot 2 wakes cleanly.
        assert_eq!(unsafe { libc::shutdown(s2[1], libc::SHUT_WR) }, 0);
        bump(c);
        io.sync(&mut s, c);
        assert!(s.is_runnable(2));
        assert_eq!(c.io.waiters.load(Relaxed), 0);

        unsafe {
            libc::close(p1[0]);
            libc::close(p1[1]);
            libc::close(s2[0]);
            libc::close(s2[1]);
        }
    }

    #[test]
    fn targeted_epoll_wakes_only_ready_and_preserves_epollet() {
        let mem = ctl();
        let c = unsafe { Ctl::at(mem.as_ptr() as *mut u8) };
        let mut s = Sched::new(1, 8);
        let mut io = Io::default();
        let pid = std::process::id() as i32;
        for i in 0..4 {
            s.add(i, pid + i as i32, pid, 0);
        }
        let ep1 = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        let ep2 = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(ep1 >= 0 && ep2 >= 0);
        let mut p1 = [0i32; 2];
        let mut p2 = [0i32; 2];
        assert_eq!(unsafe { libc::pipe2(p1.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        assert_eq!(unsafe { libc::pipe2(p2.as_mut_ptr(), libc::O_CLOEXEC) }, 0);

        // Register p1[0] with EPOLLET on ep1, p2[0] on ep2.
        let mut ev1 = libc::epoll_event {
            events: (libc::EPOLLIN | libc::EPOLLET) as u32,
            u64: 11,
        };
        let mut ev2 = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: 22,
        };
        assert_eq!(
            unsafe { libc::epoll_ctl(ep1, libc::EPOLL_CTL_ADD, p1[0], &mut ev1) },
            0
        );
        assert_eq!(
            unsafe { libc::epoll_ctl(ep2, libc::EPOLL_CTL_ADD, p2[0], &mut ev2) },
            0
        );

        // Two waiters on ep1 (slots 1 and 3) and one waiter on ep2 (slot 2).
        for &(slot, ep) in &[(1usize, ep1), (2, ep2), (3, ep1)] {
            assert_eq!(
                io.park(
                    &mut s,
                    c,
                    slot,
                    [
                        0,
                        NO_DEADLINE,
                        ep as u64,
                        PARK_IN,
                        proto::nr::EPOLL_PWAIT,
                        1,
                    ],
                    100,
                    Some(MayPark::for_test(slot)),
                ),
                None
            );
        }
        io.refresh(&s, c);
        assert_eq!(io.epoll_count, 3);

        // Unrelated bump: none wake.
        bump(c);
        io.sync(&mut s, c);
        assert!(!s.is_runnable(1) && !s.is_runnable(2) && !s.is_runnable(3));

        // Write to p1: slots 1 and 3 (both watching ep1) wake, slot 2 stays parked.
        let b = [42u8];
        assert_eq!(unsafe { libc::write(p1[1], b.as_ptr() as *const _, 1) }, 1);
        bump(c);
        io.sync(&mut s, c);
        assert!(s.is_runnable(1) && s.is_runnable(3));
        assert!(!s.is_runnable(2));
        assert_eq!(io.epoll_count, 1);

        // EPOLLET edge on ep1 was NOT consumed by supervisor's nested epoll_wait!
        let mut out = libc::epoll_event { events: 0, u64: 0 };
        assert_eq!(unsafe { libc::epoll_wait(ep1, &mut out, 1, 0) }, 1);
        let got = out.u64;
        assert_eq!(got, 11);

        // Signalfd wakeup for pid wakes remaining ep2 waiter even without kernel readiness.
        io.mark_sigfd(pid);
        io.sync(&mut s, c);
        assert!(s.is_runnable(2));
        assert_eq!(io.epoll_count, 0);

        unsafe {
            libc::close(ep1);
            libc::close(ep2);
            libc::close(p1[0]);
            libc::close(p1[1]);
            libc::close(p2[0]);
            libc::close(p2[1]);
        }
    }

    #[test]
    fn poll1_honors_events_and_lock_waiters_tracked() {
        let mem = ctl();
        let c = unsafe { Ctl::at(mem.as_ptr() as *mut u8) };
        let mut s = Sched::new(1, 8);
        let mut io = Io::default();
        let pid = std::process::id() as i32;
        for i in 0..3 {
            s.add(i, pid + i as i32, pid, 0);
        }
        let mut p = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);

        // Slot 1 polls p[0] for POLLIN only.
        let dir_in = PARK_IN | ((libc::POLLIN as u64) << 32);
        assert_eq!(
            io.park(
                &mut s,
                c,
                1,
                [0, NO_DEADLINE, p[0] as u64, dir_in, proto::nr::PPOLL, 1],
                100,
                Some(MayPark::for_test(1)),
            ),
            None
        );
        // Slot 2 waits on a flock lock (Broadcast + lock_waiters).
        assert_eq!(
            io.park(
                &mut s,
                c,
                2,
                [0, NO_DEADLINE, p[0] as u64, PARK_LOCK, proto::nr::FLOCK, 1],
                100,
                Some(MayPark::for_test(2)),
            ),
            None
        );
        io.refresh(&s, c);
        assert_eq!(c.io.lock_waiters.load(Relaxed), 1);

        // Bump wakes Broadcast lock waiter (slot 2) but NOT empty pipe poll(POLLIN) (slot 1).
        bump(c);
        io.sync(&mut s, c);
        assert!(!s.is_runnable(1));
        assert!(s.is_runnable(2));
        assert_eq!(c.io.lock_waiters.load(Relaxed), 0);

        // Writing to pipe wakes slot 1.
        let b = [7u8];
        assert_eq!(unsafe { libc::write(p[1], b.as_ptr() as *const _, 1) }, 1);
        bump(c);
        io.sync(&mut s, c);
        assert!(s.is_runnable(1));

        unsafe {
            libc::close(p[0]);
            libc::close(p[1]);
        }
    }
}
