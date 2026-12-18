//! Retry an operation that waits on a `/dev` node (its creation, its
//! chown by udev, its last close) by watching it with inotify, as
//! kublk's `wait_ublk_dev()` does, instead of sleeping.
//!
//! After a failed try, wait for an event about the node or for a backoff
//! that doubles from [`BACKOFF_MIN`] up to the caller's old polling tick.
//! An event resets the backoff; events about other files are ignored.
//! The backoff covers changes no event marks, such as the driver's
//! release work after `IN_CLOSE`. Without inotify (`EMFILE`, ...) the
//! old tick is used, with a warning.
//!
//! No ring code: the async form gets its ring through a hook. Needs only
//! `libc`, `log`, `futures-timer` and Rust 1.80 (the 0.4 MSRV).

use std::future::Future;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// First wait after a failed try.
pub(crate) const BACKOFF_MIN: Duration = Duration::from_millis(1);

/// Directory-entry events, watched on the directory; the rest are
/// watched on the node.
const DIR_EVENTS: u32 = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO;

/// The verdict of one try.
pub(crate) enum Attempt<T> {
    /// Finished, successfully or not: return this.
    Done(T),
    /// Not yet; this is the result should the time run out.
    Again(T),
}

/// Wait between tries: doubles from [`BACKOFF_MIN`] up to `max`.
struct Backoff {
    cur: Duration,
    max: Duration,
}

impl Backoff {
    fn new(max: Duration) -> Self {
        Backoff {
            cur: BACKOFF_MIN.min(max),
            max,
        }
    }

    fn next(&mut self) -> Duration {
        let d = self.cur;
        self.cur = (d * 2).min(self.max);
        d
    }

    fn reset(&mut self) {
        self.cur = BACKOFF_MIN.min(self.max);
    }
}

/// An inotify watch for the events in `mask` about one node: on the node
/// itself when possible, so other files cannot wake it, else on its
/// directory, keeping only events that name the node.
pub(crate) struct NodeWatch {
    fd: OwnedFd,
    /// The node's name, for a directory watch; `None` on the node itself.
    name: Option<Vec<u8>>,
    mask: u32,
}

impl NodeWatch {
    pub(crate) fn new(path: &Path, mask: u32) -> std::io::Result<Self> {
        let name = path
            .file_name()
            .ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))?
            .as_bytes()
            .to_vec();
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };

        // SAFETY: plain syscall; the fd is owned right below.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let add = |p: &Path| -> std::io::Result<()> {
            let p = std::ffi::CString::new(p.as_os_str().as_bytes())?;
            // SAFETY: `p` is a valid C string for the call's duration.
            if unsafe { libc::inotify_add_watch(fd.as_raw_fd(), p.as_ptr(), mask) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        };
        if mask & DIR_EVENTS == 0 && add(path).is_ok() {
            return Ok(NodeWatch {
                fd,
                name: None,
                mask,
            });
        }
        add(dir)?;
        Ok(NodeWatch {
            fd,
            name: Some(name),
            mask,
        })
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Drain queued events; true if one is about the node.
    pub(crate) fn drain(&self) -> bool {
        // Room for many events, aligned for `struct inotify_event`.
        let mut buf = [0u64; 512];
        let mut hit = false;
        loop {
            // SAFETY: `buf` is valid for writes of its whole size.
            let n = unsafe {
                libc::read(
                    self.fd(),
                    buf.as_mut_ptr().cast(),
                    std::mem::size_of_val(&buf),
                )
            };
            if n <= 0 {
                // EAGAIN: drained. Other errors count as no event.
                return hit;
            }
            // SAFETY: the kernel wrote `n` bytes into `buf`.
            let bytes =
                unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize) };
            hit |= events_match(bytes, self.name.as_deref(), self.mask);
        }
    }

    /// Block until an event about the node arrives or `timeout` passes.
    fn wait(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let mut pfd = libc::pollfd {
                fd: self.fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // Round up: a sub-millisecond rest must still sleep.
            let ms = left.as_micros().div_ceil(1000).min(i32::MAX as u128) as i32;
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut pfd, 1, ms) };
            if self.drain() {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
        }
    }
}

/// Whether `buf` (a run of `struct inotify_event`) holds an event in
/// `mask` about the node: one naming `name`, or any if `name` is `None`.
/// `IN_Q_OVERFLOW` matches too, as an event may have been lost.
fn events_match(buf: &[u8], name: Option<&[u8]>, mask: u32) -> bool {
    const HDR: usize = std::mem::size_of::<libc::inotify_event>();
    let mut off = 0;
    let mut hit = false;
    while off + HDR <= buf.len() {
        // SAFETY: `HDR` bytes are in bounds; unaligned read of plain data.
        let ev: libc::inotify_event =
            unsafe { std::ptr::read_unaligned(buf[off..].as_ptr().cast()) };
        let end = (off + HDR + ev.len as usize).min(buf.len());
        // The name is NUL-padded up to `len`.
        let ev_name = buf[off + HDR..end].split(|&b| b == 0).next().unwrap_or(&[]);
        let named = match name {
            Some(n) => ev_name == n,
            None => true,
        };
        if ev.mask & libc::IN_Q_OVERFLOW != 0 || (ev.mask & mask != 0 && named) {
            hit = true;
        }
        off += HDR + ev.len as usize;
    }
    hit
}

/// Set up the watch, or say why the old polling is used instead.
fn watch_or_warn(path: &Path, mask: u32, tick: Duration) -> Option<NodeWatch> {
    match NodeWatch::new(path, mask) {
        Ok(w) => Some(w),
        Err(e) => {
            log::warn!(
                "inotify on {} failed ({}), polling every {:?} instead",
                path.display(),
                e,
                tick
            );
            None
        }
    }
}

/// Try `attempt` until it is [`Attempt::Done`] or `cap` passes. Between
/// tries, wait for an event in `mask` about `path` or for the backoff (at
/// most `tick`, the old polling period); without inotify, wait `tick`.
/// Blocks the thread.
///
/// The watch is set up only after a failed first try, then the operation
/// is tried once more, so a change between the two is not missed.
pub(crate) fn retry_blocking<T>(
    path: &Path,
    mask: u32,
    cap: Duration,
    tick: Duration,
    mut attempt: impl FnMut() -> Attempt<T>,
) -> T {
    let deadline = Instant::now() + cap;
    if let Attempt::Done(t) = attempt() {
        return t;
    }
    let watch = watch_or_warn(path, mask, tick);
    let mut backoff = Backoff::new(tick);
    loop {
        let last = match attempt() {
            Attempt::Done(t) => return t,
            Attempt::Again(t) => t,
        };
        let now = Instant::now();
        if now >= deadline {
            return last;
        }
        let left = deadline - now;
        match &watch {
            Some(w) => {
                if w.wait(backoff.next().min(left)) {
                    backoff.reset();
                }
            }
            None => std::thread::sleep(tick.min(left)),
        }
    }
}

/// [`retry_blocking`] without blocking the thread.
///
/// `poll(fd, timeout)` returns a future that resolves when `fd` is
/// readable or `timeout` passes (`false` if the poll failed), or `None`
/// if it cannot be submitted; either failure falls back to a timer. The
/// poll must complete through a ring this thread parks on: while other
/// ring ops are in flight, a wake from another thread (the timer
/// fallback's included) is only seen at the reactor's park timeout (1 s,
/// 20 s while the queue is idle).
pub(crate) async fn retry_async<T, A, AF, P, PF>(
    path: &Path,
    mask: u32,
    cap: Duration,
    tick: Duration,
    mut attempt: A,
    mut poll: P,
) -> T
where
    A: FnMut() -> AF,
    AF: Future<Output = Attempt<T>>,
    P: FnMut(RawFd, Duration) -> Option<PF>,
    PF: Future<Output = bool>,
{
    let deadline = Instant::now() + cap;
    if let Attempt::Done(t) = attempt().await {
        return t;
    }
    let watch = watch_or_warn(path, mask, tick);
    let mut backoff = Backoff::new(tick);
    loop {
        let last = match attempt().await {
            Attempt::Done(t) => return t,
            Attempt::Again(t) => t,
        };
        let now = Instant::now();
        if now >= deadline {
            return last;
        }
        let left = deadline - now;
        let Some(w) = &watch else {
            futures_timer::Delay::new(tick.min(left)).await;
            continue;
        };
        // Wait out this backoff slice, ignoring other nodes' events.
        let end = now + backoff.next().min(left);
        loop {
            let rest = end.saturating_duration_since(Instant::now());
            let polled = match poll(w.fd(), rest) {
                Some(f) => f.await,
                None => false,
            };
            if !polled {
                futures_timer::Delay::new(rest).await;
            }
            if w.drain() {
                backoff.reset();
                break;
            }
            if Instant::now() >= end {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn event(mask: u32, name: &[u8], padded: usize) -> Vec<u8> {
        let mut name = name.to_vec();
        name.resize(padded, 0);
        let ev = libc::inotify_event {
            wd: 1,
            mask,
            cookie: 0,
            len: name.len() as u32,
        };
        // SAFETY: reading the bytes of a plain C struct.
        let hdr = unsafe {
            std::slice::from_raw_parts(
                (&ev as *const libc::inotify_event).cast::<u8>(),
                std::mem::size_of_val(&ev),
            )
        };
        let mut v = hdr.to_vec();
        v.extend_from_slice(&name);
        v
    }

    #[test]
    fn events_match_name_and_mask() {
        let close = libc::IN_CLOSE_WRITE;
        let ublkc0: Option<&[u8]> = Some(b"ublkc0");
        assert!(events_match(
            &event(close, b"ublkc0", 16),
            ublkc0,
            libc::IN_CLOSE
        ));
        // Another node, a prefix of the name, a different event: no match.
        assert!(!events_match(
            &event(close, b"ublkc01", 16),
            ublkc0,
            libc::IN_CLOSE
        ));
        assert!(!events_match(
            &event(close, b"ublkc", 16),
            ublkc0,
            libc::IN_CLOSE
        ));
        assert!(!events_match(
            &event(libc::IN_CREATE, b"ublkc0", 16),
            ublkc0,
            libc::IN_CLOSE
        ));
        // Found behind another event, and on overflow.
        let mut two = event(libc::IN_ATTRIB, b"ublkb3", 16);
        two.extend(event(libc::IN_CLOSE_NOWRITE, b"ublkc0", 32));
        assert!(events_match(&two, ublkc0, libc::IN_CLOSE));
        assert!(events_match(
            &event(libc::IN_Q_OVERFLOW, b"", 0),
            ublkc0,
            libc::IN_CLOSE
        ));
        // A watch on the node itself: its events carry no name.
        assert!(events_match(&event(close, b"", 0), None, libc::IN_CLOSE));
        assert!(!events_match(
            &event(libc::IN_IGNORED, b"", 0),
            None,
            libc::IN_CLOSE
        ));
    }

    #[test]
    fn backoff_doubles_to_the_tick_and_resets() {
        let seq = |tick| {
            let mut b = Backoff::new(Duration::from_millis(tick));
            (0..9)
                .map(|_| b.next().as_millis() as u64)
                .collect::<Vec<_>>()
        };
        assert_eq!(seq(100), [1, 2, 4, 8, 16, 32, 64, 100, 100]);
        assert_eq!(seq(10), [1, 2, 4, 8, 10, 10, 10, 10, 10]);
        let mut b = Backoff::new(Duration::from_millis(100));
        b.next();
        b.next();
        b.reset();
        assert_eq!(b.next(), BACKOFF_MIN);
    }

    /// Creates and removes files next to the watched node until dropped.
    struct Churn(Arc<AtomicBool>, Option<std::thread::JoinHandle<u64>>);

    impl Churn {
        fn new(dir: &Path) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let (s, other) = (stop.clone(), dir.join("other"));
            Churn(
                stop,
                Some(std::thread::spawn(move || {
                    let mut n = 0;
                    while !s.load(Ordering::Relaxed) {
                        std::fs::write(&other, b"").unwrap();
                        std::fs::remove_file(&other).unwrap();
                        n += 1;
                    }
                    n
                })),
            )
        }

        fn stop(mut self) -> u64 {
            self.0.store(true, Ordering::Relaxed);
            self.1.take().unwrap().join().unwrap()
        }
    }

    impl Drop for Churn {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    /// Tick for the wake tests: with backoff tries at 1, 3, 7, ..., 255 and
    /// 511 ms, a change at 300 ms is seen ~200 ms late without the event.
    const TICK: Duration = Duration::from_secs(5);

    /// A node created by another thread wakes the wait through its event,
    /// before the backoff would.
    #[test]
    fn retry_blocking_wakes_on_the_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        let p2 = path.clone();
        let tries = Cell::new(0);
        let creator = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            std::fs::write(&p2, b"").unwrap();
            Instant::now()
        });
        let found = retry_blocking(&path, libc::IN_CREATE, Duration::from_secs(5), TICK, || {
            tries.set(tries.get() + 1);
            if path.exists() {
                Attempt::Done(Instant::now())
            } else {
                Attempt::Again(Instant::now())
            }
        });
        let created = creator.join().unwrap();
        assert!(path.exists());
        assert!(found.duration_since(created) < Duration::from_millis(50));
        assert!(tries.get() < 20, "{} tries", tries.get());
    }

    /// Events about other files add no tries: they follow the backoff.
    #[test]
    fn retry_blocking_waits_through_other_events() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        let churn = Churn::new(dir.path());
        let tries = Cell::new(0);
        retry_blocking(
            &path,
            libc::IN_CREATE,
            Duration::from_millis(400),
            Duration::from_millis(100),
            || {
                tries.set(tries.get() + 1);
                Attempt::Again(())
            },
        );
        let others = churn.stop();
        assert!(others > 100, "only {} other events", others);
        // 400 ms of backoff: 1+1+2+4+...+64+100+100 ms, a dozen tries.
        assert!(tries.get() < 20, "{} tries", tries.get());
    }

    /// `IN_CLOSE` is watched on the node itself: its close wakes the wait
    /// at once, and other files' closes never reach it.
    #[test]
    fn retry_blocking_wakes_on_the_node_close() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        std::fs::write(&path, b"").unwrap();
        assert!(NodeWatch::new(&path, libc::IN_CLOSE)
            .unwrap()
            .name
            .is_none());
        assert!(NodeWatch::new(&path, libc::IN_CREATE)
            .unwrap()
            .name
            .is_some());

        let churn = Churn::new(dir.path());
        let done = Arc::new(AtomicBool::new(false));
        let (p2, d2) = (path.clone(), done.clone());
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(std::fs::File::open(&p2).unwrap());
            let t = Instant::now();
            d2.store(true, Ordering::Release);
            t
        });
        let tries = Cell::new(0);
        let found = retry_blocking(&path, libc::IN_CLOSE, Duration::from_secs(5), TICK, || {
            tries.set(tries.get() + 1);
            if done.load(Ordering::Acquire) {
                Attempt::Done(Instant::now())
            } else {
                Attempt::Again(Instant::now())
            }
        });
        let close = closer.join().unwrap();
        churn.stop();
        assert!(found.duration_since(close) < Duration::from_millis(50));
        assert!(tries.get() < 20, "{} tries", tries.get());
    }

    /// Without inotify (here, a missing directory) the fixed polling still
    /// works and the cap holds.
    #[test]
    fn retry_blocking_falls_back_without_inotify() {
        let path = Path::new("/nonexistent-devwatch-dir/node");
        let tries = Cell::new(0);
        let r = retry_blocking(
            path,
            libc::IN_CREATE,
            Duration::from_secs(5),
            Duration::from_millis(10),
            || {
                tries.set(tries.get() + 1);
                if tries.get() == 4 {
                    Attempt::Done(true)
                } else {
                    Attempt::Again(false)
                }
            },
        );
        assert!(r);

        let start = Instant::now();
        let r = retry_blocking(
            path,
            libc::IN_CREATE,
            Duration::from_millis(100),
            Duration::from_millis(10),
            || Attempt::Again(7),
        );
        assert_eq!(r, 7);
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(100) && took < Duration::from_millis(500),
            "{:?}",
            took
        );
    }
}
