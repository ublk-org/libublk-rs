//! inotify waits on `/dev` nodes for the integration tests: a copy of
//! the crate-private `devwatch` (between tries, wait for an event naming
//! the node or a 1-50 ms backoff). No polling fallback: an inotify
//! failure fails the test.

#![allow(dead_code)]

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

const BACKOFF_MIN: Duration = Duration::from_millis(1);
const BACKOFF_MAX: Duration = Duration::from_millis(50);

/// An inotify watch on the directory of `path`, for events in `mask`
/// that name it.
struct NodeWatch {
    fd: OwnedFd,
    name: Vec<u8>,
    mask: u32,
}

impl NodeWatch {
    fn new(path: &Path, mask: u32) -> Self {
        let name = path.file_name().unwrap().as_bytes().to_vec();
        let dir = std::ffi::CString::new(path.parent().unwrap().as_os_str().as_bytes()).unwrap();
        // SAFETY: plain syscall; the fd is owned right below.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(
            fd >= 0,
            "inotify_init1: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: `fd` is a fresh descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: `dir` is a valid C string for the call's duration.
        let wd = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), dir.as_ptr(), mask) };
        assert!(
            wd >= 0,
            "inotify_add_watch {:?}: {}",
            dir,
            std::io::Error::last_os_error()
        );
        NodeWatch { fd, name, mask }
    }

    /// Block until an event names the node or `timeout` passes.
    fn wait(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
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

    /// Drain queued events; true if one names the node.
    fn drain(&self) -> bool {
        const HDR: usize = std::mem::size_of::<libc::inotify_event>();
        let mut buf = [0u64; 512];
        let mut hit = false;
        loop {
            // SAFETY: `buf` is valid for writes of its whole size.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    std::mem::size_of_val(&buf),
                )
            };
            if n <= 0 {
                return hit;
            }
            // SAFETY: the kernel wrote `n` bytes into `buf`.
            let bytes =
                unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize) };
            let mut off = 0;
            while off + HDR <= bytes.len() {
                // SAFETY: `HDR` bytes are in bounds; plain data.
                let ev: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(bytes[off..].as_ptr().cast()) };
                let end = (off + HDR + ev.len as usize).min(bytes.len());
                let name = bytes[off + HDR..end]
                    .split(|&b| b == 0)
                    .next()
                    .unwrap_or(&[]);
                if ev.mask & libc::IN_Q_OVERFLOW != 0
                    || (ev.mask & self.mask != 0 && name == self.name.as_slice())
                {
                    hit = true;
                }
                off += HDR + ev.len as usize;
            }
        }
    }
}

/// Call `check` until it returns `Some` or `timeout` passes (then
/// `None`), waiting in between for an event in `mask` naming `path`.
pub fn wait_until<T>(
    path: &Path,
    mask: u32,
    timeout: Duration,
    mut check: impl FnMut() -> Option<T>,
) -> Option<T> {
    let deadline = Instant::now() + timeout;
    if let Some(t) = check() {
        return Some(t);
    }
    // Watch only now, and check once more so a change before the watch is
    // not missed.
    let watch = NodeWatch::new(path, mask);
    let mut backoff = BACKOFF_MIN;
    loop {
        if let Some(t) = check() {
            return Some(t);
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        if watch.wait(backoff.min(deadline - now)) {
            backoff = BACKOFF_MIN;
        } else {
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }
}

/// Wait up to `timeout_ms` until `path` exists (`want`) or is gone (`!want`).
pub fn wait_for_path(path: &Path, want: bool, timeout_ms: u64) -> bool {
    let mask = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_TO | libc::IN_MOVED_FROM;
    wait_until(path, mask, Duration::from_millis(timeout_ms), || {
        (path.exists() == want).then_some(())
    })
    .is_some()
}
