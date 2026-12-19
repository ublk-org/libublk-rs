//! Executor-agnostic driving of the thread-local ublk io_urings.
//!
//! The op futures in [`crate::ops`] (and the async `UblkQueue`/`UblkCtrl`
//! methods built on them) are plain futures: they need *some* code to
//! flush SQEs, wait for CQEs, and wake them. This module is that code,
//! independent of any executor:
//!
//! - [`reap_events`] — non-blocking: drain both thread-local rings and
//!   wake the futures their CQEs complete.
//! - [`wait_and_reap_events`] — blocking: park the thread inside
//!   `io_uring_enter` until at least one future has been woken (or no
//!   ops remain in flight). Its [`ParkOutcome`] says which happened.
//! - [`has_pending_ops`] — whether any op is still in flight.
//! - [`ring_error`] — the lasting `io_uring_enter` error that ended this
//!   thread's ring, if any (see [`ParkOutcome::RingFailed`]).
//!
//! # Integrating an executor
//!
//! Run tasks until none is runnable, then call [`wait_and_reap_events`];
//! the woken futures make their tasks runnable again. With an executor
//! exposing an idle/park hook, call it from the hook — that is exactly
//! what the built-in `UblkRuntime` (the `tokio` feature) does with
//! Tokio's `on_thread_park`. With a hand-rolled loop:
//!
//! ```no_run
//! use libublk::reactor::{wait_and_reap_events, ParkOutcome};
//! # fn executor_has_runnable_tasks() -> bool { false }
//! # fn run_runnable_tasks() {}
//! # fn all_tasks_finished() -> bool { true }
//! # fn park_on_own_primitive() {}
//! while !all_tasks_finished() {
//!     while executor_has_runnable_tasks() {
//!         run_runnable_tasks();
//!     }
//!     match wait_and_reap_events() {
//!         // Futures were woken, or the safety timeout expired while ops
//!         // are still in flight: loop back into the scheduler, since
//!         // this call is the only CQE consumer.
//!         ParkOutcome::Woken | ParkOutcome::SafetyTimeout => {}
//!         // No CQE can arrive; sleeping on another primitive is safe.
//!         ParkOutcome::NoPendingOps => park_on_own_primitive(),
//!         // The ring is unusable: no op on this thread will complete.
//!         // The device is being stopped; end the thread's tasks.
//!         ParkOutcome::RingFailed => break,
//!         _ => {}
//!     }
//! }
//! ```
//!
//! A thread may own the per-queue ring, the control ring, or both. With
//! both, the queue ring is the single park primitive and the control
//! ring is bridged into it with a `PollAdd` on the control ring fd, so
//! control-command completions wake the parked thread promptly.

use crate::op::{ublk_reap_and_wake, WakerBatch, RESERVED_USER_DATA_MIN};
use io_uring::{opcode, types};
use std::cell::Cell;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};

/// user_data of the PollAdd SQE bridging the control ring into the queue
/// ring: [`wait_for_cqe`] arms it, [`reap_queue_ring`] recognizes it to
/// re-arm. It lies in the op slab's reserved range, so the reaper passes
/// its CQE through without a slab lookup.
const CTRL_POLL_DATA: u64 = u64::MAX;
// Guards future edits of either constant.
#[allow(clippy::absurd_extreme_comparisons)]
const _: () = assert!(CTRL_POLL_DATA >= RESERVED_USER_DATA_MIN);

/// Backstop wait inside [`wait_and_reap_events`]: bounds the damage of
/// any missed wakeup without ever being the intended wake mechanism
/// (CQEs wake the park long before this). An idle queue waits
/// [`PARK_IDLE_SECS`] instead.
const PARK_SAFETY_SECS: u64 = 1;

/// The park's wait while the queue is idle: as long as the sync event
/// loop's. The next request comes as a CQE, so waking every second
/// would only cost wakeups.
const PARK_IDLE_SECS: u64 = crate::io::UblkQueue::UBLK_QUEUE_IDLE_SECS as u64;

/// Whether an idle queue may park in `poll(2)` when the kernel has no
/// `IORING_ENTER_NO_IOWAIT`, see [`set_idle_poll_fallback`].
static IDLE_POLL_FALLBACK: AtomicBool = AtomicBool::new(false);

/// `IORING_ENTER_GETEVENTS` (the io-uring crate keeps its `sys` private).
const IORING_ENTER_GETEVENTS: u32 = 1;

/// On kernels without `IORING_ENTER_NO_IOWAIT` (before 6.15), let an idle
/// queue sleep in `poll(2)` on its ring fd instead of in
/// `io_uring_enter`, so that it is not counted as iowait. Off by default;
/// set it before the queues start.
///
/// Before 6.15, `io_cqring_wait` marks the task as in iowait whenever it
/// has requests in flight, and a ublk queue always has its FETCH
/// commands in flight: every idle queue thread shows in iowait,
/// `procs_blocked` and io pressure. `poll(2)` is an ordinary
/// interruptible sleep. The ring fd turns readable when a CQE is posted,
/// and task work queued for the thread (how the driver hands it a
/// request) wakes the sleep with `TIF_NOTIFY_SIGNAL`, so no wakeup is
/// lost. A busy queue keeps waiting in `io_uring_enter`, which keeps the
/// iowait boost schedutil gives low-QD I/O; so does every queue on
/// kernels that have `NO_IOWAIT`, see [`wait_flags`].
pub fn set_idle_poll_fallback(on: bool) {
    IDLE_POLL_FALLBACK.store(on, Ordering::Relaxed);
}

/// Wait for `want` CQEs within `args`' timeout (`secs`), as
/// `submit_with_args_and_flags` does, choosing how to sleep: with
/// [`wait_flags`], or in `poll(2)` while `idle` on a kernel without
/// `NO_IOWAIT` when [`set_idle_poll_fallback`] is on. A wait that ends
/// with no CQE is `Err(ETIME)` either way.
pub(crate) fn wait_cqes(
    ring: &mut io_uring::IoUring,
    want: usize,
    args: &types::SubmitArgs<'_, '_>,
    secs: u64,
    idle: bool,
) -> std::io::Result<usize> {
    if parks_in_poll(
        want,
        idle,
        ring.params().is_feature_no_iowait(),
        IDLE_POLL_FALLBACK.load(Ordering::Relaxed),
    ) {
        return park_in_poll(ring, secs);
    }
    let flags = wait_flags(ring.params(), idle);
    ring.submitter()
        .submit_with_args_and_flags(want, args, flags)
}

/// Whether [`wait_cqes`] sleeps in `poll(2)`: only to wait for a CQE on
/// an idle queue, with the fallback on, on a kernel without `NO_IOWAIT`.
fn parks_in_poll(want: usize, idle: bool, no_iowait: bool, fallback: bool) -> bool {
    want > 0 && idle && !no_iowait && fallback
}

/// Submit, sleep in `poll(2)` on the ring fd for at most `secs` unless a
/// CQE is already there, then enter once more without waiting
/// (`min_complete` 0) so that overflowed CQEs and pending task work reach
/// the CQ. `Err(ETIME)` when no CQE came.
fn park_in_poll(ring: &mut io_uring::IoUring, secs: u64) -> std::io::Result<usize> {
    let submitted = ring.submitter().submit()?;
    if ring.completion().is_empty() {
        let mut pfd = libc::pollfd {
            fd: ring.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = i32::try_from(secs.saturating_mul(1000)).unwrap_or(i32::MAX);
        // SAFETY: one valid pollfd, nfds 1.
        if unsafe { libc::poll(&mut pfd, 1, ms) } < 0 {
            let err = std::io::Error::last_os_error();
            // A signal or task work cut the sleep: the CQ may have news.
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }
    }
    // SAFETY: no SQEs and no argument are passed.
    unsafe {
        ring.submitter()
            .enter::<libc::sigset_t>(0, 0, IORING_ENTER_GETEVENTS, None)
    }?;
    if ring.completion().is_empty() {
        return Err(std::io::Error::from_raw_os_error(libc::ETIME));
    }
    Ok(submitted)
}

std::thread_local! {
    /// Whether the control-ring PollAdd bridge is currently armed in the
    /// queue ring.
    static CTRL_POLL_ARMED: Cell<bool> = const { Cell::new(false) };
    /// errno of the lasting `io_uring_enter` failure that ended this
    /// thread's ring, 0 while the ring works.
    static RING_ERROR: Cell<i32> = const { Cell::new(0) };
}

/// The lasting error (a positive errno) that `io_uring_enter` returned
/// for this thread's ring, `None` while the ring works.
///
/// Once set, [`wait_and_reap_events`] returns
/// [`ParkOutcome::RingFailed`]: ops in flight on this thread will never
/// complete, and the thread's ublk device, if it serves one, has been
/// asked to stop. A device with `UBLK_F_USER_RECOVERY` is left alone
/// instead: end the daemon, so that a new one can recover the device.
/// A task that must not wait forever can check this after it is woken;
/// the `run_io_tasks` queue body does, and returns the error.
pub fn ring_error() -> Option<i32> {
    match RING_ERROR.with(|e| e.get()) {
        0 => None,
        errno => Some(errno),
    }
}

/// Whether `io_uring_enter` may succeed when called again after failing
/// with `errno`. `EINTR` (a signal), `EBUSY` (completions must be reaped
/// first) and `EAGAIN` (the kernel is short of memory for requests) are
/// passing states. Every other error is treated as lasting. Most of
/// them describe the ring or the call itself -- a closed or foreign
/// fd, a ring being torn down, a bad argument -- and return again on
/// every later call. `EBADR` is returned once, but it reports that the
/// kernel dropped a completion: the op that waits for it never ends,
/// so this thread's state is lost all the same.
fn enter_error_is_transient(errno: i32) -> bool {
    matches!(errno, libc::EINTR | libc::EBUSY | libc::EAGAIN)
}

/// What one [`wait_for_cqe`] sleep ended with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    /// The wait returned: a CQE may be there.
    Waited,
    /// A passing error: wait again.
    Retry,
    /// The safety timeout expired, or the thread has no ring.
    Timeout,
    /// `io_uring_enter` failed for good, see [`ring_failed`].
    Failed,
}

/// Handle a lasting `io_uring_enter` error. The first one is recorded
/// and logged, the thread's queue is marked stopping and its device is
/// asked to stop: with a dead ring this thread can neither fetch nor
/// commit io commands, so the device cannot be served any more, and
/// only stopping it lets the other queue threads (and `run_target`)
/// end. A device with `UBLK_F_USER_RECOVERY` is not stopped, see
/// `io::queue_ring_failed`. Later errors sleep one safety period
/// instead: returning at once would make the executor call straight
/// back and spin on the error.
#[cold]
fn ring_failed(errno: i32) -> WaitOutcome {
    if RING_ERROR.with(|e| e.replace(errno)) == 0 {
        log::error!(
            "ublk reactor: io_uring_enter failed for good: {}; this \
             thread's ops will not complete",
            std::io::Error::from_raw_os_error(errno)
        );
        if let Some(dev_id) = crate::io::queue_ring_failed(errno) {
            crate::ctrl::stop_dev_detached(dev_id);
        }
    } else {
        std::thread::sleep(std::time::Duration::from_secs(PARK_SAFETY_SECS));
    }
    WaitOutcome::Failed
}

/// Whether any op is still in flight on this thread. When `false`, a
/// [`wait_and_reap_events`] call would return immediately: there is
/// nothing a CQE could wake.
pub fn has_pending_ops() -> bool {
    crate::op::has_pending_ops()
}

/// Drain both thread-local rings once, waking the future behind each
/// CQE. Non-blocking. Returns the number of CQEs handled.
pub fn reap_events() -> usize {
    let (q, _) = reap_queue_ring();
    let (c, _) = reap_ctrl_ring();
    q + c
}

/// As [`reap_events`], also reporting how many wakers were woken:
/// sentinel and orphan CQEs drain without making any task runnable, and
/// the park path must not mistake them for progress.
fn reap_events_counting_wakes() -> (usize, usize) {
    let (qn, qw) = reap_queue_ring();
    let (cn, cw) = reap_ctrl_ring();
    (qn + cn, qw + cw)
}

/// What a [`wait_and_reap_events`] pass ended with; tells the executor
/// whether it must keep its scheduler loop alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "the outcome decides whether the executor may park on its \
              own primitive; it may only after NoPendingOps"]
#[non_exhaustive]
pub enum ParkOutcome {
    /// At least one waker was woken. That does not prove the executor
    /// has runnable work: the waker may belong to a task that has
    /// ended while its op lives on elsewhere. Ops may still be in
    /// flight, so the rule of `SafetyTimeout` applies here too.
    Woken,
    /// No op is in flight: a CQE cannot occur, so the executor may park
    /// on its own primitive (cross-thread wakes still reach it there).
    NoPendingOps,
    /// The park-safety timeout expired with ops still in flight and no
    /// waker woken. The executor MUST NOT park on a primitive that CQEs
    /// cannot reach: it may hold deferred runnable work, and the next
    /// pass of this function is the only CQE consumer. The same holds
    /// after every outcome but `NoPendingOps`.
    SafetyTimeout,
    /// `io_uring_enter` failed with a lasting error ([`ring_error`]
    /// tells which), with ops still in flight. They will never
    /// complete. If the thread serves a ublk queue, the queue is marked
    /// stopping and its device has been asked to stop. The executor
    /// must re-enter its scheduler loop as for `SafetyTimeout`, and
    /// should end the thread's tasks: wake the `block_on` root so it can
    /// check [`ring_error`]. Every later pass sleeps one safety period
    /// and returns this again.
    RingFailed,
}

/// Park the thread until at least one op future has been woken, or
/// until the park-safety timeout expires: reap both rings, and if
/// nothing was woken while ops remain in flight, flush pending SQEs and
/// sleep in `io_uring_enter` for at most one safety period (1s), or 20s
/// while the thread's queue is idle (see `UblkQueue::is_idle`).
///
/// Returns immediately when no ops are in flight, so an executor may
/// call this unconditionally from its idle hook.
///
/// Cross-thread wake latency: while ops ARE in flight — for a ublk
/// queue thread that is always, its FETCH commands stay armed — the
/// thread sleeps inside `io_uring_enter`, which a cross-thread wake
/// (channel send, join-handle completion) cannot interrupt. Such a
/// wake is observed at the next CQE or, at the latest, when the
/// timeout fires: 1s, or 20s while the queue is idle. Nothing is lost,
/// but anything signalling a queue thread from outside pays up to
/// that much latency per round-trip. Latency-sensitive cross-thread
/// signalling should go through the ring instead (e.g. poll an
/// eventfd via [`crate::ops::poll_add`] and write it to wake).
///
/// The safety-timeout path also returns, without any woken waker: the
/// executor may have parked while still holding runnable (deferred)
/// work, and only returning lets that work -- which may be what
/// generates the next CQE -- run. An executor whose idle loop simply
/// calls this function again is naturally live. One that would instead
/// fall back to a park primitive CQEs cannot wake (as Tokio's condvar
/// parker does) must inspect the returned [`ParkOutcome`] and re-enter
/// its scheduler loop on every outcome but
/// [`ParkOutcome::NoPendingOps`]. That includes [`ParkOutcome::Woken`]:
/// a woken waker need not make anything runnable, and ops are still in
/// flight. `UblkRuntime` (the `tokio` feature) does this by waking its
/// `block_on` root.
pub fn wait_and_reap_events() -> ParkOutcome {
    let mut waited = false;
    loop {
        let (n, woken) = reap_events_counting_wakes();
        if woken > 0 {
            return ParkOutcome::Woken;
        }
        // No CQE after a wait: it timed out (or a signal cut it short).
        // The kernel returns the submit count instead of ETIME when the
        // call also submitted.
        if waited && n == 0 {
            crate::io::queue_wait_timed_out();
            return ParkOutcome::SafetyTimeout;
        }
        if !has_pending_ops() {
            // Nothing a CQE could wake: let the executor park normally
            // so cross-thread wakes (e.g. join handles) still work.
            return ParkOutcome::NoPendingOps;
        }
        let outcome = wait_for_cqe();
        waited = outcome == WaitOutcome::Waited;
        match outcome {
            WaitOutcome::Waited | WaitOutcome::Retry => {}
            WaitOutcome::Timeout => return ParkOutcome::SafetyTimeout,
            WaitOutcome::Failed => return ParkOutcome::RingFailed,
        }
    }
}

/// Drain the queue ring's completion queue, waking the future behind each
/// CQE and doing the io-command accounting the explicit event loops used
/// to do. Returns the number of CQEs handled and of wakers woken.
fn reap_queue_ring() -> (usize, usize) {
    let (n, wakers, cmd_cnt, aborted) = crate::io::with_queue_ring_cell(|cell| {
        let Some(ring_cell) = cell else {
            return (0, WakerBatch::empty(), 0, false);
        };
        let mut ring = ring_cell.borrow_mut();
        let mut cmd_cnt = 0u32;
        let mut aborted = false;
        let (n, wakers) = ublk_reap_and_wake(&mut ring, |cqe, is_io_cmd, orphaned| {
            if cqe.user_data() == CTRL_POLL_DATA {
                CTRL_POLL_ARMED.with(|armed| armed.set(false));
            } else if is_io_cmd {
                cmd_cnt += 1;
                // An orphaned command's ABORT is stale — possibly from
                // a queue already dropped on this thread — and must not
                // flip the currently registered queue into stopping.
                if !orphaned && cqe.result() == crate::sys::UBLK_IO_RES_ABORT {
                    aborted = true;
                }
            }
        });
        (n, wakers, cmd_cnt, aborted)
    });
    if cmd_cnt > 0 {
        crate::io::update_queue_state(cmd_cnt, aborted);
    }
    // Wake with every RefCell borrow released: an inline waker may drop
    // an op future, which re-borrows the slab and the ring.
    (n, wakers.wake_all())
}

/// Drain the control ring's completion queue, waking the future behind
/// each CQE. Returns the number of CQEs handled and of wakers woken.
fn reap_ctrl_ring() -> (usize, usize) {
    let (n, wakers) = crate::ctrl::with_ctrl_ring_cell(|cell| {
        let mut guard = cell.borrow_mut();
        let Some(ring) = guard.as_mut() else {
            return (0, WakerBatch::empty());
        };
        ublk_reap_and_wake(ring, |_, _, _| {})
    });
    (n, wakers.wake_all())
}

/// Wait flags for `io_uring_enter`: `NO_IOWAIT` (Linux 6.15+) while the
/// queue is idle, since its FETCH commands, always in flight, would count
/// it as waiting for I/O. A busy queue keeps iowait: schedutil raises the
/// CPU frequency when an iowait sleep ends, and low-QD I/O needs that.
pub(crate) fn wait_flags(params: &io_uring::Parameters, idle: bool) -> io_uring::EnterFlags {
    if idle && params.is_feature_no_iowait() {
        io_uring::EnterFlags::NO_IOWAIT
    } else {
        io_uring::EnterFlags::empty()
    }
}

/// Flush pending SQEs and sleep in `io_uring_enter` until a CQE arrives
/// (or the safety timeout fires). [`WaitOutcome::Timeout`] also when the
/// thread has no ring to wait on.
fn wait_for_cqe() -> WaitOutcome {
    let has_ctrl = crate::ctrl::with_ctrl_ring_cell(|cell| cell.borrow().is_some());

    if has_ctrl {
        let has_queue = crate::io::with_queue_ring_cell(|cell| cell.is_some());
        // Flush control SQEs; when parking on the queue ring, also bridge
        // control completions into it so they wake the sleep below.
        let ctrl_fd = crate::ctrl::with_ctrl_ring_cell(|cell| {
            let mut guard = cell.borrow_mut();
            let ring = guard.as_mut().unwrap();
            let _ = ring.submit();
            ring.as_raw_fd()
        });
        if has_queue && !CTRL_POLL_ARMED.with(|armed| armed.get()) {
            let sqe = opcode::PollAdd::new(types::Fd(ctrl_fd), libc::POLLIN as _)
                .build()
                .user_data(CTRL_POLL_DATA);
            // A full SQ (FETCHes fill it at startup) is submitted to make
            // room, or a control CQE posted by the flush above wakes nothing.
            let pushed = crate::io::with_queue_ring_cell(|cell| {
                let mut ring = cell.unwrap().borrow_mut();
                // SAFETY: PollAdd carries no pointer.
                unsafe { crate::op::push_sqe(&mut ring, &sqe) }.is_ok()
            });
            // Fails only if the submit frees no slot (EAGAIN, SQPOLL, dead
            // ring); the park timeout then bounds the wait.
            CTRL_POLL_ARMED.with(|armed| armed.set(pushed));
        }
    }

    let idle = crate::io::queue_is_idle();
    let secs = if idle {
        PARK_IDLE_SECS
    } else {
        PARK_SAFETY_SECS
    };
    let timeout = types::Timespec::new().sec(secs);
    let args = types::SubmitArgs::new().timespec(&timeout);
    // One lookup of the queue ring decides where to sleep.
    let queue_res = crate::io::with_queue_ring_cell(|cell| {
        cell.map(|cell| {
            let mut ring = cell.borrow_mut();
            wait_cqes(&mut ring, 1, &args, secs, idle)
        })
    });
    let res = if let Some(res) = queue_res {
        res
    } else if has_ctrl {
        crate::ctrl::with_ctrl_ring_cell(|cell| {
            let mut guard = cell.borrow_mut();
            let ring = guard.as_mut().unwrap();
            ring.submitter().submit_with_args(1, &args)
        })
    } else {
        // No ring on this thread: nothing a CQE wait could wake.
        return WaitOutcome::Timeout;
    };

    match res {
        Ok(_) => WaitOutcome::Waited,
        Err(err) => match err.raw_os_error().unwrap_or(libc::EIO) {
            // Safety timeout: hand control back to the executor instead
            // of re-arming the wait. The executor may have parked while
            // still holding runnable (deferred) work whose progress is
            // the only way the awaited CQEs can ever be generated;
            // bouncing out once per safety period keeps that case live
            // instead of deadlocking.
            libc::ETIME => {
                crate::io::queue_wait_timed_out();
                WaitOutcome::Timeout
            }
            errno if enter_error_is_transient(errno) => WaitOutcome::Retry,
            errno => ring_failed(errno),
        },
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The executor's park hook must return within the park-safety bound
    /// when no CQE arrives, instead of re-arming the wait forever.
    ///
    /// The executor may park while it still has runnable (deferred) work
    /// -- older Tokio current-thread schedulers (1.40, for one) did
    /// exactly that at a `LocalSet` tick boundary, parking after polling
    /// only part of the spawned tasks. If the hook keeps waiting for a
    /// CQE that only those unpolled tasks can cause, startup deadlocks
    /// (observed with one spawned task per tag on a 128-deep queue: the
    /// FETCH completions the hook waits for cannot arrive before every
    /// task has submitted its FETCH and the device has started).
    #[test]
    fn test_wait_and_reap_events_bounded_without_cqe() {
        crate::io::ublk_init_task_ring(|cell| {
            if cell.get().is_none() {
                let ring = io_uring::IoUring::builder()
                    .build(64)
                    .map_err(crate::UblkError::IOError)?;
                cell.set(std::cell::RefCell::new(ring))
                    .map_err(|_| crate::UblkError::OtherError(-libc::EEXIST))?;
            }
            Ok(())
        })
        .unwrap();

        // One in-flight op whose CQE arrives long after the safety bound
        let _op = crate::ops::sleep(std::time::Duration::from_secs(5)).unwrap();

        let start = std::time::Instant::now();
        let outcome = wait_and_reap_events();
        assert!(
            start.elapsed() < std::time::Duration::from_secs(3),
            "park hook blocked past the safety timeout while the executor may hold runnable work"
        );
        // The op is still in flight and nothing was woken, so the
        // executor must be told to re-enter its scheduler loop.
        assert_eq!(outcome, ParkOutcome::SafetyTimeout);
    }

    /// A park whose wait ends with no CQE is a timeout, and marks the
    /// queue idle only if every io command is armed. The wait also
    /// submits, so the kernel returns the submit count, not ETIME.
    #[test]
    fn test_park_timeout_marks_an_armed_queue_idle() {
        use std::future::Future;
        use std::task::Context;

        crate::io::ublk_init_task_ring(|cell| {
            if cell.get().is_none() {
                let ring = io_uring::IoUring::builder()
                    .build(8)
                    .map_err(crate::UblkError::IOError)?;
                cell.set(std::cell::RefCell::new(ring))
                    .map_err(|_| crate::UblkError::OtherError(-libc::EEXIST))?;
            }
            Ok(())
        })
        .unwrap();
        let waker = crate::op::testing::noop_waker();
        let mut cx = Context::from_waker(&waker);

        for (armed, idle) in [(2, true), (1, false)] {
            crate::io::set_test_queue_state(2, armed);
            // Outlasts the wait, which submits it.
            let sleep = crate::ops::sleep(std::time::Duration::from_secs(5)).unwrap();
            let mut sleep = std::pin::pin!(sleep);
            assert!(sleep.as_mut().poll(&mut cx).is_pending());

            assert_eq!(wait_and_reap_events(), ParkOutcome::SafetyTimeout);
            assert_eq!(crate::io::queue_is_idle(), idle, "{armed} of 2 armed");
        }
        crate::io::clear_test_queue_state();
    }

    /// An idle queue's park outlasts the safety period: a 1.5 s timer
    /// wakes it. A busy queue's park still times out after 1 s.
    #[test]
    fn test_idle_queue_parks_past_the_safety_period() {
        use std::future::Future;
        use std::task::Context;

        crate::io::ublk_init_task_ring(|cell| {
            if cell.get().is_none() {
                let ring = io_uring::IoUring::builder()
                    .build(8)
                    .map_err(crate::UblkError::IOError)?;
                cell.set(std::cell::RefCell::new(ring))
                    .map_err(|_| crate::UblkError::OtherError(-libc::EEXIST))?;
            }
            Ok(())
        })
        .unwrap();
        let waker = crate::op::testing::noop_waker();
        let mut cx = Context::from_waker(&waker);

        // Idle first: the busy case leaves its timer in flight.
        for (armed, outcome) in [(2, ParkOutcome::Woken), (1, ParkOutcome::SafetyTimeout)] {
            crate::io::set_test_queue_state(2, armed);
            crate::io::queue_wait_timed_out();
            assert_eq!(crate::io::queue_is_idle(), armed == 2);

            let sleep = crate::ops::sleep(std::time::Duration::from_millis(1500)).unwrap();
            let mut sleep = std::pin::pin!(sleep);
            assert!(sleep.as_mut().poll(&mut cx).is_pending());
            // Submit it now: a wait that submits nothing gets a real ETIME.
            crate::io::with_task_io_ring_mut(|r| r.submit()).unwrap();

            assert_eq!(wait_and_reap_events(), outcome, "{armed} of 2 armed");
        }
        crate::io::clear_test_queue_state();
    }

    /// A control CQE posted by the park's flush must wake it at once,
    /// even with the queue SQ full (the ramdisk start stall).
    #[test]
    fn test_wait_wakes_on_a_ctrl_cqe_with_the_queue_sq_full() {
        use std::task::{Context, Poll};

        crate::io::ublk_init_task_ring(|cell| {
            if cell.get().is_none() {
                let ring = io_uring::IoUring::builder()
                    .build(4)
                    .map_err(crate::UblkError::IOError)?;
                cell.set(std::cell::RefCell::new(ring))
                    .map_err(|_| crate::UblkError::OtherError(-libc::EEXIST))?;
            }
            Ok(())
        })
        .unwrap();
        // Fill the SQ with unsubmitted SQEs, like FETCHes at startup.
        let _sleeps: Vec<_> = (0..4)
            .map(|_| crate::ops::sleep(std::time::Duration::from_secs(5)).unwrap())
            .collect();
        assert!(
            crate::io::with_task_io_ring_mut(|r| r.submission().is_full()),
            "needs this thread's own 4-entry ring"
        );

        crate::ctrl::ublk_init_ctrl_task_ring(|ring| {
            if ring.is_none() {
                *ring = Some(
                    io_uring::IoUring::<io_uring::squeue::Entry128>::builder()
                        .build(4)
                        .map_err(crate::UblkError::IOError)?,
                );
            }
            Ok(())
        })
        .unwrap();
        // Completes inline when the park flushes the control ring.
        let mut nop = crate::op::Op::submit_ctrl(
            |key| opcode::Nop::new().build().user_data(key).into(),
            crate::op::Resources::None,
        )
        .unwrap();
        let waker = crate::op::testing::noop_waker();
        let mut cx = Context::from_waker(&waker);
        // Poll once so its CQE has a waker.
        assert!(nop.poll_single(&mut cx).is_pending());

        let start = std::time::Instant::now();
        let outcome = wait_and_reap_events();
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "missed the control CQE, slept {elapsed:?}"
        );
        assert_eq!(outcome, ParkOutcome::Woken);
        assert!(matches!(nop.poll_single(&mut cx), Poll::Ready((0, _))));
    }

    /// Replace the thread's ring fd with `/dev/null`: every later
    /// `io_uring_enter` fails with `EOPNOTSUPP`. The ring's memory stays
    /// mapped, so pushing SQEs and reaping still work, and dropping the
    /// ring closes the replacement.
    pub(crate) fn break_task_ring() {
        crate::io::ublk_init_task_ring(|cell| {
            if cell.get().is_none() {
                let ring = io_uring::IoUring::builder()
                    .build(64)
                    .map_err(crate::UblkError::IOError)?;
                cell.set(std::cell::RefCell::new(ring))
                    .map_err(|_| crate::UblkError::OtherError(-libc::EEXIST))?;
            }
            Ok(())
        })
        .unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        let ring_fd = crate::io::with_queue_ring_cell(|cell| cell.unwrap().borrow().as_raw_fd());
        // SAFETY: both fds are open and owned by this thread.
        assert!(unsafe { libc::dup2(null.as_raw_fd(), ring_fd) } >= 0);
    }

    /// A lasting `io_uring_enter` error must be reported once, as
    /// `RingFailed`, and must not turn the park hook into a busy loop:
    /// the first pass returns at once so the executor can react, every
    /// later pass sleeps one safety period.
    #[test]
    fn test_wait_and_reap_events_reports_a_dead_ring() {
        break_task_ring();
        assert_eq!(ring_error(), None);

        let _op = crate::ops::sleep(std::time::Duration::from_secs(60)).unwrap();

        let start = std::time::Instant::now();
        assert_eq!(wait_and_reap_events(), ParkOutcome::RingFailed);
        assert!(start.elapsed() < std::time::Duration::from_millis(500));
        assert_eq!(ring_error(), Some(libc::EOPNOTSUPP));

        let start = std::time::Instant::now();
        assert_eq!(wait_and_reap_events(), ParkOutcome::RingFailed);
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(900),
            "a dead ring must not make the park hook spin"
        );
        assert_eq!(ring_error(), Some(libc::EOPNOTSUPP));
    }

    #[test]
    fn enter_errors_are_classified() {
        for errno in [libc::EINTR, libc::EBUSY, libc::EAGAIN] {
            assert!(enter_error_is_transient(errno));
        }
        for errno in [
            libc::EBADF,
            libc::EBADFD,
            libc::EBADR,
            libc::EFAULT,
            libc::EINVAL,
            libc::ENXIO,
            libc::EOPNOTSUPP,
            libc::EOWNERDEAD,
        ] {
            assert!(!enter_error_is_transient(errno));
        }
    }
}

#[cfg(test)]
mod park_in_poll_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// Set up like a queue ring (`setup_coop_taskrun`): on kernels before
    /// 6.15 its task work wakes with `TWA_SIGNAL_NO_IPI`.
    fn coop_ring() -> io_uring::IoUring {
        io_uring::IoUring::builder()
            .setup_coop_taskrun()
            .build(4)
            .unwrap()
    }

    #[test]
    fn only_an_idle_wait_on_an_old_kernel_with_the_fallback_on_polls() {
        assert!(parks_in_poll(1, true, false, true));
        for (want, idle, no_iowait, fallback) in [
            (0, true, false, true),
            (1, false, false, true),
            (1, true, true, true),
            (1, true, false, false),
        ] {
            assert!(!parks_in_poll(want, idle, no_iowait, fallback));
        }
    }

    #[test]
    fn a_posted_cqe_ends_the_park_and_is_reaped() {
        let mut ring = coop_ring();
        let nop = opcode::Nop::new().build().user_data(7);
        // SAFETY: a NOP references no memory.
        unsafe { ring.submission().push(&nop).unwrap() };
        assert_eq!(park_in_poll(&mut ring, 1).unwrap(), 1);
        assert_eq!(ring.completion().next().map(|c| c.user_data()), Some(7));
    }

    #[test]
    fn an_idle_ring_parks_for_the_whole_timeout_then_reports_etime() {
        let mut ring = coop_ring();
        let start = Instant::now();
        let err = park_in_poll(&mut ring, 1).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ETIME));
        assert!(start.elapsed() >= Duration::from_millis(900));
    }

    #[test]
    fn a_cqe_posted_while_parked_wakes_it() {
        let mut ring = coop_ring();
        let ts = types::Timespec::new().nsec(100_000_000);
        let op = opcode::Timeout::new(&ts).build().user_data(9);
        // SAFETY: ts outlives the op, which completes before we return.
        unsafe { ring.submission().push(&op).unwrap() };
        let start = Instant::now();
        park_in_poll(&mut ring, 5).unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(ring.completion().next().map(|c| c.user_data()), Some(9));
    }

    fn procs_blocked() -> u64 {
        std::fs::read_to_string("/proc/stat")
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("procs_blocked "))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// Most blocked tasks seen while 32 threads, each with an op in
    /// flight, wait in `io_uring_enter` (`poll` false) or in `poll(2)`.
    fn blocked_while_parked(poll: bool) -> u64 {
        let threads: Vec<_> = (0..32)
            .map(|_| {
                std::thread::spawn(move || {
                    let mut ring = coop_ring();
                    let ts = types::Timespec::new().sec(2);
                    let op = opcode::Timeout::new(&ts).build().user_data(1);
                    // SAFETY: ts outlives the op.
                    unsafe { ring.submission().push(&op).unwrap() };
                    if poll {
                        drop(park_in_poll(&mut ring, 3));
                    } else {
                        drop(ring.submit_and_wait(1));
                    }
                })
            })
            .collect();
        let mut most = 0;
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(50));
            most = most.max(procs_blocked());
        }
        for t in threads {
            t.join().unwrap();
        }
        most
    }

    /// What the fallback is for. Ignored: it reads host-wide state.
    #[test]
    #[ignore]
    fn a_poll_park_is_not_counted_as_iowait() {
        assert!(blocked_while_parked(false) >= 32);
        assert!(blocked_while_parked(true) < 32);
    }
}
