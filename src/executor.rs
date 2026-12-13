//! Executor-integration contract.
//!
//! libublk drives IO through per-thread io_urings (see [`crate::reactor`]).
//! Any async executor can host libublk futures if its idle path parks on
//! the reactor. This module defines the pieces an integration implements
//! ([`UblkExecutor`], [`UblkSpawner`], [`UblkTask`]) plus the
//! runtime-agnostic pieces target code uses ([`TaskHandle`],
//! [`spawn_local`]).
//!
//! # Liveness contract for `block_on` implementations
//!
//! - While the future is pending and this thread may hold in-flight ring
//!   ops, park ONLY via [`crate::reactor::wait_and_reap_events`] (or poll
//!   [`crate::reactor::reap_events`] non-blockingly).
//! - If the executor's own park primitive cannot be woken by a CQE (e.g.
//!   a condvar), it must re-enter its scheduler loop when the reactor
//!   returns [`crate::reactor::ParkOutcome::SafetyTimeout`], instead of
//!   sleeping on that primitive.
//! - On [`crate::reactor::ParkOutcome::RingFailed`] the thread's ring is
//!   dead for good and no op on it will complete: `block_on` must wake
//!   its root future, so that the future can see
//!   [`crate::reactor::ring_error`] and end
//!   ([`UblkExecutor::run_io_tasks`] does). An executor that keeps
//!   parking instead never returns.
//! - `block_on` must install the ambient spawner (via
//!   [`with_ambient_spawner`]) for its full dynamic extent, so
//!   [`spawn_local`] works from any task it runs.

use crate::UblkError;
use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};

/// Object-safe spawning half of an executor integration. The ambient
/// slot installed by [`with_ambient_spawner`] stores a `&dyn UblkSpawner`.
pub trait UblkSpawner {
    /// Spawn a boxed task on this thread's executor.
    fn spawn_boxed(&self, fut: Pin<Box<dyn Future<Output = ()>>>) -> TaskHandle;
}

/// Implemented by executor integrations for their native join handles.
///
/// Contract: dropping the implementor must DETACH — the task stays
/// scheduled, it is not cancelled. Executors whose native handle
/// cancels on drop (smol's `Task`) must detach in their `Drop`.
/// [`UblkTask::cancel`] requests cancellation.
///
/// Detached is not immortal: a detached task lives only as long as its
/// executor. An integration may destroy still-pending tasks as soon as
/// the enclosing [`UblkExecutor::block_on`] returns; none survives the
/// executor's drop. (The built-in tokio integration keeps them across
/// `block_on` calls and destroys them when the runtime is dropped.)
pub trait UblkTask: Future<Output = ()> + Unpin {
    /// Request cancellation (fire-and-forget), consuming the handle.
    fn cancel(self: Box<Self>);
}

/// Runtime-agnostic join handle returned by [`spawn_local`] /
/// [`UblkSpawner::spawn_boxed`]. Awaiting it resolves `()` once the
/// task is finished *for any reason* — completion, cancellation and a
/// panic are deliberately indistinguishable here (integrations log
/// panics). A task whose outcome matters must report it through its own
/// channel or shared state.
///
/// Dropping the handle detaches the task: it stays scheduled, but only
/// for as long as the executor lives — an integration may destroy a
/// still-pending detached task as soon as [`UblkExecutor::block_on`]
/// returns, and none survives the executor's drop. Await the handle
/// (or such state) before the root future returns when the task must
/// finish (e.g. a final flush).
pub struct TaskHandle(Option<Box<dyn UblkTask>>);

impl std::fmt::Debug for TaskHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The native handle is gone once the task resolved (or the
        // handle was cancelled): later polls are a plain Ready(()).
        f.debug_struct("TaskHandle")
            .field("resolved", &self.0.is_none())
            .finish_non_exhaustive()
    }
}

impl TaskHandle {
    /// Wrap an executor's native handle.
    pub fn new(inner: Box<dyn UblkTask>) -> TaskHandle {
        TaskHandle(Some(inner))
    }

    /// Request cancellation of the task (fire-and-forget). Tokio maps
    /// this to `JoinHandle::abort`; smol drops the `Task`.
    pub fn cancel(mut self) {
        if let Some(t) = self.0.take() {
            t.cancel();
        }
    }
}

impl Future for TaskHandle {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match self.0.as_mut() {
            Some(t) => {
                let r = Pin::new(&mut **t).poll(cx);
                if r.is_ready() {
                    // Fuse: never poll the native handle again after it
                    // resolves (tokio's JoinHandle panics on that), and
                    // make later polls of this handle cheap Ready(()).
                    self.0 = None;
                }
                r
            }
            None => Poll::Ready(()),
        }
    }
}

std::thread_local! {
    /// Ambient spawner for the innermost `with_ambient_spawner` extent.
    static CURRENT_SPAWNER: Cell<Option<NonNull<dyn UblkSpawner>>> =
        const { Cell::new(None) };
}

/// Install `spawner` as this thread's ambient spawner for the duration
/// of `f`, restoring the previous one afterwards (panic-safe). Executor
/// implementations call this inside `block_on`.
///
/// Installation only routes [`spawn_local`] calls to `spawner`; whether
/// a spawn then *works* is the spawner's own precondition. For
/// `UblkRuntime` (the `tokio` feature) that means an active `block_on`
/// — installing
/// its spawner without one makes [`spawn_local`] fail with Tokio's own
/// panic message rather than this module's.
pub fn with_ambient_spawner<R>(spawner: &dyn UblkSpawner, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<NonNull<dyn UblkSpawner>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT_SPAWNER.with(|c| c.set(self.0));
        }
    }

    let ptr: NonNull<dyn UblkSpawner> =
        // SAFETY: lifetime erasure only. The pointer is removed from the
        // TLS slot by `Restore` before this function returns, so no
        // access outlives `spawner`'s borrow.
        unsafe { std::mem::transmute::<NonNull<dyn UblkSpawner + '_>, _>(NonNull::from(spawner)) };
    let prev = CURRENT_SPAWNER.with(|c| c.replace(Some(ptr)));
    let _restore = Restore(prev);
    f()
}

/// Spawn a task on the ambient runtime installed by the innermost
/// [`UblkExecutor::block_on`].
///
/// The ambient spawner stays installed for `block_on`'s full extent,
/// which is slightly wider than the window in which spawning is
/// effective: a call made while the executor is already tearing down —
/// e.g. from a `Drop` impl of a task destroyed after the root future
/// returned — may hand back a [`TaskHandle`] for a task that is
/// discarded without ever running. Do not spawn from destructors;
/// schedule cleanup before the root future returns instead.
///
/// # Panics
///
/// Panics when called outside a `block_on` extent.
pub fn spawn_local(fut: impl Future<Output = ()> + 'static) -> TaskHandle {
    CURRENT_SPAWNER.with(|c| {
        let ptr = c
            .get()
            .expect("libublk::spawn_local called outside UblkExecutor::block_on");
        // SAFETY: valid for the with_ambient_spawner extent we are inside.
        let spawner = unsafe { ptr.as_ref() };
        spawner.spawn_boxed(Box::pin(fut))
    })
}

/// Executor integration contract; see the module docs for the liveness
/// rules `block_on` must follow.
pub trait UblkExecutor: UblkSpawner + Sized {
    /// Build the executor on the current thread.
    fn new() -> Result<Self, UblkError>;

    /// Run `future` to completion on this thread, installing `self` as
    /// the ambient spawner and parking on [`crate::reactor`] when idle.
    fn block_on<F: Future>(&self, future: F) -> F::Output;

    /// Spawn a task on this executor. The default boxes the future and
    /// forwards to [`UblkSpawner::spawn_boxed`]; an integration whose
    /// native spawn is generic (Tokio's `spawn_local`) may override it
    /// to skip the box. Unlike [`spawn_local`], this needs no ambient
    /// spawner installed, only the executor itself.
    fn spawn<F: Future<Output = ()> + 'static>(&self, fut: F) -> TaskHandle {
        self.spawn_boxed(Box::pin(fut))
    }

    /// Create queue `qid` of `dev` on the current thread, spawn one
    /// `io_task(q, tag)` per tag, and run until every task completes
    /// (normally when the queue is torn down). Task errors other than
    /// [`UblkError::QueueIsDown`] are logged and the first one is
    /// returned once every task has ended; task panics are logged by
    /// the integration's [`UblkTask`].
    ///
    /// If the thread's ring fails for good
    /// ([`crate::reactor::ParkOutcome::RingFailed`]), the tasks can
    /// never complete: this returns `UringIOError` with the ring's
    /// error without waiting for them, and `run_target()` returns the
    /// same error. The device is asked to stop unless it has
    /// `UBLK_F_USER_RECOVERY`. The tasks are leaked, and they keep the
    /// char device open: `run_target()` closes it, a caller that runs
    /// its queue threads itself has to end the process before the
    /// device can be deleted.
    ///
    /// Every failure — executor or queue construction, or an io task
    /// erroring — also fails the device's buffer-registration
    /// handshake, so a `run_target()` main thread waiting in
    /// `start_dev` gets an error instead of waiting forever on a queue
    /// that will never come up.
    ///
    /// This is the standard body of a `run_target()` queue handler; use
    /// [`Self::new`] + [`Self::block_on`] directly when the thread also
    /// runs non-io tasks (e.g. control commands).
    fn run_io_tasks<F, Fut>(
        dev: &Arc<crate::io::UblkDev>,
        qid: u16,
        io_task: F,
    ) -> Result<(), UblkError>
    where
        F: Fn(Rc<crate::io::UblkQueue>, u16) -> Fut + 'static,
        Fut: Future<Output = Result<(), UblkError>> + 'static,
    {
        run_queues::<Self, F, Fut>(vec![(Arc::clone(dev), qid)], io_task)
    }

    /// [`Self::run_io_tasks`] for several queues on the current thread:
    /// create every `(dev, qid)` of `queues`, spawn one `io_task(q, tag)`
    /// per tag of each, and run until every task of every queue
    /// completes. The queues are typically the same queue id of several
    /// devices, so one thread serves a group of devices.
    ///
    /// The thread's ring is shared by the queues. This sizes it for all
    /// of them and calls
    /// [`ublk_init_shared_task_ring`](crate::io::ublk_init_shared_task_ring),
    /// unless the caller made that call already; see there for what a
    /// target has to observe on a shared thread, in short: take file and
    /// buffer indexes from [`UblkQueue::fixed_fd`](crate::io::UblkQueue::fixed_fd)
    /// and [`UblkQueue::buf_index`](crate::io::UblkQueue::buf_index),
    /// async io tasks on the classic transport only. `io_task` is the
    /// same for every queue and finds its device through `q.dev()`.
    ///
    /// The set of queues is fixed here. A device that is stopped or
    /// deleted ends its own tasks and leaves the others running; this
    /// returns when the last queue is done, with the first task error
    /// if there was one. A ring failure ends all of them, as described
    /// for [`Self::run_io_tasks`], and a failure to set up any queue
    /// fails the start of every device in `queues`.
    ///
    /// The thread owns its devices: when the tasks of a queue have
    /// ended, its `UblkQueue` and the `Arc<UblkDev>` passed here are
    /// dropped at once, not when this returns. The driver removes a
    /// device only after its char device is closed, which happens when
    /// the last `Arc<UblkDev>` goes away. So whoever starts the devices
    /// should drop its own handles after `start_dev`; otherwise deleting
    /// one device of a running group blocks until the whole group ends.
    fn run_io_tasks_shared<F, Fut>(
        queues: Vec<(Arc<crate::io::UblkDev>, u16)>,
        io_task: F,
    ) -> Result<(), UblkError>
    where
        F: Fn(Rc<crate::io::UblkQueue>, u16) -> Fut + 'static,
        Fut: Future<Output = Result<(), UblkError>> + 'static,
    {
        let res = (|| {
            if queues.is_empty() {
                return Err(UblkError::InvalidVal);
            }
            if !crate::io::is_shared_task_ring() {
                crate::io::ublk_init_shared_task_ring(shared_ring_config(&queues)?)?;
            }
            Ok(())
        })();
        if res.is_err() {
            for (dev, _) in &queues {
                dev.notify_queue_setup_failed();
            }
            return res;
        }
        run_queues::<Self, F, Fut>(queues, io_task)
    }
}

/// The shared ring that holds every queue of `queues`.
fn shared_ring_config(
    queues: &[(Arc<crate::io::UblkDev>, u16)],
) -> Result<crate::io::SharedRingConfig, UblkError> {
    let mut cfg = crate::io::SharedRingConfig {
        sq_entries: 0,
        cq_entries: 0,
        nr_files: 0,
        nr_bufs: 0,
    };
    let mut nr_files = 0_usize;
    for (dev, _) in queues {
        let info = dev.dev_info();
        cfg.sq_entries += u32::from(dev.tgt.sq_depth);
        cfg.cq_entries += u32::from(dev.tgt.cq_depth);
        nr_files += dev.tgt.fds().len();
        if info.flags & crate::sys::UBLK_F_AUTO_BUF_REG as u64 != 0 {
            cfg.nr_bufs += u32::from(info.queue_depth);
        }
    }
    cfg.nr_files = u16::try_from(nr_files).map_err(|_| UblkError::InvalidVal)?;
    Ok(cfg)
}

/// One entry of `run_queues`: the device and, once created, its queue.
type LiveQueue = (Arc<crate::io::UblkDev>, Option<Rc<crate::io::UblkQueue>>);

/// The body of [`UblkExecutor::run_io_tasks`] and
/// [`UblkExecutor::run_io_tasks_shared`]: one executor, one queue per
/// entry of `queues`, one task per tag.
fn run_queues<E, F, Fut>(
    queues: Vec<(Arc<crate::io::UblkDev>, u16)>,
    io_task: F,
) -> Result<(), UblkError>
where
    E: UblkExecutor,
    F: Fn(Rc<crate::io::UblkQueue>, u16) -> Fut + 'static,
    Fut: Future<Output = Result<(), UblkError>> + 'static,
{
    // The entries that are still served. An entry is emptied as soon as
    // the tasks of its queue have ended, which drops the queue and this
    // thread's handle of the device while the other queues go on; what
    // is left at the end is what a failure has to deal with.
    let qids: Vec<u16> = queues.iter().map(|(_, qid)| *qid).collect();
    let live: Rc<std::cell::RefCell<Vec<Option<LiveQueue>>>> = Rc::new(std::cell::RefCell::new(
        queues
            .into_iter()
            .map(|(dev, _)| Some((dev, None)))
            .collect(),
    ));
    let res = (|| {
        let owned_rt = E::new()?;
        let live = live.clone();
        // block_on's future need not be 'static, so it may borrow `rt`.
        let rt = &owned_rt;
        let res = rt.block_on(async {
            // First io-task failure, reported once every task ended.
            let first_err = Rc::new(std::cell::RefCell::new(None));
            let mut joins: Vec<Option<std::pin::Pin<Box<dyn Future<Output = ()>>>>> = Vec::new();
            for (i, qid) in qids.iter().enumerate() {
                let dev = match &live.borrow()[i] {
                    Some((dev, _)) => Arc::clone(dev),
                    None => unreachable!("no entry ends before its tasks are spawned"),
                };
                let q = Rc::new(crate::io::UblkQueue::new(*qid, &dev)?);
                if let Some(entry) = &mut live.borrow_mut()[i] {
                    entry.1 = Some(q.clone());
                }
                // One task per tag this thread serves: the whole queue,
                // or its partition when the queue is split across io
                // threads.
                let handles: Vec<TaskHandle> = q
                    .tags()
                    .map(|tag| {
                        // Spawn on `rt` directly rather than through the
                        // ambient spawn_local: the library's own path must
                        // not depend on block_on having installed the
                        // ambient spawner, which the compiler cannot check.
                        rt.spawn(IoTask {
                            task: io_task(q.clone(), tag),
                            q: q.clone(),
                            dev: dev.clone(),
                            first_err: first_err.clone(),
                            tag,
                        })
                    })
                    .collect();
                let live = live.clone();
                joins.push(Some(Box::pin(async move {
                    for h in handles {
                        h.await;
                    }
                    live.borrow_mut()[i] = None;
                })));
            }
            // The tasks end when their queue is torn down -- unless
            // this thread's ring dies first: their ops then never
            // complete, and waiting for them would hang the thread
            // for good. Give up instead; the tasks are leaked
            // below. The integration wakes this root future on
            // `ParkOutcome::RingFailed`.
            let ring_error = std::future::poll_fn(|cx| {
                if let Some(errno) = crate::reactor::ring_error() {
                    return Poll::Ready(Some(errno));
                }
                let mut pending = false;
                for slot in joins.iter_mut() {
                    if let Some(join) = slot {
                        if join.as_mut().poll(cx).is_ready() {
                            *slot = None;
                        } else {
                            pending = true;
                        }
                    }
                }
                if pending {
                    Poll::Pending
                } else {
                    Poll::Ready(None)
                }
            })
            .await;
            if let Some(errno) = ring_error {
                for (entry, qid) in live.borrow().iter().zip(&qids) {
                    if let Some((dev, _)) = entry {
                        log::error!(
                            "dev {} queue {}: io tasks abandoned, the ring failed",
                            dev.dev_info.dev_id,
                            qid
                        );
                    }
                }
                return Err(UblkError::UringIOError(-errno));
            }
            let err = first_err.borrow_mut().take();
            err.map_or(Ok(()), Err)
        });
        if let Some(errno) = crate::reactor::ring_error() {
            // The abandoned tasks own the io buffers whose addresses
            // the driver still holds: the FETCH commands stay armed
            // until this thread's ring is closed, at thread exit.
            // Dropping the executor would free those buffers under
            // the driver, so leak it with its tasks instead.
            // They also hold their `dev`, which therefore never drops:
            // tell it, so that `run_target` closes the char device
            // itself (see `UblkDev::abandon_cdev`).
            std::mem::forget(owned_rt);
            for entry in live.borrow_mut().iter_mut() {
                let Some((dev, q)) = entry else { continue };
                dev.note_tasks_leaked(errno);
                // The leaked queue's mapping of the char device has to
                // go as well, for the same reason.
                if let Some(q) = q.take() {
                    // SAFETY: the tasks are leaked, so nothing runs with
                    // this queue again; forgetting our handle keeps its
                    // `Drop` from ever running.
                    unsafe { q.abandon_cmd_buf() };
                    std::mem::forget(q);
                }
            }
        }
        res
    })();
    if res.is_err() {
        // Covers executor/UblkQueue construction failures (a second
        // notification after a task error is harmless): without it,
        // run_target's no-timeout buffer-registration wait hangs the
        // whole daemon on any per-queue setup error.
        for (dev, _) in live.borrow().iter().flatten() {
            dev.notify_queue_setup_failed();
        }
    }
    res
}

/// One spawned io task: the target's future plus what its failure
/// handling needs. A hand-written future rather than
/// `async move { task.await ... }`: an async block that captures a
/// future and then awaits it keeps two copies of it in its frame (the
/// moved-from upvar and the awaitee), which doubled every per-tag task
/// to 640 bytes and put 128 tags' frames well past L1D. Here the task
/// is held once.
struct IoTask<Fut> {
    task: Fut,
    q: Rc<crate::io::UblkQueue>,
    dev: Arc<crate::io::UblkDev>,
    /// First io-task failure, reported once every task ended.
    first_err: Rc<std::cell::RefCell<Option<UblkError>>>,
    tag: u16,
}

impl<Fut: Future<Output = Result<(), UblkError>>> Future for IoTask<Fut> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: `task` is pinned structurally: it is never moved out
        // of `self`, and `self` is pinned for as long as the executor
        // holds it.
        let this = unsafe { self.get_unchecked_mut() };
        let task = unsafe { Pin::new_unchecked(&mut this.task) };
        match std::task::ready!(task.poll(cx)) {
            Err(UblkError::QueueIsDown) | Ok(_) => {}
            Err(e) => {
                log::error!("io task failed for tag {}: {}", this.tag, e);
                // A task dying before registering its buffer stalls the
                // per-queue counter forever; unpark the sibling tasks
                // waiting on the registration semaphore (they exit
                // QueueIsDown) and fail the device handshake NOW —
                // block_on cannot return while they are parked.
                this.q.fail_buffer_registration();
                this.dev.notify_queue_setup_failed();
                this.first_err.borrow_mut().get_or_insert(e);
            }
        }
        Poll::Ready(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal UblkTask for exercising TaskHandle without an executor.
    struct DummyTask {
        done: bool,
        cancelled: Rc<Cell<bool>>,
        detached: Rc<Cell<bool>>,
    }
    impl Future for DummyTask {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            if self.done {
                Poll::Ready(())
            } else {
                self.done = true;
                Poll::Pending
            }
        }
    }
    impl UblkTask for DummyTask {
        fn cancel(self: Box<Self>) {
            self.cancelled.set(true);
        }
    }
    impl Drop for DummyTask {
        fn drop(&mut self) {
            self.detached.set(true);
        }
    }

    fn dummy(cancelled: &Rc<Cell<bool>>, detached: &Rc<Cell<bool>>) -> TaskHandle {
        TaskHandle::new(Box::new(DummyTask {
            done: false,
            cancelled: cancelled.clone(),
            detached: detached.clone(),
        }))
    }

    fn poll_once(h: &mut TaskHandle) -> Poll<()> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        Pin::new(h).poll(&mut cx)
    }

    #[test]
    fn task_handle_polls_through_and_is_ready_after() {
        let (c, d) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        let mut h = dummy(&c, &d);
        assert_eq!(poll_once(&mut h), Poll::Pending);
        assert_eq!(poll_once(&mut h), Poll::Ready(()));
        // Handle stays Ready once resolved.
        assert_eq!(poll_once(&mut h), Poll::Ready(()));
        assert!(!c.get());
        drop(h);
        assert!(d.get());
        assert!(!c.get());
    }

    #[test]
    fn task_handle_cancel_calls_cancel() {
        let (c, d) = (Rc::new(Cell::new(false)), Rc::new(Cell::new(false)));
        dummy(&c, &d).cancel();
        assert!(c.get());
    }

    #[test]
    fn spawn_local_outside_block_on_panics() {
        let r = std::panic::catch_unwind(|| {
            let _ = spawn_local(async {});
        });
        assert!(r.is_err());
    }

    struct RecordingSpawner(Rc<Cell<u32>>);
    impl UblkSpawner for RecordingSpawner {
        fn spawn_boxed(&self, _fut: Pin<Box<dyn Future<Output = ()>>>) -> TaskHandle {
            self.0.set(self.0.get() + 1);
            TaskHandle(None) // already-resolved handle
        }
    }

    #[test]
    fn ambient_spawner_installs_and_restores() {
        let count = Rc::new(Cell::new(0));
        let s = RecordingSpawner(count.clone());
        with_ambient_spawner(&s, || {
            let _ = spawn_local(async {});
            let _ = spawn_local(async {});
        });
        assert_eq!(count.get(), 2);
        // Restored: spawning outside panics again.
        assert!(std::panic::catch_unwind(|| {
            let _ = spawn_local(async {});
        })
        .is_err());
    }
}
