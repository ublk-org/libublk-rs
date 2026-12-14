//! Tokio local runtime glued to the thread-local ublk io_urings (the
//! built-in executor integration, behind the default `tokio` feature).
//!
//! The runtime is a [`tokio::runtime::LocalRuntime`]: a current-thread
//! scheduler that runs `!Send` tasks on its own run queue, with no
//! `LocalSet` in between.
//!
//! The thread's io_uring is the park primitive: Tokio's `on_thread_park`
//! hook runs only when no task is runnable, and the hook is
//! [`crate::reactor::wait_and_reap_events`] — it flushes pending SQEs and
//! waits for CQEs inside `io_uring_enter`, then wakes the futures those
//! CQEs complete. Submission is therefore batched and the steady-state
//! syscall count approaches zero under load.
//!
//! The hook runs inside the scheduler, so a task it wakes goes straight
//! to the scheduler's run queue. Unless the reactor reports that no op
//! is in flight, the hook also wakes the `block_on` root, which keeps
//! Tokio from parking on its own condvar, where a CQE could not reach
//! it. That wake alone does not
//! poll the future given to [`UblkRuntime::block_on`]: the root polls it
//! only when the future's own waker has fired.
//!
//! To use a different executor, disable the `tokio` feature and drive
//! [`crate::reactor`] from that executor's idle hook — this module is
//! nothing more than that pattern applied to Tokio. Alternatively,
//! implement [`crate::executor::UblkExecutor`] (see that module's docs
//! for the liveness contract).

use crate::UblkError;
use std::cell::RefCell;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::Waker;

std::thread_local! {
    /// The gate of the `block_on` running on this thread, for the park
    /// hook.
    static ROOT_GATE: RefCell<Option<Arc<RootGate>>> = const { RefCell::new(None) };
}

/// Tells a poll of the `block_on` root whether it has to poll the
/// caller's future.
///
/// The park hook wakes the root after every pass of the reactor but
/// one that found no op in flight, only to keep the scheduler away from
/// its condvar. The
/// caller's future has nothing to see then, and polling it on every
/// park costs: for a queue thread it is the join over all io tasks. So
/// the caller's future is polled with this gate as its waker, and the
/// root polls it only when the gate was woken.
struct RootGate {
    /// The caller's future was woken since the root last polled it.
    woken: AtomicBool,
    /// Tokio's waker of the `block_on` root, set by the root's first
    /// poll. Empty only before that poll, which polls the caller's
    /// future anyway.
    root: OnceLock<Waker>,
}

impl RootGate {
    fn new() -> Arc<Self> {
        Arc::new(RootGate {
            // The first root poll must poll the caller's future.
            woken: AtomicBool::new(true),
            root: OnceLock::new(),
        })
    }

    /// Make Tokio poll the root again, without marking the caller's
    /// future as woken.
    fn kick(&self) {
        if let Some(root) = self.root.get() {
            root.wake_by_ref();
        }
    }
}

impl std::task::Wake for RootGate {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        // `woken` first: the root poll this wake causes must see it.
        self.woken.store(true, Ordering::Release);
        self.kick();
    }
}

fn park_hook() {
    use crate::reactor::ParkOutcome;
    let outcome = crate::reactor::wait_and_reap_events();
    // Nothing a CQE could wake: let Tokio park on its condvar, where
    // wakes from other threads reach it.
    if matches!(outcome, ParkOutcome::NoPendingOps) {
        return;
    }
    // Ops may still be in flight, so Tokio must not park on its condvar,
    // where the next CQE could never reach it. Wake the block_on root:
    // the scheduler then loops and parks into this hook again.
    //
    // This is needed after every outcome, `Woken` included. A woken
    // waker does not prove that a task became runnable: it may belong
    // to a task that has ended while its op lives on elsewhere. After
    // the safety timeout the same kick lets the scheduler run what
    // other threads woke meanwhile.
    //
    // Inlined TLS access (see `op::with_local`): this runs on every
    // park.
    crate::op::with_local(&ROOT_GATE, |gate| {
        if let Some(gate) = gate.borrow().as_ref() {
            if matches!(outcome, ParkOutcome::RingFailed) {
                // No op on this ring will complete any more, so nothing
                // would wake the caller's future. It has to see
                // `reactor::ring_error()` and end: poll it.
                gate.woken.store(true, Ordering::Release);
            }
            gate.kick();
        }
    });
}

/// One thread's runtime: a Tokio [`LocalRuntime`] whose park primitive
/// is the thread's io_uring(s).
///
/// Create it on the thread that will run it, then call
/// [`block_on`](UblkRuntime::block_on); tasks may use
/// `tokio::task::spawn_local` or the executor-agnostic
/// [`crate::executor::spawn_local`], which works under any
/// [`crate::executor::UblkExecutor`]. Both put the task on this
/// runtime. Tokio's IO and time drivers are absent: all IO on this
/// thread goes through the ring.
///
/// Do not drive a `tokio::task::LocalSet` inside this runtime: Tokio
/// does not support that combination, and `tokio::task::spawn_local`
/// spawns on the runtime even while such a set is running.
///
/// [`LocalRuntime`]: tokio::runtime::LocalRuntime
pub struct UblkRuntime {
    rt: tokio::runtime::LocalRuntime,
}

impl std::fmt::Debug for UblkRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UblkRuntime").finish_non_exhaustive()
    }
}

impl UblkRuntime {
    /// Build the runtime on the current thread.
    pub fn new() -> Result<Self, UblkError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .on_thread_park(park_hook)
            .build_local(tokio::runtime::LocalOptions::default())
            .map_err(UblkError::IOError)?;
        Ok(UblkRuntime { rt })
    }

    /// Run a future to completion on the runtime,
    /// driving the thread-local ublk uring(s) while the future is
    /// pending.
    ///
    /// The future is polled once at the start and then only when it was
    /// woken through the waker it was polled with, as the `Future`
    /// contract allows. The scheduler wakes up more often than that, on
    /// every wait for CQEs, and those wake-ups do not poll it. The one
    /// exception is a dead ring: the future is then polled without a
    /// wake, once per safety period, so that it can see
    /// [`crate::reactor::ring_error`] and end.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        /// Takes this `block_on`'s gate out of the thread-local when
        /// it ends, so the gate does not keep Tokio's handle alive.
        struct ClearGate;
        impl Drop for ClearGate {
            fn drop(&mut self) {
                // `try_with`: the thread-local may be gone at thread
                // exit.
                let _ = ROOT_GATE.try_with(|slot| slot.borrow_mut().take());
            }
        }
        crate::executor::with_ambient_spawner(self, || {
            let _clear = ClearGate;
            self.rt.block_on(async move {
                let mut future = std::pin::pin!(future);
                let gate = RootGate::new();
                let gated = Waker::from(gate.clone());
                std::future::poll_fn(move |cx| {
                    // Tokio keeps one root waker for a whole block_on,
                    // so the first poll's is kept. Do not compare it
                    // with later ones through `Waker::will_wake`: that
                    // compares vtable addresses, which differ between
                    // codegen units, and it came out false on every
                    // poll in the examples' release builds.
                    if gate.root.get().is_none() {
                        let _ = gate.root.set(cx.waker().clone());
                        crate::op::with_local(&ROOT_GATE, |slot| {
                            *slot.borrow_mut() = Some(gate.clone());
                        });
                    }
                    // Load and clear in two steps, not one swap: a wake
                    // that lands in between sets the flag again or is
                    // seen by the poll below, and it wakes the root
                    // afterwards in either case.
                    if !gate.woken.load(Ordering::Acquire) {
                        // Only the park hook's kick.
                        return std::task::Poll::Pending;
                    }
                    gate.woken.store(false, Ordering::Release);
                    future
                        .as_mut()
                        .poll(&mut std::task::Context::from_waker(&gated))
                })
                .await
            })
        })
    }

    /// Inherent delegator to the one implementation,
    /// [`UblkExecutor::run_io_tasks`](crate::executor::UblkExecutor::run_io_tasks)
    /// -- see it for the contract. Kept inherent so an executor alias
    /// (`type Rt = UblkRuntime;` vs a custom integration) resolves
    /// `Rt::run_io_tasks(...)` without a trait import, which would be an
    /// unused import under the other alias arm.
    pub fn run_io_tasks<F, Fut>(
        dev: &std::sync::Arc<crate::io::UblkDev>,
        qid: u16,
        io_task: F,
    ) -> Result<(), UblkError>
    where
        F: Fn(std::rc::Rc<crate::io::UblkQueue>, u16) -> Fut + 'static,
        Fut: Future<Output = Result<(), UblkError>> + 'static,
    {
        <Self as crate::executor::UblkExecutor>::run_io_tasks(dev, qid, io_task)
    }
}

/// Tokio's JoinHandle adapted to the executor contract. JoinHandle
/// already detaches on drop; cancel maps to abort. A JoinError resolves
/// the handle to `()` like completion does (panics are logged first),
/// per the [`crate::executor::TaskHandle`] outcome-erasure contract.
struct TokioTask(tokio::task::JoinHandle<()>);

impl Future for TokioTask {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        match std::pin::Pin::new(&mut self.0).poll(cx) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(()),
            std::task::Poll::Ready(Err(e)) => {
                if e.is_panic() {
                    log::error!("spawned task panicked: {}", e);
                }
                std::task::Poll::Ready(())
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl crate::executor::UblkTask for TokioTask {
    fn cancel(self: Box<Self>) {
        self.0.abort();
    }
}

/// Spawning goes through the runtime itself, not through the free
/// `tokio::task::spawn_local`, which needs the runtime to be entered:
/// this form also works before and between
/// [`UblkRuntime::block_on`] calls, and the task starts once `block_on`
/// next runs. Tasks belong to the runtime: they survive across its
/// `block_on` calls and die when it is dropped.
impl crate::executor::UblkSpawner for UblkRuntime {
    fn spawn_boxed(
        &self,
        fut: std::pin::Pin<Box<dyn Future<Output = ()>>>,
    ) -> crate::executor::TaskHandle {
        crate::executor::TaskHandle::new(Box::new(TokioTask(self.rt.spawn_local(fut))))
    }
}

impl crate::executor::UblkExecutor for UblkRuntime {
    fn new() -> Result<Self, UblkError> {
        UblkRuntime::new()
    }
    fn block_on<F: Future>(&self, future: F) -> F::Output {
        UblkRuntime::block_on(self, future)
    }
    // LocalRuntime::spawn_local is itself generic: skip the spawn_boxed box.
    fn spawn<F: Future<Output = ()> + 'static>(&self, fut: F) -> crate::executor::TaskHandle {
        crate::executor::TaskHandle::new(Box::new(TokioTask(self.rt.spawn_local(fut))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `body` on a thread of its own and fail if it has not ended
    /// after `secs` seconds. For tests whose regression is a
    /// `block_on` that never returns: they must fail, not hang.
    fn within(secs: u64, body: fn()) {
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            body();
            let _ = tx.send(());
        });
        match rx.recv_timeout(std::time::Duration::from_secs(secs)) {
            // Ended, or panicked and dropped `tx`: join reports which.
            Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                if let Err(panic) = t.join() {
                    std::panic::resume_unwind(panic);
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("the test body still runs after {secs} s")
            }
        }
    }

    /// A later `block_on` on the same runtime must still be woken by
    /// what its future awaits: a task of the runtime, and a wake from
    /// another thread. Needs no ublk device.
    #[test]
    fn second_block_on_is_woken() {
        within(10, second_block_on_is_woken_body);
    }

    fn second_block_on_is_woken_body() {
        use crate::executor::UblkExecutor;
        let rt = <UblkRuntime as UblkExecutor>::new().unwrap();
        rt.block_on(async {});

        let h = rt.spawn(async {});
        rt.block_on(h);

        let (tx, rx) = std::sync::mpsc::channel::<()>();
        struct Recv(
            std::sync::mpsc::Receiver<()>,
            std::sync::Arc<std::sync::Mutex<Option<Waker>>>,
        );
        impl Future for Recv {
            type Output = ();
            fn poll(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<()> {
                *self.1.lock().unwrap() = Some(cx.waker().clone());
                match self.0.try_recv() {
                    Ok(()) => std::task::Poll::Ready(()),
                    Err(_) => std::task::Poll::Pending,
                }
            }
        }
        let slot = std::sync::Arc::new(std::sync::Mutex::new(None::<Waker>));
        let slot2 = slot.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            tx.send(()).unwrap();
            if let Some(w) = slot2.lock().unwrap().take() {
                w.wake();
            }
        });
        let start = std::time::Instant::now();
        rt.block_on(Recv(rx, slot));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        t.join().unwrap();
    }

    /// Tokio's free `spawn_local` puts the task on the runtime itself:
    /// it is not tied to the `block_on` call it was spawned in, and a
    /// later `block_on` can await it.
    #[test]
    fn tokio_spawn_local_lands_on_the_runtime() {
        let rt = UblkRuntime::new().unwrap();
        // The root returns before the task has run once.
        let mut slot = None;
        rt.block_on(async {
            slot = Some(tokio::task::spawn_local(async {
                tokio::task::yield_now().await;
                7
            }));
        });
        let h = slot.unwrap();
        assert!(!h.is_finished());
        assert_eq!(rt.block_on(h).unwrap(), 7);
    }

    /// More tasks become runnable at once than Tokio runs between two
    /// looks at its driver (61), while an op stays in flight. The
    /// scheduler must run them all before it parks: the park hook
    /// would find nothing to reap and sleep in the ring for one safety
    /// period (1s), with the rest of the tasks still waiting.
    #[test]
    fn a_large_batch_of_woken_tasks_runs_without_a_park() {
        use std::cell::{Cell, RefCell};
        use std::rc::Rc;
        use std::time::Duration;

        const TASKS: u32 = 200;
        crate::io::init_task_ring_default(64, 64).unwrap();
        let rt = UblkRuntime::new().unwrap();
        // A gate every task waits at; opening it wakes them all in one
        // go, from a task, so no reap is involved.
        let gate = Rc::new(RefCell::new((false, Vec::<Waker>::new())));
        let done = Rc::new(Cell::new(0u32));
        let opened_at = Rc::new(Cell::new(None));
        rt.block_on(async {
            // The op that stays in flight and never completes in time.
            let pending = crate::executor::spawn_local(async {
                let _ = crate::ops::sleep(Duration::from_secs(60)).unwrap().await;
            });
            let handles: Vec<_> = (0..TASKS)
                .map(|_| {
                    let (gate, done) = (gate.clone(), done.clone());
                    crate::executor::spawn_local(async move {
                        std::future::poll_fn(|cx| {
                            let mut g = gate.borrow_mut();
                            if g.0 {
                                return std::task::Poll::Ready(());
                            }
                            g.1.push(cx.waker().clone());
                            std::task::Poll::Pending
                        })
                        .await;
                        done.set(done.get() + 1);
                    })
                })
                .collect();
            // Every task is parked at the gate once this timer ends.
            crate::ops::sleep(Duration::from_millis(20))
                .unwrap()
                .await
                .unwrap();
            let wakers = {
                let mut g = gate.borrow_mut();
                assert_eq!(g.1.len(), TASKS as usize);
                g.0 = true;
                std::mem::take(&mut g.1)
            };
            opened_at.set(Some(std::time::Instant::now()));
            wakers.into_iter().for_each(Waker::wake);
            for h in handles {
                h.await;
            }
            pending.cancel();
        });
        assert_eq!(done.get(), TASKS);
        let took = opened_at.get().unwrap().elapsed();
        assert!(
            took < Duration::from_millis(900),
            "runnable tasks waited for the park-safety timeout: {took:?}"
        );
    }

    /// The park hook wakes the `block_on` root after every wait that
    /// leaves ops in flight. That must not poll the future given to
    /// `block_on`, which is polled only when its own waker fired.
    #[test]
    fn a_park_does_not_poll_the_block_on_future() {
        use std::cell::Cell;
        use std::time::Duration;

        use crate::executor::UblkExecutor;

        const SLEEPS: usize = 20;
        crate::io::init_task_ring_default(64, 64).unwrap();
        let rt = UblkRuntime::new().unwrap();
        // One wait for CQEs per sleep, with the next sleep or the root's
        // long one still in flight: at least SLEEPS root wakes by the
        // park hook.
        let mut task = rt.spawn(async {
            for _ in 0..SLEEPS {
                crate::ops::sleep(Duration::from_millis(2))
                    .unwrap()
                    .await
                    .unwrap();
            }
        });
        let polls = Cell::new(0usize);
        rt.block_on(async {
            // Keeps an op in flight for the whole run.
            let _long = crate::executor::spawn_local(async {
                let _ = crate::ops::sleep(Duration::from_secs(60)).unwrap().await;
            });
            std::future::poll_fn(|cx| {
                polls.set(polls.get() + 1);
                std::pin::Pin::new(&mut task).poll(cx)
            })
            .await
        });
        // The first poll and the one the task's end caused.
        assert!(
            polls.get() <= 3,
            "the block_on future was polled {} times",
            polls.get()
        );
    }

    /// A completion whose waker belongs to a task that has ended makes
    /// nothing runnable. The scheduler must still come back to the ring
    /// for the ops that remain in flight, instead of sleeping where no
    /// CQE can reach it.
    #[test]
    fn a_wake_of_an_ended_task_does_not_strand_other_ops() {
        use std::cell::RefCell;
        use std::rc::Rc;
        use std::time::Duration;

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            crate::io::init_task_ring_default(64, 64).unwrap();
            let rt = UblkRuntime::new().unwrap();
            rt.block_on(async {
                // Polled once by a task that ends right away; the op
                // itself lives on in `early`.
                let early = Rc::new(RefCell::new(Box::pin(
                    crate::ops::sleep(Duration::from_millis(20)).unwrap(),
                )));
                let e = early.clone();
                crate::executor::spawn_local(async move {
                    std::future::poll_fn(|cx| {
                        let _ = e.borrow_mut().as_mut().poll(cx);
                        std::task::Poll::Ready(())
                    })
                    .await
                })
                .await;
                // Completes after `early` did.
                crate::ops::sleep(Duration::from_millis(100))
                    .unwrap()
                    .await
                    .unwrap();
                drop(early);
            });
            let _ = tx.send(());
        });
        assert!(
            rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "the thread parked outside the ring with an op in flight"
        );
    }

    /// Dropping the runtime drops the tasks still pending on it, with
    /// their in-flight ops, and does not run them again.
    #[test]
    fn dropping_the_runtime_drops_pending_tasks() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct SetOnDrop(Rc<Cell<bool>>);
        impl Drop for SetOnDrop {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        crate::io::init_task_ring_default(64, 64).unwrap();
        let rt = UblkRuntime::new().unwrap();
        let dropped = Rc::new(Cell::new(false));
        let finished = Rc::new(Cell::new(false));
        let (guard, fin) = (SetOnDrop(dropped.clone()), finished.clone());
        rt.block_on(async move {
            drop(crate::executor::spawn_local(async move {
                let _guard = guard;
                let _ = crate::ops::sleep(std::time::Duration::from_secs(60))
                    .unwrap()
                    .await;
                fin.set(true);
            }));
            // Let the task run up to its sleep.
            tokio::task::yield_now().await;
        });
        assert!(!dropped.get());
        assert!(crate::reactor::has_pending_ops());
        drop(rt);
        assert!(dropped.get());
        assert!(!finished.get());
    }

    /// An io task failing before it registers its buffer must fail
    /// run_target with an error instead of hanging both the main
    /// thread (buffer-registration condvar) and the queue thread
    /// (sibling tasks parked on the registration semaphore forever).
    /// Requires a real ublk device.
    #[test]
    fn run_target_fails_fast_when_io_tasks_error() {
        use crate::ctrl::{UblkCtrl, UblkCtrlBuilder};
        use crate::io::UblkDev;
        use crate::{UblkError, UblkFlags};
        use std::sync::Arc;

        let ctrl = UblkCtrlBuilder::default()
            .name("fail_fast")
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(1_u64 << 30);
            Ok(())
        };
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            let res = UblkRuntime::run_io_tasks(dev, qid, |_q, _tag| async move {
                Err::<(), UblkError>(UblkError::OtherError(-libc::EINVAL))
            });
            assert!(res.is_err());
        };
        let res = ctrl.run_target(tgt_init, q_fn, |_ctrl: &UblkCtrl| {});
        assert!(res.is_err());
    }

    /// The executor contract promises `spawn` needs only the executor
    /// itself, no running `block_on`: a task spawned before (or
    /// between) `block_on` calls starts once one runs. Under the old
    /// free-`tokio::task::spawn_local` implementation this panicked.
    #[test]
    fn spawn_outside_block_on_runs_on_next_block_on() {
        use crate::executor::UblkExecutor;
        use std::cell::Cell;
        use std::rc::Rc;

        let rt = <UblkRuntime as UblkExecutor>::new().unwrap();
        let ran = Rc::new(Cell::new(false));
        let r = ran.clone();
        let h = rt.spawn(async move {
            r.set(true);
        });
        assert!(!ran.get());
        rt.block_on(h);
        assert!(ran.get());
    }

    #[test]
    fn trait_impl_spawn_cancel_detach() {
        use crate::executor::{spawn_local, UblkExecutor};
        use std::cell::Cell;
        use std::rc::Rc;

        // Yield once so spawned tasks interleave with the root future.
        struct YieldNow(bool);
        impl std::future::Future for YieldNow {
            type Output = ();
            fn poll(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<()> {
                if self.0 {
                    std::task::Poll::Ready(())
                } else {
                    self.0 = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            }
        }

        let rt = <UblkRuntime as UblkExecutor>::new().unwrap();
        let ran = Rc::new(Cell::new(0u32));
        let (r1, r2) = (ran.clone(), ran.clone());
        rt.block_on(async move {
            // awaited task runs
            let h = spawn_local(async move {
                r1.set(r1.get() + 1);
            });
            h.await;
            // detached task (handle dropped) still runs
            drop(spawn_local(async move {
                r2.set(r2.get() + 1);
            }));
            // cancelled pending task never runs its body end
            let h = spawn_local(async {
                std::future::pending::<()>().await;
            });
            h.cancel();
            YieldNow(false).await;
            YieldNow(false).await;
        });
        assert_eq!(ran.get(), 2);
    }

    /// A queue thread whose ring died must not wait for its io tasks:
    /// their ops never complete. The root future that `run_io_tasks`
    /// awaits is modelled here by one that ends on `ring_error()`; the
    /// park hook has to wake it, or `block_on` never returns.
    #[test]
    fn block_on_root_is_woken_when_the_ring_dies() {
        within(10, block_on_root_is_woken_when_the_ring_dies_body);
    }

    fn block_on_root_is_woken_when_the_ring_dies_body() {
        use crate::executor::UblkExecutor;

        crate::reactor::tests::break_task_ring();
        let rt = <UblkRuntime as UblkExecutor>::new().unwrap();
        let start = std::time::Instant::now();
        let errno = rt.block_on(async {
            // An op that would keep the thread parked for a minute.
            let mut sleep =
                std::pin::pin!(crate::ops::sleep(std::time::Duration::from_secs(60)).unwrap());
            std::future::poll_fn(|cx| {
                if let Some(errno) = crate::reactor::ring_error() {
                    return std::task::Poll::Ready(errno);
                }
                let _ = sleep.as_mut().poll(cx);
                std::task::Poll::Pending
            })
            .await
        });
        assert_eq!(errno, libc::EOPNOTSUPP);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    /// One queue thread's ring dying must stop the whole device: the
    /// thread gives up on its io tasks and returns the ring's error,
    /// and the stop it asked for aborts the other queue, so
    /// `run_target` returns instead of joining a healthy queue thread
    /// forever. Requires a real ublk device.
    #[test]
    fn run_target_ends_when_one_queue_ring_dies() {
        use crate::ctrl::{UblkCtrl, UblkCtrlBuilder};
        use crate::io::UblkDev;
        use crate::{UblkError, UblkFlags};
        use std::os::fd::AsRawFd;
        use std::sync::atomic::{AtomicI32, Ordering};
        use std::sync::Arc;

        const UNSET: i32 = i32::MIN;
        // Queue 0's ring fd, then each queue's run_io_tasks result.
        let ring_fd = Arc::new(AtomicI32::new(UNSET));
        let results = Arc::new([AtomicI32::new(UNSET), AtomicI32::new(UNSET)]);

        let ctrl = UblkCtrlBuilder::default()
            .name("ring_dies")
            .nr_queues(2)
            .depth(8)
            .ctrl_flags(crate::sys::UBLK_F_NO_AUTO_PART_SCAN as u64)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(1_u64 << 30);
            Ok(())
        };
        let (fd_q, results_q) = (ring_fd.clone(), results.clone());
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            let fd_q = fd_q.clone();
            let res = UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                if q.get_qid() == 0 {
                    fd_q.store(q.as_raw_fd(), Ordering::SeqCst);
                }
                async move { crate::test_helpers::io_async_fn(tag, &q).await }
            });
            let code = match res {
                Ok(()) => 0,
                Err(UblkError::UringIOError(errno)) => errno,
                Err(_) => -1,
            };
            results_q[qid as usize].store(code, Ordering::SeqCst);
        };
        // The device is live: kill queue 0's ring under its thread, as
        // in `reactor::tests::break_task_ring`.
        // Only once the device is idle: a request already handed to the
        // dead queue can never be committed, and the driver's STOP_DEV
        // then waits for it in del_gendisk() until the daemon exits.
        // The stop is best effort in that case; this test covers the
        // case it can handle.
        let device_fn = move |ctrl: &UblkCtrl| {
            // Opening the disk waits for a partition scan in progress.
            drop(std::fs::File::open(ctrl.get_bdev_path()));
            let _ = std::process::Command::new("udevadm").arg("settle").status();
            let inflight = format!("/sys/block/ublkb{}/inflight", ctrl.dev_info().dev_id);
            for _ in 0..50 {
                let busy = std::fs::read_to_string(&inflight)
                    .map(|s| s.split_whitespace().any(|n| n != "0"))
                    .unwrap_or(false);
                if !busy {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            let fd = ring_fd.load(Ordering::SeqCst);
            assert_ne!(fd, UNSET);
            let null = std::fs::File::open("/dev/null").unwrap();
            // SAFETY: both fds are open; the ring stays mapped in its
            // thread, which closes the replacement when it exits.
            assert!(unsafe { libc::dup2(null.as_raw_fd(), fd) } >= 0);
        };

        let start = std::time::Instant::now();
        let res = ctrl.run_target(tgt_init, q_fn, device_fn);
        assert!(
            matches!(res, Err(UblkError::UringIOError(e)) if e == -libc::EOPNOTSUPP),
            "run_target returned {:?}",
            res
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(30));
        assert_eq!(results[0].load(Ordering::SeqCst), -libc::EOPNOTSUPP);
        assert_eq!(results[1].load(Ordering::SeqCst), 0);
    }

    /// A queue ring that is dead before its FETCH commands reach the
    /// driver: START_DEV then waits in the driver for a queue that
    /// never gets ready. `run_target` must cancel the start, return the
    /// ring's error, and leave a device that can be deleted -- the
    /// leaked io tasks must not keep the char device open. Requires a
    /// real ublk device.
    ///
    /// Run twice: a device with `UBLK_F_USER_RECOVERY` gets no stop
    /// from the failing thread, so there the cancel works alone.
    #[test]
    fn run_target_fails_when_a_ring_dies_before_start() {
        use crate::ctrl::{UblkCtrl, UblkCtrlBuilder};
        use crate::io::UblkDev;
        use crate::{UblkError, UblkFlags};
        use std::os::fd::AsRawFd;
        use std::sync::Arc;

        for recovery in [0, crate::sys::UBLK_F_USER_RECOVERY as u64] {
            let ctrl = UblkCtrlBuilder::default()
                .name("ring_dead_at_start")
                .nr_queues(2)
                .depth(8)
                .ctrl_flags(crate::sys::UBLK_F_NO_AUTO_PART_SCAN as u64 | recovery)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build()
                .unwrap();
            let tgt_init = |dev: &mut UblkDev| {
                dev.set_default_params(1_u64 << 30);
                Ok(())
            };
            let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
                let _ = UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                    // Called before the thread first enters its ring:
                    // queue 0 never submits anything.
                    if q.get_qid() == 0 && tag == 0 {
                        let null = std::fs::File::open("/dev/null").unwrap();
                        // SAFETY: both fds are open; the ring stays
                        // mapped in its thread, which closes the
                        // replacement when it exits.
                        assert!(unsafe { libc::dup2(null.as_raw_fd(), q.as_raw_fd()) } >= 0);
                    }
                    async move { crate::test_helpers::io_async_fn(tag, &q).await }
                });
            };

            let start = std::time::Instant::now();
            let res = ctrl.run_target(tgt_init, q_fn, |_: &UblkCtrl| {
                panic!("the device must not start");
            });
            assert!(
                matches!(res, Err(UblkError::UringIOError(e)) if e == -libc::EOPNOTSUPP),
                "run_target returned {:?}",
                res
            );
            // DEL_DEV waits until the char device is closed everywhere.
            drop(ctrl);
            assert!(start.elapsed() < std::time::Duration::from_secs(30));
        }
    }

    /// With several io threads per queue, a tag of another thread's
    /// partition passes the `tag < depth` check; debug builds must
    /// refuse it. Requires a real ublk device.
    #[cfg(debug_assertions)]
    #[test]
    fn foreign_tag_is_refused_in_debug_builds() {
        use crate::ctrl::{UblkCtrl, UblkCtrlBuilder};
        use crate::io::UblkDev;
        use crate::UblkFlags;
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;

        let features = UblkCtrl::get_features().unwrap_or_default();
        if features & crate::sys::UBLK_F_PER_IO_DAEMON as u64 == 0 {
            println!("skipping: kernel does not advertise UBLK_F_PER_IO_DAEMON");
            return;
        }
        let (checked, refused) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
        let ctrl = UblkCtrlBuilder::default()
            .name("foreign_tag")
            .nr_queues(1)
            .depth(8)
            .io_threads_per_queue(2)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(1_u64 << 30);
            Ok(())
        };
        let (checked_q, refused_q) = (checked.clone(), refused.clone());
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            let (checked, refused) = (checked_q.clone(), refused_q.clone());
            let _ = UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                if Some(tag) == q.tags().next() {
                    let foreign = (0..q.get_depth()).find(|t| !q.owns_tag(*t)).unwrap();
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        q.get_iod(foreign).nr_sectors
                    }));
                    checked.fetch_add(1, Ordering::SeqCst);
                    refused.fetch_add(res.is_err() as u32, Ordering::SeqCst);
                    // Its own tag is still fine.
                    let _ = q.get_iod(tag);
                }
                async move { crate::test_helpers::io_async_fn(tag, &q).await }
            });
        };
        ctrl.run_target(tgt_init, q_fn, |ctrl: &UblkCtrl| {
            ctrl.kill_dev().unwrap();
        })
        .unwrap();
        assert_eq!(checked.load(Ordering::SeqCst), 2);
        assert_eq!(refused.load(Ordering::SeqCst), 2);
    }
}
