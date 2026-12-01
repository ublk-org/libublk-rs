//! Tokio current-thread runtime glued to the thread-local ublk io_urings
//! (the built-in executor integration, behind the default `tokio`
//! feature).
//!
//! The thread's io_uring is the park primitive: Tokio's `on_thread_park`
//! hook runs only when no task is runnable, and the hook is
//! [`crate::reactor::wait_and_reap_events`] — it flushes pending SQEs and
//! waits for CQEs inside `io_uring_enter`, then wakes the futures those
//! CQEs complete. Submission is therefore batched and the steady-state
//! syscall count approaches zero under load.
//!
//! To use a different executor, disable the `tokio` feature and drive
//! [`crate::reactor`] from that executor's idle hook — this module is
//! nothing more than that pattern applied to Tokio. Alternatively,
//! implement [`crate::executor::UblkExecutor`] (see that module's docs
//! for the liveness contract).

use crate::UblkError;
use std::cell::RefCell;
use std::future::Future;
use std::task::Waker;

std::thread_local! {
    /// Waker of this thread's `block_on` root future, woken by the park
    /// hook when the reactor's safety timeout fires so the scheduler
    /// re-runs (and re-enters the hook) instead of parking on its
    /// condvar, which a CQE could never wake. It must be the root
    /// (scheduler-native) waker: waking a `LocalSet` task from its own
    /// thread only enqueues it without notifying the parker.
    static PARK_KICK_WAKER: RefCell<Option<Waker>> = const { RefCell::new(None) };
}

fn park_hook() {
    use crate::reactor::ParkOutcome;
    if matches!(
        crate::reactor::wait_and_reap_events(),
        ParkOutcome::SafetyTimeout | ParkOutcome::RingFailed
    ) {
        // No waker was woken, but ops are still in flight and the
        // executor may hold deferred runnable work. Wake the block_on
        // root so the scheduler loops (running any such work) and parks
        // into this hook again, rather than on its condvar where the
        // next CQE could never reach it. On a dead ring, this thread's
        // or another queue thread's, the same kick is what lets the
        // root see `reactor::ring_error()` and end.
        PARK_KICK_WAKER.with(|w| {
            if let Some(waker) = w.borrow().as_ref() {
                waker.wake_by_ref();
            }
        });
    }
}

/// One thread's runtime: a Tokio current-thread scheduler whose park
/// primitive is the thread's io_uring(s).
///
/// Create it on the thread that will run it, then call
/// [`block_on`](UblkRuntime::block_on); tasks may use
/// `tokio::task::spawn_local` or the executor-agnostic
/// [`crate::executor::spawn_local`], which works under any
/// [`crate::executor::UblkExecutor`]. Tokio's IO and time drivers are
/// absent: all IO on this thread goes through the ring.
pub struct UblkRuntime {
    rt: tokio::runtime::Runtime,
    /// The runtime's own task set. Spawns via the executor contract
    /// land here — never on whatever `LocalSet` happens to be running —
    /// so tasks belong to *this* runtime and survive across its
    /// `block_on` calls, dying only when the runtime is dropped.
    local: tokio::task::LocalSet,
}

impl UblkRuntime {
    /// Build the runtime on the current thread.
    pub fn new() -> Result<Self, UblkError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .on_thread_park(park_hook)
            .build()
            .map_err(UblkError::IOError)?;
        Ok(UblkRuntime {
            rt,
            local: tokio::task::LocalSet::new(),
        })
    }

    /// Run a future to completion inside the runtime's `LocalSet`,
    /// driving the thread-local ublk uring(s) while the future is
    /// pending.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        crate::executor::with_ambient_spawner(self, || {
            self.rt.block_on(self.local.run_until(async move {
                let mut future = std::pin::pin!(future);
                std::future::poll_fn(move |cx| {
                    // (Re-)register the root waker for the park hook's kick.
                    // Inlined TLS access (see `op::with_local`): this
                    // runs on every poll of the root future.
                    crate::op::with_local(&PARK_KICK_WAKER, |w| {
                        let mut slot = w.borrow_mut();
                        if !slot
                            .as_ref()
                            .is_some_and(|existing| existing.will_wake(cx.waker()))
                        {
                            *slot = Some(cx.waker().clone());
                        }
                    });
                    future.as_mut().poll(cx)
                })
                .await
            }))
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

/// Spawning targets the runtime's own `LocalSet` (`self.local`), never
/// the free `tokio::task::spawn_local` — the free form lands the task
/// on the *innermost currently-running* `LocalSet`, so a nested
/// `LocalSet::run_until` in target code would capture (and on return
/// destroy) library-spawned tasks. Spawning on the handle also works
/// before/between [`UblkRuntime::block_on`] calls: the task starts once
/// `block_on` next runs. (Target code calling tokio's free
/// `spawn_local` directly still gets the innermost-set semantics.)
impl crate::executor::UblkSpawner for UblkRuntime {
    fn spawn_boxed(
        &self,
        fut: std::pin::Pin<Box<dyn Future<Output = ()>>>,
    ) -> crate::executor::TaskHandle {
        crate::executor::TaskHandle::new(Box::new(TokioTask(self.local.spawn_local(fut))))
    }
}

impl crate::executor::UblkExecutor for UblkRuntime {
    fn new() -> Result<Self, UblkError> {
        UblkRuntime::new()
    }
    fn block_on<F: Future>(&self, future: F) -> F::Output {
        UblkRuntime::block_on(self, future)
    }
    // LocalSet::spawn_local is itself generic: skip the spawn_boxed box.
    fn spawn<F: Future<Output = ()> + 'static>(&self, fut: F) -> crate::executor::TaskHandle {
        crate::executor::TaskHandle::new(Box::new(TokioTask(self.local.spawn_local(fut))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Kill queue 0's ring of a live two-queue device, as in
    /// `reactor::tests::break_task_ring`, and check what the library
    /// makes of it: every queue thread gives up its io tasks with the
    /// ring's error (queue 1's own ring is fine, but the device cannot
    /// be served any more), `run_target` returns that error instead of
    /// joining a queue thread forever, and the device goes back to the
    /// driver. Requires a real ublk device.
    ///
    /// `busy`: read from every CPU right after the kill, so that queue
    /// 0 holds requests it can never commit. A STOP_DEV would wait for
    /// them; only the release of the char device makes the driver take
    /// them back.
    ///
    /// `recovery`: with `UBLK_F_USER_RECOVERY` the driver must leave
    /// the device quiesced for a new daemon rather than remove it.
    ///
    /// `hold`: do not return from `device_fn`, and so do not let
    /// `run_target` join the queue threads and close the char device
    /// itself, before the driver has released the device. Only the
    /// close by the last leaked queue (`UblkDev::note_tasks_leaked`)
    /// can get it there.
    ///
    /// `slow`: queue 1's handlers sleep before they commit, so that
    /// they hold requests when queue 1 learns of queue 0's failure.
    /// Its ring works: those requests must be committed, and their
    /// reads succeed, before the thread gives up.
    fn ring_dies_on_a_live_device(name: &str, busy: bool, recovery: bool, hold: bool, slow: bool) {
        use crate::ctrl::{UblkCtrl, UblkCtrlBuilder};
        use crate::io::UblkDev;
        use crate::{UblkError, UblkFlags};
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::atomic::{AtomicI32, Ordering};
        use std::sync::{Arc, Mutex};

        const UNSET: i32 = i32::MIN;
        // Queue 0's ring fd, then each queue's run_io_tasks result.
        let ring_fd = Arc::new(AtomicI32::new(UNSET));
        let results = Arc::new([AtomicI32::new(UNSET), AtomicI32::new(UNSET)]);
        let readers = Arc::new(Mutex::new(Vec::new()));

        let mut ctrl_flags = crate::sys::UBLK_F_NO_AUTO_PART_SCAN as u64;
        if recovery {
            ctrl_flags |= crate::sys::UBLK_F_USER_RECOVERY as u64;
        }
        let ctrl = UblkCtrlBuilder::default()
            .name(name)
            .nr_queues(2)
            .depth(8)
            .ctrl_flags(ctrl_flags)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();
        let dev_id = ctrl.dev_info().dev_id;
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(1_u64 << 30);
            Ok(())
        };
        let (fd_q, results_q) = (ring_fd.clone(), results.clone());
        // Set shortly before the ring is killed: queue 1 turns slow.
        let killed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let killed_q = killed.clone();
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            let fd_q = fd_q.clone();
            let killed_q = killed_q.clone();
            let res = UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                if q.get_qid() == 0 {
                    fd_q.store(q.as_raw_fd(), Ordering::SeqCst);
                }
                let killed_q = killed_q.clone();
                async move {
                    if !slow || q.get_qid() == 0 {
                        return crate::test_helpers::io_async_fn(tag, &q).await;
                    }
                    let buf = crate::helpers::IoBuf::<u8>::new(
                        q.dev().dev_info.max_io_buf_bytes as usize,
                    );
                    let iod = q.get_iod(tag);
                    let desc = crate::BufDesc::Slice(buf.as_slice());
                    q.submit_io_prep_cmd(tag, desc.clone()).await?;
                    loop {
                        if killed_q.load(Ordering::SeqCst) {
                            let delay = std::time::Duration::from_millis(2500);
                            let _ = crate::ops::sleep(delay).unwrap().await;
                        }
                        let res = (iod.nr_sectors << 9) as i32;
                        q.submit_io_commit_cmd(tag, desc.clone(), res).await?;
                    }
                }
            });
            let code = match res {
                Ok(()) => 0,
                Err(UblkError::UringIOError(errno)) => errno,
                Err(_) => -1,
            };
            results_q[qid as usize].store(code, Ordering::SeqCst);
        };
        let readers_fn = readers.clone();
        let device_fn = move |ctrl: &UblkCtrl| {
            let bdev = ctrl.get_bdev_path();
            // Opening the disk waits for a partition scan in progress.
            drop(std::fs::File::open(&bdev));
            let _ = std::process::Command::new("udevadm").arg("settle").status();
            let inflight = format!("/sys/block/ublkb{}/inflight", dev_id);
            let busy_now = || {
                std::fs::read_to_string(&inflight)
                    .map(|s| s.split_whitespace().any(|n| n != "0"))
                    .unwrap_or(false)
            };
            for _ in 0..50 {
                if !busy_now() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            // One reader per CPU, so that both queues get requests.
            // Each tells whether its read succeeded and how long it
            // took.
            let ncpu = std::thread::available_parallelism().map_or(1, |n| n.get());
            let spawn_readers = || {
                let mut readers = readers_fn.lock().unwrap();
                for cpu in 0..ncpu {
                    let bdev = bdev.clone();
                    readers.push(std::thread::spawn(move || {
                        // SAFETY: a zeroed cpu_set_t is a valid empty set.
                        unsafe {
                            let mut set: libc::cpu_set_t = std::mem::zeroed();
                            libc::CPU_SET(cpu, &mut set);
                            libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set);
                        }
                        let mut buf = crate::helpers::IoBuf::<u8>::new(4096);
                        let start = std::time::Instant::now();
                        let ok = std::fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_DIRECT)
                            .open(&bdev)
                            .and_then(|mut f| std::io::Read::read(&mut f, buf.as_mut_slice()))
                            .is_ok();
                        (ok, start.elapsed())
                    }));
                }
            };
            if slow {
                // Let queue 1 hold requests before the ring is killed:
                // one that arrives together with the news is refused.
                killed.store(true, Ordering::SeqCst);
                spawn_readers();
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
            let fd = ring_fd.load(Ordering::SeqCst);
            assert_ne!(fd, UNSET);
            let null = std::fs::File::open("/dev/null").unwrap();
            // SAFETY: both fds are open; the ring stays mapped in its
            // thread, which closes the replacement when it exits.
            assert!(unsafe { libc::dup2(null.as_raw_fd(), fd) } >= 0);
            if !busy {
                return;
            }
            // Queue 0's thread still sleeps in its old ring. A request
            // wakes it; it finds the ring dead when it goes to commit.
            spawn_readers();
            for _ in 0..200 {
                if busy_now() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            if !hold {
                return;
            }
            let released = if recovery {
                crate::sys::UBLK_S_DEV_QUIESCED
            } else {
                crate::sys::UBLK_S_DEV_DEAD
            } as u16;
            let mut state = u16::MAX;
            for _ in 0..200 {
                state = UblkCtrl::new_simple(dev_id as i32)
                    .unwrap()
                    .dev_info()
                    .state;
                if state == released {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert_eq!(state, released, "the char device was not released");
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
        assert_eq!(results[1].load(Ordering::SeqCst), -libc::EOPNOTSUPP);

        if recovery {
            // The release work runs after the last reference is gone,
            // which the queue rings drop asynchronously.
            let mut state = 0;
            for _ in 0..100 {
                state = UblkCtrl::new_simple(dev_id as i32)
                    .unwrap()
                    .dev_info()
                    .state;
                if state == crate::sys::UBLK_S_DEV_QUIESCED as u16 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert_eq!(state, crate::sys::UBLK_S_DEV_QUIESCED as u16);
        }
        // Deleting the device ends the reads a quiesced device holds.
        drop(ctrl);
        let readers = std::mem::take(&mut *readers.lock().unwrap());
        // A read that succeeded after two seconds was held by a slow
        // handler of queue 1 across the kill, and committed after it.
        let nr_ok = readers
            .into_iter()
            .filter_map(|r| r.join().ok())
            .filter(|(ok, took)| *ok && *took >= std::time::Duration::from_secs(2))
            .count();
        if slow {
            assert!(nr_ok > 0, "no read was committed by the healthy queue");
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(30));
    }

    #[test]
    fn run_target_ends_when_one_queue_ring_dies() {
        ring_dies_on_a_live_device("ring_dies", false, false, false, false);
    }

    #[test]
    fn run_target_ends_when_a_ring_dies_with_io_in_flight() {
        ring_dies_on_a_live_device("ring_dies_busy", true, false, false, false);
    }

    #[test]
    fn a_recoverable_device_is_left_quiesced_when_a_ring_dies() {
        ring_dies_on_a_live_device("ring_dies_recov", true, true, false, false);
    }

    #[test]
    fn a_healthy_queue_commits_its_requests_before_it_gives_up() {
        ring_dies_on_a_live_device("ring_dies_drain", true, false, false, true);
    }

    #[test]
    fn the_last_leaked_queue_closes_the_char_device() {
        ring_dies_on_a_live_device("ring_dies_hold", true, false, true, false);
    }

    /// As `run_target_fails_when_a_ring_dies_before_start`, but queue 1
    /// is served by a thread that never looks at the ring failure, as a
    /// thread written without `run_io_tasks` may be. It ends only when
    /// its FETCH commands are aborted: `run_target` has to stop the
    /// device for that instead of joining the thread forever. Requires
    /// a real ublk device.
    #[test]
    fn a_failed_start_ends_a_thread_that_ignores_the_ring_failure() {
        use crate::ctrl::{UblkCtrl, UblkCtrlBuilder};
        use crate::executor::UblkExecutor;
        use crate::io::{UblkDev, UblkQueue};
        use crate::{UblkError, UblkFlags};
        use std::os::fd::AsRawFd;
        use std::rc::Rc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let ctrl = UblkCtrlBuilder::default()
            .name("ring_dead_ignored")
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
        let q1_ended = Arc::new(AtomicBool::new(false));
        let q1_ended_q = q1_ended.clone();
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            if qid == 0 {
                let _ = UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                    if tag == 0 {
                        let null = std::fs::File::open("/dev/null").unwrap();
                        // SAFETY: both fds are open; the ring stays
                        // mapped in its thread, which closes the
                        // replacement when it exits.
                        assert!(unsafe { libc::dup2(null.as_raw_fd(), q.as_raw_fd()) } >= 0);
                    }
                    async move { crate::test_helpers::io_async_fn(tag, &q).await }
                });
                return;
            }
            let rt = <UblkRuntime as UblkExecutor>::new().unwrap();
            rt.block_on(async {
                let q = Rc::new(UblkQueue::new(qid, dev).unwrap());
                let depth = dev.dev_info.queue_depth;
                for h in crate::test_helpers::q_async_fn(&q, depth) {
                    let _ = h.await;
                }
            });
            q1_ended_q.store(true, Ordering::SeqCst);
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
        assert!(q1_ended.load(Ordering::SeqCst));
        drop(ctrl);
        assert!(start.elapsed() < std::time::Duration::from_secs(30));
    }

    /// A queue ring that is dead before its FETCH commands reach the
    /// driver: START_DEV then waits in the driver for a queue that
    /// never gets ready. `run_target` must cancel the start, return the
    /// ring's error, and leave a device that can be deleted -- the
    /// leaked io tasks must not keep the char device open. Requires a
    /// real ublk device.
    ///
    /// Run with and without `UBLK_F_USER_RECOVERY`.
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
