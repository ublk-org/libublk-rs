//! # Ublk I/O Operations Module
//!
//! This module provides the core I/O functionality for ublk devices, including queue management,
//! buffer handling, and unified APIs for both traditional copy-based and zero-copy operations.
//!
//! ## Key Components
//!
//! - **Queue Management**: `UblkQueue` provides per-queue I/O handling with io_uring integration
//! - **Buffer Descriptors**: `BufDesc` and `BufDescList` provide unified buffer management
//! - **Device Abstraction**: `UblkDev` represents ublk device instances
//! - **I/O Context**: `UblkIOCtx` provides context for handling I/O operations
//!
//! ## Device Creation Examples
//!
//! ### Synchronous Device Creation
//! ```no_run
//! use libublk::ctrl::UblkCtrl;
//! use libublk::io::UblkDev;
//! use libublk::UblkFlags;
//!
//! fn example() -> Result<(), Box<dyn std::error::Error>> {
//!     let ctrl = UblkCtrl::new(
//!         Some("example".to_string()),
//!         -1, // Let driver allocate ID
//!         1,  // nr_queues
//!         64, // depth
//!         4096, // io_buf_bytes
//!         0,  // flags
//!         0,  // tgt_flags
//!         UblkFlags::UBLK_DEV_F_ADD_DEV
//!     )?;
//!
//!     let tgt_init = |dev: &mut UblkDev| {
//!         dev.set_default_params(1024 * 1024 * 1024); // 1GB
//!         Ok(())
//!     };
//!
//!     let dev = UblkDev::new("example".to_string(), tgt_init, &ctrl)?;
//!     Ok(())
//! }
//! ```
//!
//! ### Asynchronous Device Creation
//! ```no_run
//! use libublk::ctrl_async::UblkCtrlAsync;
//! use libublk::io::UblkDev;
//! use libublk::UblkFlags;
//!
//! async fn example_async() -> Result<(), Box<dyn std::error::Error>> {
//!     let ctrl = UblkCtrlAsync::new(
//!         Some("example_async".to_string()),
//!         -1, // Let driver allocate ID
//!         1,  // nr_queues
//!         64, // depth
//!         4096, // io_buf_bytes
//!         0,  // flags
//!         0,  // tgt_flags
//!         UblkFlags::UBLK_DEV_F_ADD_DEV
//!     ).await?;
//!
//!     let tgt_init = |dev: &mut UblkDev| {
//!         dev.set_default_params(1024 * 1024 * 1024); // 1GB
//!         Ok(())
//!     };
//!
//!     let dev = UblkDev::new_async("example_async".to_string(), tgt_init, &ctrl)?;
//!     Ok(())
//! }
//! ```
//!
//! ## Ring Initialization Examples
//!
//! ### Basic Custom Initialization
//! ```no_run
//! use libublk::ublk_init_task_ring;
//! use io_uring::IoUring;
//! use std::cell::RefCell;
//!
//! fn example() -> Result<(), Box<dyn std::error::Error>> {
//!     // Custom initialization before creating UblkQueue
//!     ublk_init_task_ring(|cell| {
//!         if cell.get().is_none() {
//!             let ring = IoUring::builder()
//!                 .setup_cqsize(256)  // Custom completion queue size
//!                 .setup_coop_taskrun()  // Enable cooperative task running
//!                 .build(128)?;  // Custom submission queue size
//!             cell.set(RefCell::new(ring))
//!                 .map_err(|_| libublk::UblkError::OtherError(-libc::EEXIST))?;
//!         }
//!         Ok(())
//!     })?;
//!     
//!     // Now create UblkQueue - it will use the pre-initialized ring
//!     println!("Ring initialized! Create UblkQueue to use it.");
//!     Ok(())
//! }
//! ```
//!
//! ### Advanced Initialization with Custom Flags
//! ```no_run
//! use libublk::ublk_init_task_ring;
//! use io_uring::IoUring;
//! use std::cell::RefCell;
//!
//! fn advanced_example() -> Result<(), Box<dyn std::error::Error>> {
//!     ublk_init_task_ring(|cell| {
//!         if cell.get().is_none() {
//!             let ring = IoUring::builder()
//!                 .setup_cqsize(512)
//!                 .setup_sqpoll(1000)  // Enable SQPOLL mode
//!                 .setup_iopoll()      // Enable IOPOLL for high performance
//!                 .build(256)?;
//!             cell.set(RefCell::new(ring))
//!                 .map_err(|_| libublk::UblkError::OtherError(-libc::EEXIST))?;
//!         }
//!         Ok(())
//!     })?;
//!     println!("Advanced ring initialized!");
//!     Ok(())
//! }
//! ```
//!
//! ## Unified Buffer API Examples
//!
//! ### Traditional Buffer Operations
//! ```no_run
//! use libublk::io::{BufDesc, UblkQueue};
//! use libublk::helpers::IoBuf;
//! use libublk::sys;
//!
//! async fn example(queue: &UblkQueue) -> Result<(), libublk::UblkError> {
//!     let io_buf = IoBuf::<u8>::new(4096);
//!     let buf_desc = BufDesc::Slice(io_buf.as_slice());
//!     let result = queue.submit_io_prep_cmd(0, buf_desc).await?;
//!     // ... handle future
//!     Ok(())
//! }
//! ```
//!
//! ### Zero-Copy Operations
//! ```no_run
//! use libublk::io::{BufDesc, UblkQueue};
//! use libublk::sys;
//!
//! async fn example(queue: &UblkQueue) -> Result<(), libublk::UblkError> {
//!     let auto_reg = sys::ublk_auto_buf_reg {
//!         index: 0, flags: 0, reserved0: 0, reserved1: 0
//!     };
//!     let auto_desc = BufDesc::AutoReg(auto_reg);
//!     let result = queue.submit_io_prep_cmd(1, auto_desc).await?;
//!     // ... handle future
//!     Ok(())
//! }
//! ```
//!
//! ### Buffer List Operations
//! ```no_run
//! use libublk::io::{BufDescList, UblkQueue};
//! use libublk::helpers::IoBuf;
//! use libublk::sys;
//!
//! fn example(queue: UblkQueue) -> Result<UblkQueue, libublk::UblkError> {
//!     // For traditional buffer operations
//!     let mut bufs = Vec::new();
//!     for _ in 0..queue.get_depth() {
//!         bufs.push(IoBuf::<u8>::new(4096));
//!     }
//!     let slice_list = BufDescList::Slices(Some(&bufs));
//!     let queue = queue.submit_fetch_commands_unified(slice_list)?;
//!
//!     // For zero-copy operations
//!     let auto_regs: Vec<sys::ublk_auto_buf_reg> = (0..queue.get_depth())
//!         .map(|i| sys::ublk_auto_buf_reg {
//!             index: i, flags: 0, reserved0: 0, reserved1: 0,
//!         })
//!         .collect();
//!     let auto_list = BufDescList::AutoRegs(&auto_regs);
//!     let queue = queue.submit_fetch_commands_unified(auto_list)?;
//!     Ok(queue)
//! }
//! ```

use super::{ctrl::UblkCtrl, sys, UblkError, UblkFlags};
use crate::bindings;
use crate::helpers::IoBuf;
use crate::op::{Op, Resources};
use crate::ops::RawOp;
use crate::UblkUringData;
use async_lock::Semaphore;
use io_uring::{cqueue, squeue, types, IoUring};
use serde::{Deserialize, Serialize};
use std::cell::{OnceCell, RefCell};
use std::collections::VecDeque;
use std::fs;
use std::os::unix::io::{AsRawFd, RawFd};
use std::rc::Rc;
use std::sync::{Arc, Condvar, Mutex};

// Keep the batch transport as a child of `io` so it can share the private
// queue-ring and buffer-registration machinery without exposing those details.
#[path = "io_batch.rs"]
mod batch;
pub use batch::{UblkBatchBuffers, UblkBatchCompletion, UblkBatchConfig, UblkBatchQueue};

// Unified thread-local io_uring for all queue operations

// Thread-local queue ring using OnceCell for conditional initialization
std::thread_local! {
    pub(crate) static QUEUE_RING: OnceCell<RefCell<IoUring<squeue::Entry>>> =
        const { OnceCell::new() };
    static DEFERRED_QUEUE_CQES: RefCell<VecDeque<cqueue::Entry>> =
        const { RefCell::new(VecDeque::new()) };

    /// State of the queue owned by this thread, registered by
    /// `UblkQueue::new()` so the runtime park hook can account completed
    /// io commands without holding a `&UblkQueue`.
    pub(crate) static QUEUE_STATE: RefCell<Option<Rc<RefCell<UblkQueueState>>>> =
        const { RefCell::new(None) };

    /// Set by [`ublk_init_shared_task_ring`]: this thread's ring is shared
    /// by several queues, each owning a slice of its registered tables.
    static SHARED_RING: RefCell<Option<SharedRing>> = const { RefCell::new(None) };

    /// Index of this thread among the io threads serving its queue
    /// (`0..UblkDev::io_threads_per_queue()`), set by
    /// `UblkCtrl::run_target` before the queue handler runs and read by
    /// [`UblkQueue::new`] to pick the tag partition this thread owns.
    static IO_THREAD_IDX: std::cell::Cell<u16> = const { std::cell::Cell::new(0) };
}

/// Record which io thread of its queue the current thread is, so that
/// [`UblkQueue::new`] (and therefore `run_io_tasks`) serves partition
/// `idx` of the queue's tags.
///
/// `UblkCtrl::run_target` calls this for every thread it spawns. Only
/// code that spawns the io threads itself — e.g. a target driving an
/// `UblkCtrlAsync` — needs to call it, once per thread before creating
/// the thread's `UblkQueue`, with a distinct `idx` in
/// `0..UblkDev::io_threads_per_queue()` for each thread of a queue.
/// Creating two `UblkQueue`s for the same partition fails with `-EBUSY`
/// rather than leaving the device waiting for a partition nobody
/// serves.
pub fn set_io_thread_idx(idx: u16) {
    IO_THREAD_IDX.with(|c| c.set(idx));
}

/// Index of the current thread among the io threads serving its queue,
/// `0` unless `UblkCtrl::run_target` spawned it with
/// `UblkCtrlBuilder::io_threads_per_queue(n > 1)`.
pub fn io_thread_idx() -> u16 {
    IO_THREAD_IDX.with(|c| c.get())
}

pub(crate) fn defer_queue_cqe(cqe: cqueue::Entry) {
    DEFERRED_QUEUE_CQES.with(|cqes| cqes.borrow_mut().push_back(cqe));
}

pub(crate) fn pop_deferred_queue_cqe() -> Option<cqueue::Entry> {
    DEFERRED_QUEUE_CQES.with(|cqes| cqes.borrow_mut().pop_front())
}

/// Account `cnt` completed io commands against the thread's registered
/// queue state; `aborted` marks the queue as stopping. Called from the
/// runtime park hook when reaping io-command CQEs.
#[inline]
pub(crate) fn update_queue_state(cnt: u32, aborted: bool) {
    // Inlined TLS access (see `op::with_local`): this runs on every reap.
    crate::op::with_local(&QUEUE_STATE, |cell| {
        if let Some(state) = cell.borrow().as_ref() {
            state.borrow_mut().account_io_cmds(cnt, aborted);
        }
    })
}

/// The thread's queue ring failed for good (see
/// `reactor::ParkOutcome::RingFailed`): mark the thread's queue as
/// stopping, so its io tasks stop submitting commands, and record
/// `errno` in its device (see [`UblkDev::ring_failure`]). On a shared
/// thread that is every queue living on the ring.
///
/// Calls `stop` with the id of each device to stop. A device with
/// `UBLK_F_USER_RECOVERY` is left out: its owner asked for a failed
/// daemon to be replaced, and a stop would remove the disk that a daemon
/// exit leaves in place for the next one.
pub(crate) fn queue_ring_failed(errno: i32, mut stop: impl FnMut(u32)) {
    let mut fail = |state: &Rc<RefCell<UblkQueueState>>| {
        let mut state = state.borrow_mut();
        state.mark_stopping();
        let _ = state.dev_ring_errno.compare_exchange(
            0,
            errno,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
        if !state.recoverable {
            stop(state.dev_id);
        }
    };
    QUEUE_STATE.with(|cell| {
        if let Some(state) = cell.borrow().as_ref() {
            fail(state);
        }
    });
    SHARED_RING.with(|shared| {
        if let Some(shared) = shared.borrow().as_ref() {
            shared.states.iter().for_each(&mut fail);
        }
    });
}

/// Run `f` on this thread's queue ring cell, `None` if no ring has been
/// set up.
///
/// Only the address is fetched through `LocalKey::with`, which keeps the
/// TLS access inlined into every caller; see `op::with_local`.
#[inline(always)]
pub(crate) fn with_queue_ring_cell<R>(
    f: impl FnOnce(Option<&RefCell<IoUring<squeue::Entry>>>) -> R,
) -> R {
    // `#[inline(always)]`: without it LLVM leaves this closure (and the
    // caller's `f` inlined into it) out of line, which puts the call and
    // prologue this helper exists to avoid back on every SQE push.
    crate::op::with_local(&QUEUE_RING, #[inline(always)] |cell| f(cell.get()))
}

// Internal macro versions for backwards compatibility within the crate
macro_rules! with_queue_ring_internal {
    ($closure:expr) => {
        $crate::io::with_queue_ring_cell(|cell| match cell {
            Some(ring_cell) => {
                let ring = ring_cell.borrow();
                $closure(&*ring)
            }
            None => panic!("Queue ring not initialized. Call ublk_init_task_ring() first or create a UblkQueue."),
        })
    };
}

macro_rules! with_queue_ring_mut_internal {
    ($closure:expr) => {
        $crate::io::with_queue_ring_cell(|cell| match cell {
            Some(ring_cell) => {
                let mut ring = ring_cell.borrow_mut();
                $closure(&mut *ring)
            }
            None => panic!("Queue ring not initialized. Call ublk_init_task_ring() first or create a UblkQueue."),
        })
    };
}

// Crate-internal: never `#[macro_export]`, which would publish them at
// the crate root as public API.
pub(crate) use with_queue_ring_mut_internal;

/// Access the thread-local queue ring with immutable reference
///
/// This function provides direct access to the thread-local IO ring without
/// requiring a UblkQueue parameter, making it more convenient for use cases
/// where the queue reference is not readily available.
///
/// # Arguments
/// * `f` - Closure that receives immutable reference to the IoUring
///
/// # Example
/// ```no_run
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// libublk::io::with_task_io_ring(|ring| {
///     println!("SQ entries: {}", ring.params().sq_entries());
/// });
/// # Ok(())
/// # }
/// ```
pub fn with_task_io_ring<F, R>(f: F) -> R
where
    F: FnOnce(&IoUring<squeue::Entry>) -> R,
{
    with_queue_ring_internal!(f)
}

/// Access the thread-local queue ring with mutable reference
///
/// This function provides direct access to the thread-local IO ring without
/// requiring a UblkQueue parameter, making it more convenient for use cases
/// where the queue reference is not readily available.
///
/// # Arguments
/// * `f` - Closure that receives mutable reference to the IoUring
///
/// # Example
/// ```no_run
/// # fn example() -> Result<(), Box<dyn std::error::Error>> {
/// libublk::io::with_task_io_ring_mut(|ring| {
///     ring.submit_and_wait(1)
/// })?;
/// # Ok(())
/// # }
/// ```
pub fn with_task_io_ring_mut<F, R>(f: F) -> R
where
    F: FnOnce(&mut IoUring<squeue::Entry>) -> R,
{
    with_queue_ring_mut_internal!(f)
}

/// Initialize the thread-local queue ring using a custom closure
///
/// This API allows users to customize the io_uring initialization before creating UblkQueue.
/// The closure receives the OnceCell and can conditionally initialize it if not already set.
/// If the thread-local variable is already initialized, the closure does nothing.
///
/// # Arguments
/// * `init_fn` - Closure that receives OnceCell<RefCell<IoUring<squeue::Entry>>> and returns
///               Result<(), UblkError>. Should call `cell.set()` to initialize if needed.
///
/// For detailed examples of basic and advanced initialization patterns, see the module-level documentation.
pub fn ublk_init_task_ring<F>(init_fn: F) -> Result<(), UblkError>
where
    F: FnOnce(&OnceCell<RefCell<IoUring<squeue::Entry>>>) -> Result<(), UblkError>,
{
    QUEUE_RING.with(|cell| init_fn(cell))
}

/// Internal function to initialize the queue ring with default parameters
pub(crate) fn init_task_ring_default(sq_depth: u32, cq_depth: u32) -> Result<(), UblkError> {
    ublk_init_task_ring(|cell| {
        if cell.get().is_none() {
            let ring = IoUring::<squeue::Entry, cqueue::Entry>::builder()
                .setup_cqsize(cq_depth)
                .setup_coop_taskrun()
                .build(sq_depth)
                .map_err(UblkError::IOError)?;

            cell.set(RefCell::new(ring))
                .map_err(|_| UblkError::OtherError(-libc::EEXIST))?;
        }
        Ok(())
    })
}

/// Sizes of a thread's shared queue ring, see
/// [`ublk_init_shared_task_ring`]. Each field is the total over every
/// queue the thread is going to serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedRingConfig {
    /// Submission queue entries: the sum of the devices' `sq_depth`.
    pub sq_entries: u32,
    /// Completion queue entries: the sum of the devices' `cq_depth`.
    pub cq_entries: u32,
    /// Fixed-file slots: for every queue, one for the ublk char device
    /// plus one per file its target registered (`UblkTgt::fds().len()`).
    pub nr_files: u16,
    /// Fixed-buffer slots: the queue depth of every queue whose device
    /// has `UBLK_F_AUTO_BUF_REG`, 0 if there is none. The buffer index
    /// is 16 bits wide, so the total is capped at 65536.
    pub nr_bufs: u32,
}

/// Book-keeping of a shared ring: how much of each registered table has
/// been handed out, and the queues living on it.
struct SharedRing {
    cfg: SharedRingConfig,
    next_file: u16,
    next_buf: u32,
    /// States of the thread's live queues. On a shared thread no queue is
    /// "the" thread's queue (`QUEUE_STATE` stays empty), so this list is
    /// what a ring failure walks.
    states: Vec<Rc<RefCell<UblkQueueState>>>,
}

/// Let several queues share this thread, and so its queue ring.
///
/// By default a thread serves one [`UblkQueue`]: the queue registers its
/// device's files in the thread's ring, and a second queue fails with
/// `EBUSY`. After this call the ring holds one sparse fixed-file table
/// (and one sparse buffer table when `cfg.nr_bufs` isn't zero) sized by
/// `cfg`, and every `UblkQueue` created on the thread takes a slice of
/// it. The queues are typically one queue of several devices.
///
/// Call it once, before the thread creates its first queue or does
/// anything else with its ring. It fails with `EEXIST` if the thread's
/// ring exists already.
/// [`UblkExecutor::run_io_tasks_shared`](crate::executor::UblkExecutor::run_io_tasks_shared)
/// computes `cfg` from its devices and makes this call itself.
///
/// What changes for a target on a shared thread:
///
/// - A queue's files and buffers no longer start at index 0. Take every
///   index from the queue: [`UblkQueue::fixed_fd`] for
///   [`TgtFd::Fixed`](crate::ops::TgtFd), [`UblkQueue::buf_index`] for a
///   fixed-buffer index, the one in `ublk_auto_buf_reg` included. On an
///   ordinary thread both return what they are given.
/// - Only async io tasks on the classic transport are supported:
///   creating the queue of a `UBLK_F_BATCH_IO` device fails with
///   `EINVAL`, and so does the sync event loop's
///   [`UblkQueue::submit_fetch_commands_unified`].
/// - A queue that doesn't fit in what is left of the tables fails with
///   `ENOSPC`. Slots of a dropped queue are cleared, but not handed out
///   again.
/// - The ring is shared, so its failure ends every queue of the thread.
///   One device going away ends its own queue only.
pub fn ublk_init_shared_task_ring(cfg: SharedRingConfig) -> Result<(), UblkError> {
    if cfg.nr_files == 0 || cfg.nr_bufs > 1 << 16 {
        return Err(UblkError::InvalidVal);
    }
    ublk_init_task_ring(|cell| {
        if cell.get().is_some() {
            return Err(UblkError::OtherError(-libc::EEXIST));
        }
        let ring = IoUring::<squeue::Entry, cqueue::Entry>::builder()
            .setup_cqsize(cfg.cq_entries)
            .setup_coop_taskrun()
            .build(cfg.sq_entries)
            .map_err(UblkError::IOError)?;
        ring.submitter()
            .register_files_sparse(u32::from(cfg.nr_files))
            .map_err(UblkError::IOError)?;
        if cfg.nr_bufs != 0 {
            ring.submitter()
                .register_buffers_sparse(cfg.nr_bufs)
                .map_err(UblkError::IOError)?;
        }
        cell.set(RefCell::new(ring))
            .map_err(|_| UblkError::OtherError(-libc::EEXIST))?;
        SHARED_RING.with(|shared| {
            *shared.borrow_mut() = Some(SharedRing {
                cfg,
                next_file: 0,
                next_buf: 0,
                states: Vec::new(),
            })
        });
        Ok(())
    })
}

/// Whether [`ublk_init_shared_task_ring`] was called on this thread.
pub fn is_shared_task_ring() -> bool {
    SHARED_RING.with(|shared| shared.borrow().is_some())
}

/// Unified buffer descriptor supporting both copy and zero-copy operations
///
/// Non-exhaustive: the kernel keeps growing new per-io buffer modes, and
/// each one becomes a variant here. Match with a `_` arm.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum BufDesc<'a> {
    /// Buffer slice for copy-based operations
    ///
    /// Contains a reference to a buffer slice in userspace memory. Data is copied
    /// between this buffer and kernel buffers. Compatible with devices that have
    /// `UBLK_F_USER_COPY` enabled or devices without auto buffer registration.
    ///
    /// For [`UblkQueue::submit_io_prep_cmd`] a non-empty slice is the
    /// tag's copy-mode buffer, whoever allocated it (an [`IoBuf`], a
    /// pool, an mmap, memory from another allocator): the prep command
    /// registers it for the tag before arming the FETCH, recording its
    /// address so the device-start handshake counts it and locking the
    /// range under `UBLK_DEV_F_MLOCK_IO_BUFFER` (unlocked again when a
    /// prep or commit command for the tag fails, which is how a tag's
    /// io ends; give each tag whole pages then, since a lock covers
    /// pages). The caller keeps the memory valid until such a command
    /// has failed (`QueueIsDown` at teardown); `unsafe {
    /// std::slice::from_raw_parts(ptr, len) }` turns a raw address into
    /// this form. An empty slice means `UBLK_F_USER_COPY`.
    Slice(&'a [u8]),

    /// Auto buffer registration for zero-copy operations
    ///
    /// Contains auto buffer registration data that allows the kernel to directly
    /// access userspace buffers without copying. Requires devices with
    /// `UBLK_F_AUTO_BUF_REG` enabled for optimal performance.
    AutoReg(sys::ublk_auto_buf_reg),

    /// Zoned append LBA for zoned storage operations
    ///
    /// Contains a zoned append LBA value for `UBLK_F_ZONED` devices.
    /// Only used for zone append operations and passed through the `addr` field
    /// of `ublksrv_io_desc` when using `submit_io_prep_cmd()`, `submit_io_commit_cmd()`, or `complete_io_cmd_unified()`.
    ZonedAppendLba(u64),
}

impl<'a> BufDesc<'a> {
    /// Validate buffer descriptor compatibility with device capabilities
    ///
    /// # Arguments
    ///
    /// * `device_flags`: Device flags from `dev_info.flags`
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the buffer descriptor is compatible with device capabilities
    /// * `Err(UblkError::OtherError(-libc::ENOTSUP))` if the buffer type is not supported
    ///
    /// # Validation Rules
    ///
    /// * `BufDesc::Slice` requires either no special flags or `UBLK_F_USER_COPY`
    /// * `BufDesc::AutoReg` requires `UBLK_F_AUTO_BUF_REG` to be enabled
    /// * `BufDesc::ZonedAppendLba` requires `UBLK_F_ZONED` to be enabled
    #[inline]
    pub fn validate_compatibility(&self, device_flags: u64) -> Result<(), UblkError> {
        let has_auto_buf_reg = (device_flags & sys::UBLK_F_AUTO_BUF_REG as u64) != 0;
        let has_user_copy = (device_flags & sys::UBLK_F_USER_COPY as u64) != 0;
        let has_zoned = (device_flags & sys::UBLK_F_ZONED as u64) != 0;

        match self {
            BufDesc::Slice(_) => {
                // Slice operations are compatible with:
                // 1. No special flags (traditional buffer management)
                // 2. UBLK_F_USER_COPY (kernel handles copying)
                // They are NOT compatible with UBLK_F_AUTO_BUF_REG alone
                if has_auto_buf_reg && !has_user_copy {
                    Err(UblkError::OtherError(-libc::ENOTSUP))
                } else {
                    Ok(())
                }
            }
            BufDesc::AutoReg(_) => {
                // AutoReg operations require UBLK_F_AUTO_BUF_REG
                if has_auto_buf_reg {
                    Ok(())
                } else {
                    Err(UblkError::OtherError(-libc::ENOTSUP))
                }
            }
            BufDesc::ZonedAppendLba(_) => {
                // ZonedAppendLba operations require UBLK_F_ZONED
                if has_zoned {
                    Ok(())
                } else {
                    Err(UblkError::OtherError(-libc::ENOTSUP))
                }
            }
        }
    }

    /// Create a buffer descriptor from an IoBuf
    ///
    /// The same as `BufDesc::Slice(io_buf.as_slice())`.
    #[inline]
    pub fn from_io_buf(io_buf: &'a IoBuf<u8>) -> Self {
        BufDesc::Slice(io_buf.as_slice())
    }
}

/// Per-queue buffer descriptor list, the [`BufDesc`] analog for the
/// whole tag range.
///
/// Non-exhaustive for the same reason as [`BufDesc`]: new buffer modes
/// arrive as new variants. Match with a `_` arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum BufDescList<'a> {
    /// List of IoBuf for traditional buffer management
    ///
    /// Contains an optional reference to a vector of `IoBuf<u8>` instances.
    /// Used with `submit_fetch_commands_unified` for copy-based operations where data
    /// is explicitly transferred between userspace and kernel buffers.
    ///
    /// # When to Use
    /// - Device has traditional buffer management capabilities
    /// - `UBLK_F_USER_COPY` is enabled (when `None` is used)
    /// - Performance requirements allow for copying overhead
    /// - Simpler memory management is preferred
    ///
    /// The `Option` wrapper allows for `None` when `UBLK_F_USER_COPY` is enabled,
    /// indicating that no userspace buffers are needed because the kernel will
    /// handle buffer management through the user copy mechanism.
    Slices(Option<&'a Vec<IoBuf<u8>>>),

    /// List of auto buffer registration data for zero-copy operations
    ///
    /// Contains a slice of `sys::ublk_auto_buf_reg` structures that define
    /// buffer registration parameters for high-performance zero-copy I/O.
    /// Used with `submit_fetch_commands_unified` for direct kernel
    /// access to userspace buffers.
    ///
    /// # When to Use
    /// - Device supports `UBLK_F_AUTO_BUF_REG` capability
    /// - High-performance I/O is required
    /// - Memory copying overhead must be minimized
    /// - Application can handle more complex buffer management
    ///
    /// # Requirements
    /// - The slice length must be at least equal to the queue depth
    /// - Each registration entry must be properly initialized
    /// - Buffer indices must be unique and valid
    AutoRegs(&'a [sys::ublk_auto_buf_reg]),
}

/// Field-wise view of a submission queue entry, laid out exactly like
/// the kernel's `struct io_uring_sqe`.
///
/// [`override_sqe!`](crate::override_sqe) transmutes an
/// `io_uring::squeue::Entry` to this type to reach SQE fields the
/// io-uring crate's opcode builders do not expose (the `ioprio` flag
/// bits, `buf_index`, and the `addr`/`len` overloads). Only the fields
/// this crate needs are public; the rest are named so the offsets are
/// right.
///
/// Size and alignment are asserted against `squeue::Entry` below at
/// compile time; the field *offsets* are pinned by the `raw_sqe_layout`
/// tests, which build entries with io-uring's own opcode builders and
/// read the values back through this view. Between them, a change to
/// either layout is caught at build or test time rather than by
/// silently writing the wrong bytes.
#[repr(C)]
#[derive(Debug)]
pub struct RawSqe {
    opcode: u8,
    flags: u8,
    /// Opcode-specific SQE flags, which the io-uring builders expose
    /// for only some opcodes: `IORING_RECVSEND_FIXED_BUF` for a
    /// fixed-buffer send/recv, `IORING_SEND_ZC_REPORT_USAGE` for
    /// `SENDMSG_ZC`, and so on. Set bits with the `|=` form of
    /// [`override_sqe!`](crate::override_sqe).
    pub ioprio: u16,
    fd: i32,
    off: u64,
    /// Buffer address, or an offset within a registered buffer.
    pub addr: u64,
    /// Byte count for this operation.
    pub len: u32,
    /// Opcode-specific flags (the SQE's `rw_flags` union member).
    pub rw_flags: u32,
    user_data: u64,
    /// Registered buffer index, or buffer-group id for provided
    /// buffers.
    pub buf_index: u16,
    personality: u16,
    splice_fd_in: i32,
    addr3: u64,
    __pad2: u64,
}

// The RawSqe view is only sound while both layouts agree.
const _: () = {
    assert!(core::mem::size_of::<RawSqe>() == core::mem::size_of::<squeue::Entry>());
    assert!(core::mem::align_of::<RawSqe>() == core::mem::align_of::<squeue::Entry>());
    // Entry128 carries a 64-byte SQE plus 64 bytes of trailing command
    // payload, so RawSqe views its prefix.
    assert!(core::mem::size_of::<RawSqe>() <= core::mem::size_of::<squeue::Entry128>());
    assert!(core::mem::align_of::<RawSqe>() == core::mem::align_of::<squeue::Entry128>());
};

/// A submission queue entry that can be viewed field-wise as a
/// [`RawSqe`], for [`override_sqe!`](crate::override_sqe).
///
/// Implemented for the io-uring submission entry types only; it exists
/// so the macro is type-checked instead of reinterpreting whatever
/// pointer it is handed.
pub trait AsRawSqe {
    /// View this entry's `io_uring_sqe` field-wise.
    fn as_raw_sqe(&mut self) -> &mut RawSqe;
}

impl AsRawSqe for squeue::Entry {
    #[inline]
    fn as_raw_sqe(&mut self) -> &mut RawSqe {
        // SAFETY: an Entry *is* one io_uring_sqe, and RawSqe mirrors
        // that layout -- size and alignment asserted above.
        unsafe { &mut *(self as *mut Self as *mut RawSqe) }
    }
}

impl AsRawSqe for squeue::Entry128 {
    #[inline]
    fn as_raw_sqe(&mut self) -> &mut RawSqe {
        // SAFETY: an Entry128 opens with the same io_uring_sqe; RawSqe
        // views that prefix, whose size fits as asserted above.
        unsafe { &mut *(self as *mut Self as *mut RawSqe) }
    }
}

/// Set a submission queue entry field the io-uring opcode builders do
/// not expose, by viewing the entry as a [`RawSqe`].
///
/// `override_sqe!(&mut sqe, buf_index, idx)` assigns; the `|=` form
/// (`override_sqe!(&mut sqe, ioprio, |=, bits)`) sets bits. The first
/// argument must be an `&mut io_uring::squeue::Entry` (or `Entry128`),
/// and the field must be one [`RawSqe`] exposes.
///
/// The entry type is checked through [`AsRawSqe`], but the value is
/// not: a field the kernel does not define for the opcode being built
/// is a kernel-visible error, not a compile error.
#[macro_export]
macro_rules! override_sqe {
    ($entry:expr, $field:ident, $value:expr) => {
        $crate::io::AsRawSqe::as_raw_sqe($entry).$field = $value
    };
    ($entry:expr, $field:ident, |=, $value:expr) => {
        $crate::io::AsRawSqe::as_raw_sqe($entry).$field |= $value
    };
}

/// UblkIOCtx
///
/// When any io_uring CQE is received, libublk lets the target code handle
/// it by IO handling closure. This CQE may represents IO command from
/// /dev/ublkbN, or plain io_uring IO submitted from ublk target code, still
/// in the same IO handling closure.
///
/// If target won't use io_uring to handle IO, eventfd needs to be sent from
/// the real handler context to wakeup ublk queue/io_uring context for
/// driving the machinery.
///
/// UblkIOCtx & UblkQueue provide enough information for target code to
/// handle this CQE and implement target IO handling logic.
///
#[derive(Debug)]
pub struct UblkIOCtx<'a>(&'a cqueue::Entry, u64, u32);

impl<'a> UblkIOCtx<'a> {
    const UBLK_IO_F_FIRST: u32 = 1u32 << 16;
    const UBLK_IO_F_LAST: u32 = 1u32 << 17;

    /// Return CQE's request of this IO, and used for handling target IO by
    /// io_uring. When the target IO is completed, its CQE is coming and we
    /// parse the IO result with result().
    #[inline(always)]
    pub fn result(&self) -> i32 {
        self.0.result()
    }

    /// Get this IO's tag.
    ///
    /// tag is one core concept in libublk.
    ///
    /// Each IO command has its unique tag, which is in [0, depth), and the tag
    /// is originated from ublk driver actually.
    ///
    /// When target IO uses io_uring for handling IO, this tag should be inherited
    /// by passing `tag` via `Self::build_user_data()`
    #[inline(always)]
    pub fn get_tag(&self) -> u16 {
        UblkIOCtx::user_data_to_tag(self.1)
    }

    /// Get this IO's userdata: the word built by [`Self::build_user_data`]
    /// at submission (the on-ring `user_data` is a slab key resolved back
    /// to this word before the IO closure runs)
    #[inline(always)]
    pub fn user_data(&self) -> u64 {
        self.1
    }

    /// Return false if it is one IO command from ublk driver, otherwise
    /// it is one target IO submitted from IO closure
    #[inline(always)]
    pub fn is_tgt_io(&self) -> bool {
        Self::is_target_io(self.1)
    }

    /// Raw `IORING_CQE_F_*` flags of this CQE, e.g. to tell a `SEND_ZC`
    /// notification (`IORING_CQE_F_NOTIF`) from the send result.
    #[inline(always)]
    pub fn cqe_flags(&self) -> u32 {
        self.0.flags()
    }

    /// If the SQE behind this CQE will post more CQEs
    /// (`IORING_CQE_F_MORE`): the IO closure runs once for each CQE of a
    /// multishot or `SEND_ZC` SQE, and this is false only for the last.
    #[inline(always)]
    pub fn has_more(&self) -> bool {
        cqueue::more(self.0.flags())
    }

    /// if this IO represented by CQE is the last one in current batch
    #[inline(always)]
    pub fn is_last_cqe(&self) -> bool {
        (self.2 & Self::UBLK_IO_F_LAST) != 0
    }

    /// if this IO represented by CQE is the first one in current batch
    #[inline(always)]
    pub fn is_first_cqe(&self) -> bool {
        (self.2 & Self::UBLK_IO_F_FIRST) != 0
    }

    /// Build offset for read from or write to per-io-cmd buffer
    ///
    /// # Arguments:
    ///
    /// * `q_id`: queue id
    /// * `tag`: io command tag
    /// * `offset`: offset to this io-cmd buffer
    ///
    /// The built offset is passed to pread() or pwrite() on device of
    /// /dev/ublkcN for reading data from io command buffer, or writing
    /// data to io command buffer.
    ///
    /// Available if UBLK_F_USER_COPY is enabled.
    ///
    #[inline(always)]
    #[allow(arithmetic_overflow)]
    pub fn ublk_user_copy_pos(q_id: u16, tag: u16, offset: u32) -> u64 {
        assert!((offset & !sys::UBLK_IO_BUF_BITS_MASK) == 0);

        sys::UBLKSRV_IO_BUF_OFFSET as u64
            + ((((q_id as u64) << sys::UBLK_QID_OFF) as u64)
                | ((tag as u64) << sys::UBLK_TAG_OFF) as u64
                | offset as u64)
    }

    /// Build userdata describing one sync-mode io to the IO closure
    ///
    /// # Arguments:
    ///
    /// * `tag`: io tag, length is 16bit
    /// * `op`: io operation code, length is 8bit
    /// * `tgt_data`: target specific data, at most 16bit (asserted)
    /// * `is_target_io`: if this userdata is for handling target io, false if
    ///         if it is only for ublk io command
    ///
    /// The built word is handed to `ublk_submit_sqe_sync()` and delivered
    /// back through `UblkIOCtx::user_data()` when the CQE arrives; it is
    /// no longer the on-ring `user_data` (that is a slab key owned by the
    /// op layer).
    ///
    #[inline(always)]
    pub fn build_user_data(tag: u16, op: u32, tgt_data: u32, is_target_io: bool) -> u64 {
        assert!((tgt_data >> 16) == 0);

        let op = op & 0xff;
        // Widen BEFORE shifting: `tgt_data << 24` in u32 silently
        // discards bits 8..16, which the assert above explicitly admits.
        tag as u64
            | ((op as u64) << 16)
            | ((tgt_data as u64) << 24)
            | if is_target_io {
                UblkUringData::Target as u64
            } else {
                0
            }
    }

    /// Extract tag from userdata
    #[inline(always)]
    pub fn user_data_to_tag(user_data: u64) -> u16 {
        (user_data & 0xffff) as u16
    }

    /// Extract operation code from userdata
    #[inline(always)]
    pub fn user_data_to_op(user_data: u64) -> u32 {
        ((user_data >> 16) & 0xff) as u32
    }

    /// Check if this userdata is from target IO
    #[inline(always)]
    fn is_target_io(user_data: u64) -> bool {
        (user_data & UblkUringData::Target as u64) != 0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
/// Target-side device description: geometry, ring sizing, the fds the
/// queue ring registers, and the ublk parameters. A target fills this
/// in from its `tgt_init` closure; it is serialized into the device's
/// JSON for recovery.
///
/// Non-exhaustive: targets assign the fields they need on `dev.tgt`
/// rather than constructing the struct, so fields can be added.
#[non_exhaustive]
pub struct UblkTgt {
    /// target type
    pub tgt_type: String,

    /// target device size, will be the actual size of /dev/ublkbN
    pub dev_size: u64,

    /// target specific io_ring flags, default is 0
    pub ring_flags: u64,

    /// uring SQ depth, default is queue depth
    pub sq_depth: u16,

    /// uring CQ depth, default is queue depth
    pub cq_depth: u16,

    /// extra io slots, usually for meta data handling or eventfd,
    /// default is 0
    pub extra_ios: u16,

    //const struct ublk_tgt_ops *ops;
    /// Files every queue ring registers as fixed files, by index: see
    /// [`Self::add_fd`] and [`Self::fds`]. Private, like `nr_fds`,
    /// because the queue registers `fds[..nr_fds]`.
    fds: [i32; 32],
    /// Number of valid entries in `fds`.
    nr_fds: i32,

    /// Device parameters, sent to the driver with SET_PARAMS before
    /// START_DEV.
    pub params: sys::ublk_params,
}

impl UblkTgt {
    /// Add `fd` to the files every queue ring registers as fixed
    /// files, and return its index for
    /// [`ops::TgtFd::Fixed`](crate::ops::TgtFd).
    ///
    /// Call it from the target's init closure, on `dev.tgt`. Index 0
    /// is the ublk char device, so the target's first file gets
    /// index 1. The queues register the fd when they are created, so
    /// it must stay open while the device's queues run.
    ///
    /// The fixed-file table is filled only through this method, so a
    /// target cannot leave it with a count the queues would mis-slice:
    ///
    /// ```compile_fail,E0616
    /// fn corrupt(tgt: &mut libublk::io::UblkTgt) {
    ///     tgt.nr_fds = -1;
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`UblkError::InvalidVal`] for a negative `fd`, or when the table
    /// already holds 32 files.
    pub fn add_fd(&mut self, fd: RawFd) -> Result<u16, UblkError> {
        let idx = self.fds().len();
        if fd < 0 || idx >= self.fds.len() {
            return Err(UblkError::InvalidVal);
        }
        self.fds[idx] = fd;
        self.nr_fds = idx as i32 + 1;
        Ok(idx as u16)
    }

    /// The files the queue rings register, by fixed-file index; index
    /// 0 is the ublk char device.
    ///
    /// A count read from a JSON file that is out of range gives the
    /// valid part of the table, not a panic.
    pub fn fds(&self) -> &[RawFd] {
        let nr = usize::try_from(self.nr_fds).map_or(0, |nr| nr.min(self.fds.len()));
        &self.fds[..nr]
    }
}

/// Buffer registration state for queue synchronization
#[derive(Debug, Clone)]
pub(crate) struct BufferRegState {
    /// Number of queues that have completed buffer registration
    pub registered_queues: usize,
    /// Whether any queue has failed mlock
    pub mlock_failed: bool,
    /// Whether any queue failed before buffer registration completed
    pub queue_setup_failed: bool,
    /// Tasks waiting in [`UblkDev::wait_for_buffer_registration_async`];
    /// woken, like the condvar's waiters, on every state change.
    pub waiters: Vec<std::task::Waker>,
}

impl BufferRegState {
    /// How a wait for `nr` registrations ends in this state, `None`
    /// while it has to go on. A failure ends it at once.
    fn outcome(&self, nr: usize) -> Option<Result<(), UblkError>> {
        if self.queue_setup_failed {
            return Some(Err(UblkError::OtherError(-libc::EIO)));
        }
        if self.mlock_failed {
            return Some(Err(UblkError::OtherError(-libc::EPERM)));
        }
        (self.registered_queues >= nr).then_some(Ok(()))
    }
}

/// For supporting ublk device IO path, and one thin layer of device
/// abstract in handling IO level. Ublk device supports multiple queue(MQ),
/// and each queue has its IO depth.
///
/// The `tgt` field provides target code for customizing ublk device, such
/// as defining target specific parameters, exporting its own json output,
/// and so on.
pub struct UblkDev {
    /// Device info as the kernel reports it, see [`Self::dev_info`].
    pub(crate) dev_info: sys::ublksrv_ctrl_dev_info,

    /// The [`UblkFlags`] (`UBLK_DEV_F_*`) this device was built with.
    pub(crate) flags: UblkFlags,

    //fds[0] points to /dev/ublkcN
    // `None` once [`Self::abandon_cdev`] closed it.
    cdev_file: Mutex<Option<fs::File>>,

    /// Target-side description filled in by the target's init closure.
    pub tgt: UblkTgt,
    tgt_json: Option<serde_json::Value>,

    /// Synchronization for buffer registration completion
    pub(crate) buf_reg_sync: Arc<(Mutex<BufferRegState>, Condvar)>,
    /// How many io threads serve each queue (`UBLK_F_PER_IO_DAEMON`
    /// tag partitioning); `1` is the classic one-thread-per-queue model.
    io_threads_per_queue: u16,
    /// The errno of the ring failure that made a queue thread leak its
    /// io tasks, 0 if none did. See [`Self::note_tasks_leaked`].
    leaked_ring_errno: std::sync::atomic::AtomicI32,
    /// The errno of the first queue thread whose ring failed for good,
    /// 0 if none did. Shared with every queue's state, which is what
    /// the failing thread can reach. See [`Self::ring_failure`].
    ring_errno: Arc<std::sync::atomic::AtomicI32>,
    /// Which (queue, partition) slots currently have a live `UblkQueue`,
    /// `nr_hw_queues * io_threads_per_queue` entries. Guards against two
    /// threads serving the same partition — the driver would reject the
    /// second FETCH of every tag, but the partition nobody else serves
    /// would keep the device from ever starting.
    partition_claims: Mutex<Vec<bool>>,
}

unsafe impl Send for UblkDev {}
unsafe impl Sync for UblkDev {}

impl UblkDev {
    /// Helper function to create UblkDev with common device information
    ///
    /// # Arguments:
    ///
    /// * `tgt_name`: target type name
    /// * `dev_info`: device information
    /// * `cdev_path`: character device path
    /// * `dev_flags`: device flags
    /// * `io_threads_per_queue`: io threads serving each queue, see
    ///   `UblkCtrlBuilder::io_threads_per_queue`
    /// * `ops`: target operation functions
    ///
    /// This helper extracts the common device creation logic that can be
    /// reused by both sync and async constructors.
    fn new_with_info<F>(
        tgt_name: String,
        dev_info: sys::ublksrv_ctrl_dev_info,
        cdev_path: String,
        dev_flags: UblkFlags,
        io_threads_per_queue: u16,
        ops: F,
    ) -> Result<UblkDev, UblkError>
    where
        F: FnOnce(&mut UblkDev) -> Result<(), UblkError>,
    {
        let mut tgt = UblkTgt {
            tgt_type: tgt_name,
            sq_depth: dev_info.queue_depth,
            cq_depth: dev_info.queue_depth,
            fds: [0_i32; 32],
            ring_flags: 0,
            ..Default::default()
        };
        let mut cnt = 0;

        // ublk char device setup(udev event handling, ...) may not be done
        // successfully, so wait a while. And the timeout is set as 3sec now.
        let cdev_file = loop {
            let f_result = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&cdev_path);

            if let Ok(f) = f_result {
                break f;
            }

            cnt += 1;
            std::thread::sleep(std::time::Duration::from_millis(10));
            if cnt >= 300 {
                return Err(UblkError::OtherError(-libc::EACCES));
            }
        };

        tgt.add_fd(cdev_file.as_raw_fd())?;

        let mut dev = UblkDev {
            dev_info,
            cdev_file: Mutex::new(Some(cdev_file)),
            tgt,
            flags: dev_flags,
            tgt_json: None,
            buf_reg_sync: Arc::new((
                Mutex::new(BufferRegState {
                    registered_queues: 0,
                    mlock_failed: false,
                    queue_setup_failed: false,
                    waiters: Vec::new(),
                }),
                Condvar::new(),
            )),
            io_threads_per_queue: io_threads_per_queue.max(1),
            leaked_ring_errno: std::sync::atomic::AtomicI32::new(0),
            ring_errno: Arc::new(std::sync::atomic::AtomicI32::new(0)),
            partition_claims: Mutex::new(vec![
                false;
                dev_info.nr_hw_queues as usize
                    * io_threads_per_queue.max(1) as usize
            ]),
        };

        ops(&mut dev)?;
        log::info!("dev {} initialized", dev.dev_info.dev_id);

        Ok(dev)
    }

    /// New one ublk device
    ///
    /// # Arguments:
    ///
    /// * `tgt_name`: target type name, such as "loop", "null", ...
    /// * `ops`: target initialization closure, called with the new
    ///   device to set its size and parameters
    /// * `ctrl`: control device reference
    ///
    /// ublk device is the abstraction of a target, and prepares for
    /// setting up the target.
    pub fn new<F>(tgt_name: String, ops: F, ctrl: &UblkCtrl) -> Result<UblkDev, UblkError>
    where
        F: FnOnce(&mut UblkDev) -> Result<(), UblkError>,
    {
        Self::new_with_info(
            tgt_name,
            ctrl.dev_info(),
            ctrl.get_cdev_path(),
            ctrl.get_dev_flags(),
            ctrl.io_threads_per_queue(),
            ops,
        )
    }

    /// Create new ublk device asynchronously
    ///
    /// # Arguments:
    ///
    /// * `tgt_name`: target type name, such as 'loop', 'null', ...
    /// * `ops`: target operation functions
    /// * `ctrl`: async control device reference
    ///
    /// This is the async version of `new()`. It creates a ublk device
    /// using an async control device reference. The implementation
    /// reuses the existing sync code since device creation is mostly
    /// synchronous operations.
    pub fn new_async<F>(
        tgt_name: String,
        ops: F,
        ctrl: &super::ctrl_async::UblkCtrlAsync,
    ) -> Result<UblkDev, UblkError>
    where
        F: FnOnce(&mut UblkDev) -> Result<(), UblkError>,
    {
        Self::new_with_info(
            tgt_name,
            ctrl.dev_info(),
            ctrl.get_cdev_path(),
            ctrl.get_dev_flags(),
            ctrl.io_threads_per_queue(),
            ops,
        )
    }

    /// How many io threads serve each queue. With `n > 1` the queue's
    /// tags are split into `n` partitions — interleaved (thread `k` owns
    /// tags `k, k + n, k + 2n, ...`), or contiguous blocks under
    /// `UBLK_DEV_F_SEQ_TAG_PARTITION` — each FETCHed and served by its own
    /// thread (`UBLK_F_PER_IO_DAEMON`), so one hw queue's load — e.g. a
    /// single submitter whose queue depth fits in the ublk queue — is
    /// spread over `n` CPUs of the queue's affinity mask instead of
    /// saturating one.
    #[inline]
    pub fn io_threads_per_queue(&self) -> u16 {
        self.io_threads_per_queue
    }

    /// The device info as the driver reported it when the device was
    /// opened: id, queue count and depth, the largest IO
    /// (`max_io_buf_bytes`), the `UBLK_F_*` feature flags.
    ///
    /// Read-only. The driver keeps its own copy, and the library sizes
    /// the io buffers and picks the buffer mode from this one, so a
    /// target that could change it would get buffers smaller than the
    /// requests the driver copies into them:
    ///
    /// ```compile_fail,E0616
    /// fn shrink(dev: &mut libublk::io::UblkDev) {
    ///     dev.dev_info.max_io_buf_bytes = 512;
    /// }
    /// ```
    ///
    /// In the init closure, copy what you need before borrowing
    /// `dev.tgt` mutably: `let info = *dev.dev_info();`.
    #[inline]
    pub fn dev_info(&self) -> &sys::ublksrv_ctrl_dev_info {
        &self.dev_info
    }

    /// The [`UblkFlags`] (`UBLK_DEV_F_*`) this device was built with.
    #[inline]
    pub fn flags(&self) -> UblkFlags {
        self.flags
    }

    /// Mark partition `idx` of queue `q_id` as served by the caller.
    /// `-EBUSY` if a live `UblkQueue` already serves it.
    fn claim_partition(self: &Arc<Self>, q_id: u16, idx: u16) -> Result<PartitionClaim, UblkError> {
        let slot = q_id as usize * self.io_threads_per_queue as usize + idx as usize;
        let mut claims = self.partition_claims.lock().unwrap();
        match claims.get_mut(slot) {
            Some(taken) if !*taken => {
                *taken = true;
                Ok(PartitionClaim {
                    dev: Arc::clone(self),
                    slot,
                })
            }
            Some(_) => {
                log::error!(
                    "dev {} queue {}: io thread partition {} is already served",
                    self.dev_info.dev_id,
                    q_id,
                    idx
                );
                Err(UblkError::OtherError(-libc::EBUSY))
            }
            None => Err(UblkError::OtherError(-libc::EINVAL)),
        }
    }

    //private method for drop
    fn deinit_cdev(&mut self) {
        let id = self.dev_info.dev_id;

        log::info!("dev {} deinitialized", id);
    }

    /// Allocate IoBufs for one queue
    pub fn alloc_queue_io_bufs(&self) -> Vec<IoBuf<u8>> {
        let depth = self.dev_info.queue_depth;
        let bytes = self.dev_info.max_io_buf_bytes as usize;
        let mut bvec = Vec::with_capacity(depth as usize);

        for _ in 0..depth {
            bvec.push(IoBuf::<u8>::new(bytes));
        }

        bvec
    }

    /// Set basic parameters for a `dev_size`-byte device with 512-byte
    /// logical blocks, as a starting point for a target's own settings.
    pub fn set_default_params(&mut self, dev_size: u64) {
        let info = self.dev_info;

        self.tgt.dev_size = dev_size;
        self.tgt.params = super::sys::ublk_params {
            types: super::sys::UBLK_PARAM_TYPE_BASIC,
            basic: super::sys::ublk_param_basic {
                attrs: super::sys::UBLK_ATTR_VOLATILE_CACHE,
                logical_bs_shift: 9,
                physical_bs_shift: 12,
                io_opt_shift: 12,
                io_min_shift: 12,
                max_sectors: info.max_io_buf_bytes >> 9,
                dev_sectors: dev_size >> 9,
                ..Default::default()
            },
            ..Default::default()
        };
    }

    // Store target specific json data, json["target_data"]
    /// Attach target-private JSON, stored with the device and returned
    /// on recovery.
    pub fn set_target_json(&mut self, val: serde_json::Value) {
        self.tgt_json = Some(val);
    }

    // Retrieve target specific json data
    /// The target-private JSON set by [`Self::set_target_json`].
    pub fn get_target_json(&self) -> Option<&serde_json::Value> {
        match self.tgt_json.as_ref() {
            None => None,
            Some(val) => Some(val),
        }
    }

    /// How many registrations a device start waits for: every io thread
    /// of every queue reports once, so `nr_hw_queues *
    /// io_threads_per_queue`. `None` in the modes that register no
    /// buffer up front (`UBLK_F_AUTO_BUF_REG`, `UBLK_F_USER_COPY`).
    fn buffer_registrations_needed(&self, nr_hw_queues: usize) -> Option<usize> {
        let no_bufs = (crate::sys::UBLK_F_AUTO_BUF_REG | crate::sys::UBLK_F_USER_COPY) as u64;
        if self.dev_info.flags & no_bufs != 0 {
            return None;
        }
        Some(nr_hw_queues * self.io_threads_per_queue as usize)
    }

    /// Wait for all queues to complete buffer registration
    ///
    /// Every io thread of every queue reports once, so the expected
    /// count is `nr_hw_queues * io_threads_per_queue`. Blocks the
    /// calling thread, so it is for the sync start path, whose queues run
    /// on other threads; the async start paths use
    /// [`Self::wait_for_buffer_registration_async`].
    pub(crate) fn wait_for_buffer_registration(
        &self,
        nr_hw_queues: usize,
    ) -> Result<(), UblkError> {
        let Some(nr) = self.buffer_registrations_needed(nr_hw_queues) else {
            return Ok(());
        };

        let (lock, cvar) = &*self.buf_reg_sync;
        let mut state = lock.lock().unwrap();
        loop {
            if let Some(res) = state.outcome(nr) {
                return res;
            }
            state = cvar.wait(state).unwrap();
        }
    }

    /// The `.await` form of [`Self::wait_for_buffer_registration`], for
    /// the async start paths. Their queues may be served by io tasks of
    /// the very thread that starts the device, and those can register
    /// their buffers only while that thread keeps running them: a
    /// blocking wait there never returns.
    pub(crate) async fn wait_for_buffer_registration_async(
        &self,
        nr_hw_queues: usize,
    ) -> Result<(), UblkError> {
        let Some(nr) = self.buffer_registrations_needed(nr_hw_queues) else {
            return Ok(());
        };

        std::future::poll_fn(|cx| {
            let mut state = self.buf_reg_sync.0.lock().unwrap();
            match state.outcome(nr) {
                Some(res) => std::task::Poll::Ready(res),
                None => {
                    if !state.waiters.iter().any(|w| w.will_wake(cx.waker())) {
                        state.waiters.push(cx.waker().clone());
                    }
                    std::task::Poll::Pending
                }
            }
        })
        .await
    }

    /// Wake every waiter of the registration state, blocking and async,
    /// after a change to it. The async waiters are woken once the lock
    /// is dropped.
    fn wake_buffer_registration_waiters(
        mut state: std::sync::MutexGuard<'_, BufferRegState>,
        cvar: &Condvar,
    ) {
        cvar.notify_all();
        let waiters = std::mem::take(&mut state.waiters);
        drop(state);
        for waker in waiters {
            waker.wake();
        }
    }

    /// Notify that a queue has completed buffer registration
    pub(crate) fn notify_buffer_registration_complete(&self, mlock_failed: bool) {
        let (lock, cvar) = &*self.buf_reg_sync;
        let mut state = lock.lock().unwrap();
        state.registered_queues += 1;
        if mlock_failed {
            state.mlock_failed = true;
        }
        Self::wake_buffer_registration_waiters(state, cvar);
    }

    /// The (positive) errno of the first queue thread of this device
    /// whose ring failed for good (see
    /// `reactor::ParkOutcome::RingFailed`), `None` if none did. The
    /// device cannot be served any more once this is set.
    pub(crate) fn ring_failure(&self) -> Option<i32> {
        match self.ring_errno.load(std::sync::atomic::Ordering::Acquire) {
            0 => None,
            errno => Some(errno),
        }
    }

    /// The cell behind [`Self::ring_failure`], for a waiter that cannot
    /// borrow the device.
    pub(crate) fn ring_failure_cell(&self) -> Arc<std::sync::atomic::AtomicI32> {
        self.ring_errno.clone()
    }

    /// A queue thread gave up on its io tasks because its ring died,
    /// and leaked them (see `UblkExecutor::run_io_tasks`). The leaked
    /// tasks keep this `UblkDev` alive for good, so its drop will never
    /// close the char device; record that, and the ring's (positive)
    /// errno, for [`Self::abandon_cdev`]. The first failure wins.
    pub(crate) fn note_tasks_leaked(&self, errno: i32) {
        use std::sync::atomic::Ordering;
        let _ =
            self.leaked_ring_errno
                .compare_exchange(0, errno, Ordering::AcqRel, Ordering::Acquire);
    }

    /// Close the char device now if leaked io tasks would keep it open
    /// (see [`Self::note_tasks_leaked`]): the driver frees a stopped
    /// device, and lets DEL_DEV return, only once the last reference to
    /// its char device is gone. For `run_target`, once every queue
    /// thread has ended and nothing uses the fd any more.
    ///
    /// Returns the errno of the ring failure, `None` if no queue thread
    /// had one.
    pub(crate) fn abandon_cdev(&self) -> Option<i32> {
        let errno = self
            .leaked_ring_errno
            .load(std::sync::atomic::Ordering::Acquire);
        if errno == 0 {
            return None;
        }
        self.cdev_file.lock().unwrap().take();
        Some(errno)
    }

    /// Notify that a queue failed before completing buffer registration.
    pub(crate) fn notify_queue_setup_failed(&self) {
        let (lock, cvar) = &*self.buf_reg_sync;
        let mut state = lock.lock().unwrap();
        state.registered_queues += 1;
        state.queue_setup_failed = true;
        Self::wake_buffer_registration_waiters(state, cvar);
    }

    /// Return how many io slots, which is usually same with executor's
    /// nr_tasks.
    #[inline]
    pub fn get_nr_ios(&self) -> u16 {
        self.dev_info.queue_depth + self.tgt.extra_ios
    }
}

impl std::fmt::Debug for UblkDev {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UblkDev")
            .field("dev_id", &self.dev_info.dev_id)
            .field("nr_hw_queues", &self.dev_info.nr_hw_queues)
            .field("queue_depth", &self.dev_info.queue_depth)
            .field("io_threads_per_queue", &self.io_threads_per_queue)
            .finish_non_exhaustive()
    }
}

impl Drop for UblkDev {
    fn drop(&mut self) {
        self.deinit_cdev();
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct UblkQueueState {
    cmd_inflight: u32,
    state: u32,
    /// The queue's device, for [`queue_ring_failed`].
    dev_id: u32,
    /// The device has `UBLK_F_USER_RECOVERY`.
    recoverable: bool,
    /// The device's [`UblkDev::ring_failure`] cell.
    dev_ring_errno: Arc<std::sync::atomic::AtomicI32>,
}

impl UblkQueueState {
    const UBLK_QUEUE_STOPPING: u32 = 1_u32 << 0;
    const UBLK_QUEUE_IDLE: u32 = 1_u32 << 1;
    const UBLK_QUEUE_MLOCK_FAIL: u32 = 1_u32 << 2;

    #[inline(always)]
    fn queue_is_quiesced(&self) -> bool {
        self.cmd_inflight == 0
    }

    #[inline(always)]
    fn queue_is_done(&self) -> bool {
        self.is_stopping() && self.queue_is_quiesced()
    }

    #[inline(always)]
    fn get_nr_cmd_inflight(&self) -> u32 {
        self.cmd_inflight
    }

    #[inline(always)]
    pub(crate) fn is_stopping(&self) -> bool {
        (self.state & Self::UBLK_QUEUE_STOPPING) != 0
    }

    #[inline(always)]
    pub(crate) fn is_idle(&self) -> bool {
        (self.state & Self::UBLK_QUEUE_IDLE) != 0
    }

    #[inline(always)]
    fn is_mlock_failed(&self) -> bool {
        (self.state & Self::UBLK_QUEUE_MLOCK_FAIL) != 0
    }

    #[inline(always)]
    fn inc_cmd_inflight(&mut self) {
        self.cmd_inflight += 1;
    }

    #[inline(always)]
    fn sub_cmd_inflight(&mut self, val: u32) {
        // Saturate rather than underflow: a stale io command from a
        // previously dropped queue on this thread (its orphaned entry
        // outlives the queue in the op slab) can complete after a new
        // queue registered its state, and its CQE is then accounted
        // here. Wrapping would make queue_is_quiesced() permanently
        // false — clean shutdown impossible — where saturating at the
        // true floor is at worst transiently optimistic.
        if val > self.cmd_inflight {
            log::warn!(
                "io-cmd completions ({}) exceed inflight count ({}): \
                 stale command from a previous queue on this thread",
                val,
                self.cmd_inflight
            );
            self.cmd_inflight = 0;
        } else {
            self.cmd_inflight -= val;
        }
    }

    fn mark_stopping(&mut self) {
        self.state |= Self::UBLK_QUEUE_STOPPING;
    }

    /// Account `cnt` completed io commands; `aborted` marks the queue as
    /// stopping. The single accounting sink shared by the sync event loop
    /// and the runtime park hook.
    pub(crate) fn account_io_cmds(&mut self, cnt: u32, aborted: bool) {
        self.sub_cmd_inflight(cnt);
        if aborted {
            self.mark_stopping();
        }
    }

    fn set_idle(&mut self, val: bool) {
        if val {
            self.state |= Self::UBLK_QUEUE_IDLE;
        } else {
            self.state &= !Self::UBLK_QUEUE_IDLE;
        }
    }

    fn mark_mlock_failed(&mut self) {
        self.state |= Self::UBLK_QUEUE_MLOCK_FAIL;
    }
}

/// A `UblkQueue`'s hold on its (queue, partition) slot in
/// `UblkDev::partition_claims`; released when the queue is dropped.
pub(crate) struct PartitionClaim {
    dev: Arc<UblkDev>,
    slot: usize,
}

impl Drop for PartitionClaim {
    fn drop(&mut self) {
        if let Some(taken) = self.dev.partition_claims.lock().unwrap().get_mut(self.slot) {
            *taken = false;
        }
    }
}

/// UBLK queue abstraction
///
/// UblkQueue is the core part of the whole stack, which communicates with
/// ublk driver via `io_uring cmd`. When any io command representing one
/// block IO request originating from /dev/ublkbN comes, one uring_cmd CQE
/// is received in ublk userspace side. Basically the whole stack is driven
/// by io_uring CQE(uring_cmd or plain io_uring IO submitted from target
/// code). Here target means the specific ublk device implementation, such
/// as ublk-loop, ublk-zoned, ublk-nbd, ublk-qcow2, ...
///
/// So far, each queue is handled by one its own io_uring.
///
pub struct UblkQueue {
    flags: UblkFlags,
    q_id: u16,
    q_depth: u16,
    /// First tag served by this queue instance's thread; it then owns
    /// every `tag_step`-th tag after it up to `tag_end`.
    tag_start: u16,
    /// One past the last tag served by this thread.
    tag_end: u16,
    /// Distance between two tags of this thread: the number of io
    /// threads serving the queue, or 1 when one thread serves it all or
    /// the partition is sequential (`UBLK_DEV_F_SEQ_TAG_PARTITION`).
    tag_step: u16,
    /// Number of tags served by this queue instance's thread; equals
    /// `q_depth` unless the queue is split across several io threads.
    nr_tags: u16,
    /// Hold on this thread's partition slot, released on drop.
    _partition_claim: PartitionClaim,
    io_cmd_buf: u64,
    /// Where this queue's slice of the ring's fixed-file table starts: the
    /// index of its ublk char device. 0 unless the thread's ring is shared.
    file_base: u16,
    /// Where this queue's slice of the ring's buffer table starts. 0
    /// unless the thread's ring is shared.
    buf_base: u16,
    /// The queue lives on a shared ring, see [`ublk_init_shared_task_ring`].
    shared: bool,
    //ops: Box<dyn UblkQueueImpl>,
    dev: Arc<UblkDev>,
    /// Cached device flags from dev.dev_info.flags for performance optimization
    dev_flags: u64,
    bufs: RefCell<Vec<*mut u8>>,
    /// Per tag, the length of the range at `bufs[tag]` that the prep
    /// command locked under `UBLK_DEV_F_MLOCK_IO_BUFFER` and the queue
    /// has to unlock; 0 when the queue holds no lock for the tag.
    buf_locked_len: RefCell<Vec<usize>>,
    pub(crate) state: Rc<RefCell<UblkQueueState>>,
    /// Semaphore to coordinate buffer registrations
    /// Initialized with queue depth permits, each submit_io_prep_cmd acquires a permit
    buf_reg_semaphore: Semaphore,
    /// Counter tracking number of registered buffers for optimization
    buf_reg_counter: RefCell<u16>,
}

impl std::fmt::Debug for UblkQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UblkQueue")
            .field("dev_id", &self.dev.dev_info.dev_id)
            .field("q_id", &self.q_id)
            .field("q_depth", &self.q_depth)
            .field("tag_start", &self.tag_start)
            .field("tag_step", &self.tag_step)
            .field("nr_tags", &self.nr_tags)
            .finish_non_exhaustive()
    }
}

impl AsRawFd for UblkQueue {
    fn as_raw_fd(&self) -> RawFd {
        with_queue_ring_internal!(|ring: &IoUring<squeue::Entry>| ring.as_raw_fd())
    }
}

impl UblkQueue {
    /// Unmap the io command buffer of a queue that is about to be
    /// leaked with its io tasks (a dead ring, see
    /// `UblkExecutor::run_io_tasks`). The mapping is of the char
    /// device and would keep it referenced for the life of the
    /// process, so the driver could never free the device.
    ///
    /// # Safety
    ///
    /// The queue must never be used or dropped afterwards: every
    /// `get_iod` reference dangles, and `Drop` would unmap again.
    pub(crate) unsafe fn abandon_cmd_buf(&self) {
        let cmd_buf_sz = UblkQueue::cmd_buf_sz(u32::from(self.q_depth)) as usize;
        // SAFETY: the mapping was created with this address and size,
        // and by the caller's contract nothing reads it again.
        unsafe { libc::munmap(self.io_cmd_buf as *mut libc::c_void, cmd_buf_sz) };
    }
}

impl Drop for UblkQueue {
    fn drop(&mut self) {
        let dev = &self.dev;
        log::trace!("dev {} queue {} dropped", dev.dev_info.dev_id, self.q_id);

        if self.shared {
            SHARED_RING.with(|cell| {
                if let Some(shared) = cell.borrow_mut().as_mut() {
                    shared.states.retain(|s| !Rc::ptr_eq(s, &self.state));
                }
            });
            // The tables belong to the thread: give back this queue's
            // slice only.
            let nr_bufs = if self.support_auto_buf_zc() {
                self.q_depth
            } else {
                0
            };
            Self::release_shared_slots(
                self.file_base,
                dev.tgt.fds().len(),
                self.buf_base,
                nr_bufs,
                false,
            );
        } else {
            QUEUE_STATE.with(|cell| {
                let mut guard = cell.borrow_mut();
                if guard.as_ref().is_some_and(|s| Rc::ptr_eq(s, &self.state)) {
                    guard.take();
                }
            });

            if let Err(r) = with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| ring
                .submitter()
                .unregister_files())
            {
                log::error!("unregister fixed files failed {}", r);
            }

            // Unregister sparse buffer table if auto buffer registration was enabled
            if self.support_auto_buf_zc() {
                if let Err(r) =
                    with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| ring
                        .submitter()
                        .unregister_buffers())
                {
                    log::error!("unregister sparse buffers failed {}", r);
                }
            }
        }

        let depth = dev.dev_info.queue_depth as u32;
        let cmd_buf_sz = UblkQueue::cmd_buf_sz(depth) as usize;

        //unmap, otherwise our cdev won't be released
        unsafe {
            libc::munmap(self.io_cmd_buf as *mut libc::c_void, cmd_buf_sz);
        }
    }
}

#[inline(always)]
fn round_up(val: u32, rnd: u32) -> u32 {
    (val + rnd - 1) & !(rnd - 1)
}

impl UblkQueue {
    const UBLK_QUEUE_IDLE_SECS: u32 = 20;
    const UBLK_QUEUE_IOCTL_ENCODE: UblkFlags = UblkFlags::UBLK_DEV_F_INTERNAL_0;
    const UBLK_QUEUE_AUTO_BUF_REG: UblkFlags = UblkFlags::UBLK_DEV_F_INTERNAL_1;

    /// Register `fds` as the fixed-file table of this thread's ring and,
    /// with `nr_bufs`, a sparse buffer table of that size: what the one
    /// queue of an ordinary thread does.
    fn register_thread_tables(fds: &[RawFd], nr_bufs: u16) -> Result<(), UblkError> {
        with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| {
            ring.submitter()
                .register_files(fds)
                .map_err(UblkError::IOError)?;
            if nr_bufs != 0 {
                if let Err(e) = ring.submitter().register_buffers_sparse(u32::from(nr_bufs)) {
                    let _ = ring.submitter().unregister_files();
                    return Err(UblkError::IOError(e));
                }
            }
            Ok(())
        })
    }

    /// Take `fds.len()` fixed-file slots and `nr_bufs` buffer slots of
    /// this thread's shared ring, and register `fds` in the former.
    /// Returns where the two slices start.
    fn claim_shared_slots(fds: &[RawFd], nr_bufs: u16) -> Result<(u16, u16), UblkError> {
        SHARED_RING.with(|cell| {
            let mut guard = cell.borrow_mut();
            let shared = guard.as_mut().ok_or(UblkError::OtherError(-libc::EINVAL))?;
            let file_end = usize::from(shared.next_file) + fds.len();
            let buf_end = shared.next_buf + u32::from(nr_bufs);
            if file_end > usize::from(shared.cfg.nr_files) || buf_end > shared.cfg.nr_bufs {
                return Err(UblkError::OtherError(-libc::ENOSPC));
            }
            let (file_base, buf_base) = (shared.next_file, shared.next_buf);
            with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| {
                ring.submitter()
                    .register_files_update(u32::from(file_base), fds)
                    .map_err(UblkError::IOError)
            })?;
            shared.next_file = file_end as u16;
            shared.next_buf = buf_end;
            // Without buffer slots the base is never used; with them it
            // is below 65536, the cap of the whole table.
            Ok((file_base, if nr_bufs == 0 { 0 } else { buf_base as u16 }))
        })
    }

    /// Clear a slice taken by [`Self::claim_shared_slots`], so the ring
    /// no longer pins the files and the request buffers behind it. With
    /// `rollback` the slots are handed out again as well, which is only
    /// right for the queue that claimed last: the constructor unwinding
    /// its own claim.
    fn release_shared_slots(
        file_base: u16,
        nr_files: usize,
        buf_base: u16,
        nr_bufs: u16,
        rollback: bool,
    ) {
        with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| {
            if let Err(e) = ring
                .submitter()
                .register_files_update(u32::from(file_base), &vec![-1; nr_files])
            {
                log::error!("clear shared fixed files failed {}", e);
            }
            if nr_bufs != 0 {
                let empty = vec![
                    libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    };
                    usize::from(nr_bufs)
                ];
                // SAFETY: empty iovecs name no memory; they only clear
                // the slots.
                if let Err(e) = unsafe {
                    ring.submitter()
                        .register_buffers_update(u32::from(buf_base), &empty, None)
                } {
                    log::error!("clear shared buffers failed {}", e);
                }
            }
        });
        if rollback {
            SHARED_RING.with(|cell| {
                if let Some(shared) = cell.borrow_mut().as_mut() {
                    if usize::from(shared.next_file) == usize::from(file_base) + nr_files {
                        shared.next_file = file_base;
                        shared.next_buf -= u32::from(nr_bufs);
                    }
                }
            });
        }
    }

    /// The ring index of this queue's fixed file `idx`, for the typed
    /// ops and raw SQEs.
    ///
    /// `idx` counts as in [`UblkTgt::fds`]: 0 is the ublk char device,
    /// and a target's first file is 1. On an ordinary thread the result
    /// is `TgtFd::Fixed(idx)`. On a shared thread (see
    /// [`ublk_init_shared_task_ring`]) the queue's files sit behind
    /// those of the queues created before it, and a literal
    /// `TgtFd::Fixed(1)` would be another device's file.
    #[inline(always)]
    pub fn fixed_fd(&self, idx: u16) -> crate::ops::TgtFd {
        crate::ops::TgtFd::Fixed(self.file_base + idx)
    }

    /// The ring's buffer index for this queue's `tag`, for
    /// `UBLK_F_AUTO_BUF_REG` and the fixed-buffer ops.
    ///
    /// It is `tag` on an ordinary thread. On a shared thread (see
    /// [`ublk_init_shared_task_ring`]) the queue's buffer slots sit
    /// behind those of the queues created before it. Use the result in
    /// `ublk_auto_buf_reg::index` and wherever a fixed-buffer index is
    /// expected.
    #[inline(always)]
    pub fn buf_index(&self, tag: u16) -> u16 {
        self.buf_base + tag
    }

    #[inline(always)]
    fn cmd_buf_sz(depth: u32) -> u32 {
        let size = depth * core::mem::size_of::<sys::ublksrv_io_desc>() as u32;
        let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u32;

        round_up(size, page_sz)
    }

    #[inline(always)]
    /// Whether the device negotiated `UBLK_F_AUTO_BUF_REG` zero copy.
    pub fn support_auto_buf_zc(&self) -> bool {
        self.flags.intersects(Self::UBLK_QUEUE_AUTO_BUF_REG)
    }

    #[inline(always)]
    fn is_ioctl_encode(&self) -> bool {
        self.flags.intersects(Self::UBLK_QUEUE_IOCTL_ENCODE)
    }

    /// New one ublk queue
    ///
    /// # Arguments:
    ///
    /// * `q_id`: queue id, [0, nr_queues)
    /// * `dev`: ublk device reference
    ///
    ///ublk queue is handling IO from driver, so far we use dedicated
    ///io_uring for handling both IO command and IO
    pub fn new(q_id: u16, dev: &Arc<UblkDev>) -> Result<UblkQueue, UblkError> {
        Self::new_for_thread(q_id, dev, io_thread_idx())
    }

    /// Tags owned by io thread `idx` of `nr_threads` serving a queue of
    /// `depth` tags, as `(first, step, count)`: the tags are `first + i *
    /// step` for `i` in `0..count`. Both layouts are balanced to within
    /// one tag, and the `depth % n` threads with the extra tag are the
    /// lowest-indexed ones.
    ///
    /// The default (`sequential == false`) is the interleaved set
    /// `idx, idx + n, idx + 2n, ...`, on purpose. blk-mq's sbitmap
    /// allocates tags sequentially from a per-CPU hint, so when fewer
    /// tags are in flight than the queue holds (submitter QD < depth)
    /// the live tags form a contiguous window that rotates through the
    /// tag space; contiguous partitions then leave all but
    /// `QD / (depth / n)` threads idle at any instant (measured: 4
    /// threads on a 256-deep queue at QD 128 ran at ~50% each and did
    /// no better than 2 threads). Interleaving spreads every such window
    /// evenly over the threads, and it keeps each plug's requests
    /// balanced across them. Neighbouring tags' descriptors sharing a
    /// cache line across threads costs little as long as the threads
    /// stay in the queue's affinity mask (one L3 domain).
    ///
    /// `sequential == true` (`UBLK_DEV_F_SEQ_TAG_PARTITION`) gives thread
    /// `idx` one contiguous block instead, for workloads that keep the
    /// queue full or feed one hw queue from several submitters, where no
    /// rotating window exists and disjoint descriptor cache lines and one
    /// contiguous io-buffer range per thread are worth more.
    pub(crate) fn tag_partition(
        depth: u16,
        nr_threads: u16,
        idx: u16,
        sequential: bool,
    ) -> (u16, u16, u16) {
        // Widen for the arithmetic; every result is at most `depth`.
        let nr_threads = nr_threads.max(1);
        let (depth, n, idx) = (u32::from(depth), u32::from(nr_threads), u32::from(idx));
        if sequential {
            let (base, rem) = (depth / n, depth % n);
            let first = idx * base + idx.min(rem);
            let count = base + u32::from(idx < rem);
            (first as u16, 1, count as u16)
        } else {
            let count = if idx < depth {
                (depth - idx).div_ceil(n)
            } else {
                0
            };
            (idx as u16, nr_threads, count as u16)
        }
    }

    /// New one ublk queue served by io thread `thread_idx` of the
    /// `dev.io_threads_per_queue()` threads for queue `q_id`.
    ///
    /// [`Self::new`] is this with the index recorded by
    /// `UblkCtrl::run_target` for the calling thread; call this directly
    /// only when spawning the io threads yourself. Each instance owns the
    /// tag set from [`Self::tags`] (interleaved, or one contiguous block
    /// under `UBLK_DEV_F_SEQ_TAG_PARTITION`), submits FETCH for those
    /// tags only, and expects buffer registrations for those tags only.
    #[allow(clippy::uninit_vec)]
    pub fn new_for_thread(
        q_id: u16,
        dev: &Arc<UblkDev>,
        thread_idx: u16,
    ) -> Result<UblkQueue, UblkError> {
        let tgt = &dev.tgt;
        let sq_depth = tgt.sq_depth;
        let nr_threads = dev.io_threads_per_queue();
        if thread_idx >= nr_threads {
            return Err(UblkError::OtherError(-libc::EINVAL));
        }
        let (tag_start, tag_step, nr_tags) = Self::tag_partition(
            dev.dev_info.queue_depth,
            nr_threads,
            thread_idx,
            dev.flags
                .intersects(UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION),
        );
        if nr_tags == 0 {
            // More io threads than tags: this thread has nothing to serve.
            return Err(UblkError::OtherError(-libc::EINVAL));
        }
        // One past the last owned tag, so tags() and owns_tag() need not
        // know which layout produced (tag_start, tag_step, nr_tags).
        let tag_end =
            (u32::from(tag_start) + u32::from(nr_tags - 1) * u32::from(tag_step) + 1) as u16;
        debug_assert!(tag_end <= dev.dev_info.queue_depth);
        // Released on drop, so every early return below gives the slot back.
        let partition_claim = dev.claim_partition(q_id, thread_idx)?;
        let cq_depth = tgt.cq_depth;

        let depth = dev.dev_info.queue_depth;
        let auto_buf_reg = (dev.dev_info.flags & sys::UBLK_F_AUTO_BUF_REG as u64) != 0;
        let shared = is_shared_task_ring();
        if shared && (dev.dev_info.flags & sys::UBLK_F_BATCH_IO as u64) != 0 {
            // The batch transport has its own per-thread state and
            // addresses the char device as fixed file 0.
            return Err(UblkError::OtherError(-libc::EINVAL));
        }

        // Initialize the thread-local queue ring with default parameters
        // Users can call init_task_ring() before UblkQueue::new() to customize initialization
        if !shared {
            init_task_ring_default(sq_depth as u32, cq_depth as u32)?;
        }

        let cdev_fd = dev
            .cdev_file
            .lock()
            .unwrap()
            .as_ref()
            .map(|f| f.as_raw_fd())
            .ok_or(UblkError::OtherError(-libc::ENODEV))?;
        let cmd_buf_sz = UblkQueue::cmd_buf_sz(u32::from(depth)) as usize;
        let max_cmd_buf_sz = UblkQueue::cmd_buf_sz(sys::UBLK_MAX_QUEUE_DEPTH) as libc::off_t;

        // Register files and buffers with the thread-local ring: the
        // whole tables on an ordinary thread, this queue's slice of them
        // on a shared one.
        let nr_files = tgt.fds().len();
        let nr_bufs = if auto_buf_reg { depth } else { 0 };
        let (file_base, buf_base) = if shared {
            Self::claim_shared_slots(tgt.fds(), nr_bufs)?
        } else {
            Self::register_thread_tables(tgt.fds(), nr_bufs)?;
            (0, 0)
        };

        // From here on, any error must unwind the ring registrations:
        // the thread-local ring outlives this constructor, so leaving
        // them behind turns a transient failure into permanent EBUSY
        // from register_files on every retry (and pins the cdev fd
        // until the thread exits).
        let unwind_registrations = || {
            if shared {
                Self::release_shared_slots(file_base, nr_files, buf_base, nr_bufs, true);
            } else {
                with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| {
                    if auto_buf_reg {
                        let _ = ring.submitter().unregister_buffers();
                    }
                    let _ = ring.submitter().unregister_files();
                })
            }
        };

        let off =
            sys::UBLKSRV_CMD_BUF_OFFSET as libc::off_t + (q_id as libc::off_t) * max_cmd_buf_sz;
        let io_cmd_buf = unsafe {
            libc::mmap(
                std::ptr::null_mut::<libc::c_void>(),
                cmd_buf_sz,
                libc::PROT_READ,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                cdev_fd,
                off,
            )
        };
        if io_cmd_buf == libc::MAP_FAILED {
            let e = std::io::Error::last_os_error();
            unwind_registrations();
            return Err(UblkError::IOError(e));
        }

        let nr_ios = u32::from(depth) + u32::from(tgt.extra_ios);
        let mut bufs = Vec::<*mut u8>::with_capacity(nr_ios as usize);
        unsafe {
            bufs.set_len(nr_ios as usize);
        }

        for i in 0..nr_ios {
            bufs[i as usize] = std::ptr::null_mut();
        }

        assert!(!dev.flags.intersects(Self::UBLK_QUEUE_IOCTL_ENCODE));

        let q = UblkQueue {
            flags: dev.flags
                | if (dev.dev_info.flags & (sys::UBLK_F_CMD_IOCTL_ENCODE as u64)) != 0 {
                    Self::UBLK_QUEUE_IOCTL_ENCODE
                } else {
                    UblkFlags::empty()
                }
                | if (dev.dev_info.flags & (sys::UBLK_F_AUTO_BUF_REG as u64)) != 0 {
                    Self::UBLK_QUEUE_AUTO_BUF_REG
                } else {
                    UblkFlags::empty()
                },
            q_id,
            q_depth: depth,
            tag_start,
            tag_end,
            tag_step,
            nr_tags,
            _partition_claim: partition_claim,
            io_cmd_buf: io_cmd_buf as u64,
            file_base,
            buf_base,
            shared,
            dev: Arc::clone(dev),
            dev_flags: dev.dev_info.flags,
            state: Rc::new(RefCell::new(UblkQueueState {
                cmd_inflight: 0,
                state: 0,
                dev_id: dev.dev_info.dev_id,
                recoverable: dev.dev_info.flags & crate::sys::UBLK_F_USER_RECOVERY as u64 != 0,
                dev_ring_errno: dev.ring_failure_cell(),
            })),
            buf_locked_len: RefCell::new(vec![0; bufs.len()]),
            bufs: RefCell::new(bufs),
            buf_reg_semaphore: Semaphore::new(0),
            buf_reg_counter: RefCell::new(0),
        };

        if shared {
            SHARED_RING.with(|cell| {
                if let Some(shared) = cell.borrow_mut().as_mut() {
                    shared.states.push(Rc::clone(&q.state));
                }
            });
        } else {
            QUEUE_STATE.with(|cell| cell.borrow_mut().replace(Rc::clone(&q.state)));
        }

        log::info!(
            "dev {} queue {} started (io thread {}/{}: {} tags from {} step {})",
            dev.dev_info.dev_id,
            q_id,
            thread_idx,
            nr_threads,
            nr_tags,
            tag_start,
            tag_step
        );

        Ok(q)
    }

    /// Whether the queue has been marked idle: every fetch command is
    /// armed and waiting, and no target IO is outstanding.
    ///
    /// Only the legacy synchronous event loop sets this, after its
    /// 20-second wait expires with an empty submission queue. A queue
    /// driven by `UblkRuntime` (the `tokio` feature) or
    /// [`crate::reactor`] never marks itself idle, so this always
    /// returns `false` there.
    pub fn is_idle(&self) -> bool {
        self.state.borrow().is_idle()
    }

    // Return if queue is stopping
    fn mark_stopping(&self) {
        self.state.borrow_mut().mark_stopping()
    }
    // Return if queue is stopping
    /// Whether the queue is being torn down and takes no new io.
    pub fn is_stopping(&self) -> bool {
        self.state.borrow().is_stopping()
    }

    /// Return queue depth
    ///
    /// Queue depth decides the max count of inflight io command
    #[inline(always)]
    pub fn get_depth(&self) -> u16 {
        self.q_depth
    }

    /// Tags served by this queue instance's thread, ascending: the whole
    /// `0..depth` in the one-thread-per-queue model; when the queue is
    /// split across `n` io threads (`UblkCtrlBuilder::io_threads_per_queue`)
    /// every `n`-th tag starting at the thread's index, or one contiguous
    /// block of `depth / n` (or one more) tags under
    /// `UBLK_DEV_F_SEQ_TAG_PARTITION`. Io
    /// tasks and per-tag buffers belong to these tags only.
    #[inline(always)]
    pub fn tags(&self) -> impl Iterator<Item = u16> + Clone {
        (self.tag_start..self.tag_end).step_by(self.tag_step.max(1) as usize)
    }

    /// Whether `tag` is served by this queue instance's thread.
    #[inline(always)]
    pub fn owns_tag(&self, tag: u16) -> bool {
        tag < self.tag_end
            && tag >= self.tag_start
            && (tag - self.tag_start) % self.tag_step.max(1) == 0
    }

    /// Number of tags in [`Self::tags`].
    #[inline(always)]
    pub fn nr_tags(&self) -> u16 {
        self.nr_tags
    }

    /// Return queue id
    ///
    /// Queue id is aligned with blk-mq's queue_num
    #[inline(always)]
    pub fn get_qid(&self) -> u16 {
        self.q_id
    }

    /// Return the device this queue serves.
    #[inline(always)]
    pub fn dev(&self) -> &Arc<UblkDev> {
        &self.dev
    }

    /// Return IO command description info represented by `ublksrv_io_desc`
    ///
    /// # Arguments:
    ///
    /// * `tag`: io tag
    ///
    /// Returned `ublksrv_io_desc` data is readonly, and filled by ublk kernel
    /// driver
    ///
    #[inline(always)]
    pub fn get_iod(&self, tag: u16) -> &sys::ublksrv_io_desc {
        assert!(tag < self.q_depth);
        // A tag of another io thread's partition is in range but not
        // ours: only the driver would refuse it. Debug builds catch the
        // handler bug here; `owns_tag` costs a division on the hot path,
        // so release builds keep the range check alone.
        debug_assert!(
            self.owns_tag(tag),
            "tag {} is served by another io thread",
            tag
        );
        let iod = (self.io_cmd_buf + tag as u64 * 24) as *const sys::ublksrv_io_desc;
        unsafe { &*iod }
    }

    fn get_io_buf_addr(&self, tag: u16) -> *mut u8 {
        self.bufs.borrow()[tag as usize]
    }

    /// Validate buffer address consistency for UBLK_DEV_F_MLOCK_IO_BUFFER
    ///
    /// When UBLK_DEV_F_MLOCK_IO_BUFFER is enabled, this method validates that
    /// the buffer address in BufDesc::Slice matches the registered buffer address
    /// stored in UblkQueue::bufs[tag]. This ensures mlock'd buffers are used
    /// consistently and prevents potential memory safety issues.
    ///
    /// # Arguments
    ///
    /// * `tag` - The tag ID for the I/O command
    /// * `buf_desc` - Buffer descriptor to validate
    ///
    /// # Returns
    ///
    /// * `Ok(())` if validation passes or MLOCK is not enabled
    /// * `Err(UblkError::OtherError(-EINVAL))` if buffer addresses don't match
    #[inline(always)]
    fn validate_mlock_buffer_consistency(
        &self,
        tag: u16,
        buf_desc: &BufDesc,
    ) -> Result<(), UblkError> {
        if self.flags.intersects(UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER) {
            let addr = match buf_desc {
                BufDesc::Slice(slice) if !slice.is_empty() => slice.as_ptr(),
                _ => return Ok(()),
            };
            if !std::ptr::eq(addr, self.get_io_buf_addr(tag)) {
                return Err(UblkError::OtherError(-libc::EINVAL));
            }
        }
        Ok(())
    }

    pub(crate) fn mark_mlock_failed(&self) {
        self.state.borrow_mut().mark_mlock_failed();
    }
    pub(crate) fn is_mlock_failed(&self) -> bool {
        self.state.borrow().is_mlock_failed()
    }

    /// Register a slice as the tag's copy-mode buffer: lock the range
    /// when the device asks for that, then record its address. The
    /// queue owns the lock (the slice need not be an [`IoBuf`]) and
    /// drops it in [`Self::munlock_slice_buf`], which the prep and
    /// commit commands call when they fail.
    fn register_slice_buf(&self, tag: u16, slice: &[u8]) {
        if self.support_auto_buf_zc() {
            return;
        }

        if self.flags.intersects(UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER) {
            let addr = slice.as_ptr();
            let same = std::ptr::eq(addr, self.bufs.borrow()[tag as usize])
                && self.buf_locked_len.borrow()[tag as usize] == slice.len();
            if !same {
                self.munlock_slice_buf(tag);
                // SAFETY: mlock only reads the range's page tables; a
                // bad range fails with ENOMEM
                if unsafe { libc::mlock(addr as *const libc::c_void, slice.len()) } == 0 {
                    self.buf_locked_len.borrow_mut()[tag as usize] = slice.len();
                } else {
                    log::warn!("{}: fail to mlock buffer of tag {}", "register_io_buf", tag);
                    self.mark_mlock_failed();
                }
            }
        }

        self.register_buf_addr(tag, slice.as_ptr() as *mut u8);
    }

    /// Drop the lock [`Self::register_slice_buf`] took on the tag's
    /// buffer. Only called while the caller still holds the buffer (it
    /// is borrowed by the failing prep or commit command, or the caller
    /// asked through [`Self::unregister_io_buf`]): the queue outlives
    /// the io tasks that own the buffers, so unlocking from the queue's
    /// drop would hit freed addresses, which may be someone else's
    /// locked memory by then.
    #[cold]
    fn munlock_slice_buf(&self, tag: u16) {
        let len = std::mem::take(&mut self.buf_locked_len.borrow_mut()[tag as usize]);
        if len != 0 {
            let addr = self.bufs.borrow()[tag as usize];
            // SAFETY: munlock does not touch the memory
            unsafe { libc::munlock(addr as *const libc::c_void, len) };
        }
    }

    /// Register the tag's [`IoBuf`] for the sync loop: lock it when the
    /// device asks for that (the `IoBuf` owns that lock), then record
    /// its address.
    fn register_io_buf_internal(&self, tag: u16, buf: &IoBuf<u8>) {
        if self.support_auto_buf_zc() || buf.as_ptr().is_null() {
            return;
        }

        // Apply UBLK_DEV_F_MLOCK_IO_BUFFER if the flag is set
        if self.flags.intersects(UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER) && !buf.mlock() {
            log::warn!("{}: fail to mlock buffer of tag {}", "register_io_buf", tag);
            self.mark_mlock_failed();
        }

        self.register_buf_addr(tag, buf.as_mut_ptr());
    }

    /// Record `addr` as the tag's copy-mode buffer and count it toward
    /// the queue's registration handshake: once every tag this thread
    /// serves has an address, the io tasks waiting in
    /// [`Self::wait_for_all_buffer_registrations`] are released and the
    /// device is told this queue is ready. The memory behind `addr` is
    /// the caller's and must stay valid until the tag's io has ended.
    fn register_buf_addr(&self, tag: u16, addr: *mut u8) {
        if self.support_auto_buf_zc() || addr.is_null() {
            return;
        }

        // Only a tag's first address counts: a second prep for the tag
        // must not complete the handshake on behalf of another one.
        let prev = std::mem::replace(&mut self.bufs.borrow_mut()[tag as usize], addr);
        if !prev.is_null() {
            return;
        }

        // Increment the registration counter
        let mut counter = self.buf_reg_counter.borrow_mut();
        *counter += 1;

        // Only check if all buffers are registered when counter reaches
        // the number of tags this thread serves
        if *counter >= self.nr_tags {
            // Double-check that all buffers are actually registered
            let bufs = self.bufs.borrow();
            let all_registered = self.tags().all(|i| !bufs[i as usize].is_null());

            if all_registered {
                self.buf_reg_semaphore.add_permits(self.nr_tags as usize);
                if self.dev_flags & sys::UBLK_F_BATCH_IO as u64 == 0 {
                    // Notify device that this queue completed buffer registration
                    self.dev
                        .notify_buffer_registration_complete(self.is_mlock_failed());
                }
            }
        }
    }

    /// Wait for all buffer registrations to complete
    ///
    /// Each task acquires one permit, which is only available after all buffers are registered.
    async fn wait_for_all_buffer_registrations(&self) {
        if !self.support_auto_buf_zc() {
            // Simply acquire one permit - will block until all buffers are registered
            let _permit = self.buf_reg_semaphore.acquire().await;
            // Permit is automatically released when dropped
        }
    }

    /// Unblock the buffer-registration handshake after an io task died
    /// before registering its buffer: the per-queue counter can then
    /// never reach `q_depth`, so without this every sibling task parks
    /// in [`Self::wait_for_all_buffer_registrations`] forever and the
    /// queue thread never exits. Mark the queue stopping and hand out
    /// the permits a completed registration would have; woken siblings
    /// see the stopping state and bail with `QueueIsDown`.
    ///
    /// A no-op once registration completed (nobody is parked, and a
    /// task failing at runtime must not force-stop a live queue here)
    /// and in the modes that never wait.
    pub(crate) fn fail_buffer_registration(&self) {
        if self.support_auto_buf_zc() {
            return;
        }
        if *self.buf_reg_counter.borrow() >= self.nr_tags {
            return;
        }
        self.mark_stopping();
        self.buf_reg_semaphore.add_permits(self.nr_tags as usize);
    }

    /// Unregister the IO buffer of `tag` (registered by
    /// [`submit_io_prep_cmd`](Self::submit_io_prep_cmd)), so that its
    /// pages can be discarded while the queue is idle. The buffer must
    /// still be valid: a lock the prep command took on it under
    /// `UBLK_DEV_F_MLOCK_IO_BUFFER` is dropped here. No-op with
    /// `UBLK_F_AUTO_BUF_REG`.
    pub fn unregister_io_buf(&self, tag: u16) {
        if self.support_auto_buf_zc() {
            return;
        }

        self.munlock_slice_buf(tag);

        // Only decrement counter if buffer was actually registered
        if !self.bufs.borrow()[tag as usize].is_null() {
            self.bufs.borrow_mut()[tag as usize] = std::ptr::null_mut();
            let mut counter = self.buf_reg_counter.borrow_mut();
            *counter = counter.saturating_sub(1);
        }
    }

    /// unregister all io buffers
    pub(crate) fn unregister_io_bufs(&self) {
        if self.support_auto_buf_zc() {
            return;
        }
        for tag in self.tags() {
            self.unregister_io_buf(tag);
        }
        // Reset counter to 0 after unregistering all buffers
        *self.buf_reg_counter.borrow_mut() = 0;
    }

    /// Register the per-tag IO buffers with the queue.
    fn register_io_bufs(self, bufs: Option<&Vec<IoBuf<u8>>>) -> Self {
        if !self.support_auto_buf_zc() {
            if let Some(b) = bufs {
                for tag in self.tags() {
                    self.register_io_buf_internal(tag, &b[tag as usize]);
                }
            }
        }
        self
    }

    /// Build the UringCmd16 SQE of one ublk io command.
    #[inline(always)]
    fn build_io_cmd_sqe(
        &self,
        tag: u16,
        cmd_op: u32,
        buf_addr: u64,
        sqe_addr: Option<u64>,
        res: i32,
        user_data: u64,
    ) -> squeue::Entry {
        let io_cmd = sys::ublksrv_io_cmd {
            tag,
            addr: buf_addr,
            q_id: self.q_id,
            result: res,
        };

        let cmd_op = if !self.is_ioctl_encode() {
            cmd_op & 0xff
        } else {
            cmd_op
        };

        let mut sqe = crate::ops::uring_cmd16_sqe(self.fixed_fd(0), cmd_op, unsafe {
            core::mem::transmute::<sys::ublksrv_io_cmd, [u8; 16]>(io_cmd)
        })
        .user_data(user_data);
        if let Some(auto_buf_addr) = sqe_addr {
            assert!(self.support_auto_buf_zc());
            override_sqe!(&mut sqe, addr, auto_buf_addr);
        }
        sqe
    }

    /// Queue one sync-mode ublk io command: a slab entry carries `data`
    /// (the handler word) and the SQE's `user_data` is the entry's key.
    #[inline(always)]
    fn __queue_io_cmd(
        &self,
        tag: u16,
        cmd_op: u32,
        buf_addr: u64,
        sqe_addr: Option<u64>,
        data: u64,
        res: i32,
    ) -> Result<i32, UblkError> {
        {
            let state = self.state.borrow();
            if state.is_stopping() {
                return Ok(0);
            }

            log::trace!(
                "{}: (qid {} flags {:x} tag {} cmd_op {}) state {:?} buf_addr {:x}",
                "queue_io_cmd",
                self.q_id,
                self.flags,
                tag,
                cmd_op,
                state,
                buf_addr,
            );
        }
        if let Err(e) = crate::op::submit_sync(
            |key| self.build_io_cmd_sqe(tag, cmd_op, buf_addr, sqe_addr, res, key),
            data,
            true,
        ) {
            // The command is lost: this tag is never re-armed and
            // cmd_inflight never counts it, so the queue would silently
            // serve one io fewer for the rest of its life. Fail loudly.
            log::error!(
                "queue_io_cmd: qid {} tag {} cmd_op {} not queued: {}",
                self.q_id,
                tag,
                cmd_op,
                e,
            );
            return Err(e);
        }

        let mut state = self.state.borrow_mut();
        state.inc_cmd_inflight();

        Ok(1)
    }

    #[inline(always)]
    fn queue_io_cmd(
        &self,
        tag: u16,
        cmd_op: u32,
        buf_addr: u64,
        res: i32,
    ) -> Result<i32, UblkError> {
        let data = UblkIOCtx::build_user_data(tag, cmd_op, 0, false);
        self.__queue_io_cmd(tag, cmd_op, buf_addr, None, data, res)
    }

    #[inline(always)]
    fn commit_and_queue_io_cmd(
        &self,
        tag: u16,
        buf_addr: u64,
        io_cmd_result: i32,
    ) -> Result<(), UblkError> {
        self.queue_io_cmd(
            tag,
            sys::UBLK_U_IO_COMMIT_AND_FETCH_REQ,
            buf_addr,
            io_cmd_result,
        )?;
        Ok(())
    }

    /// Submit one ublk io command asynchronously: the op-slab analog of
    /// `__queue_io_cmd`. The returned future resolves to the command's
    /// CQE result (the next incoming io for FETCH/COMMIT_AND_FETCH).
    #[inline]
    fn submit_io_cmd_async(
        &self,
        tag: u16,
        cmd_op: u32,
        buf_addr: u64,
        sqe_addr: Option<u64>,
        result: i32,
    ) -> Result<RawOp, UblkError> {
        let mut state = self.state.borrow_mut();
        if state.is_stopping() {
            return Err(UblkError::QueueIsDown);
        }

        log::trace!(
            "submit_io_cmd_async: (qid {} flags {:x} tag {} cmd_op {}) buf_addr {:x}",
            self.q_id,
            self.flags,
            tag,
            cmd_op,
            buf_addr,
        );

        let op = Op::submit_io_cmd(
            |key| self.build_io_cmd_sqe(tag, cmd_op, buf_addr, sqe_addr, result, key),
            Resources::None,
        )?;
        // Nothing counts completions per queue on a shared thread (see
        // `SharedRing`), so nothing may count submissions either.
        if !self.shared {
            state.inc_cmd_inflight();
        }
        Ok(RawOp::new(op))
    }

    /// Submit io command using unified buffer descriptor
    ///
    /// # Arguments:
    ///
    /// * `tag`: io command tag
    /// * `cmd_op`: io command operation, typically UBLK_U_IO_COMMIT_AND_FETCH_REQ or UBLK_U_IO_FETCH_REQ
    /// * `buf_desc`: unified buffer descriptor supporting both copy and zero-copy operations
    /// * `result`: io command result
    ///
    /// # Returns:
    ///
    /// * `Ok(RawOp)` - Future that can be awaited for command completion
    /// * `Err(UblkError)` - Error if buffer descriptor is incompatible with device capabilities
    ///
    /// This unified method provides a single API for submitting IO commands with both
    /// buffer slice and auto buffer registration modes.
    ///
    /// # Buffer Descriptor Compatibility:
    ///
    /// * `BufDesc::Slice` - Compatible with traditional buffer management and `UBLK_F_USER_COPY`
    /// * `BufDesc::AutoReg` - Requires `UBLK_F_AUTO_BUF_REG` to be enabled
    ///
    /// The method validates buffer descriptor compatibility with device capabilities
    /// before dispatching to ensure type safety and prevent runtime errors.
    ///
    /// For usage examples, see the module-level documentation.
    #[inline]
    fn submit_io_cmd_unified(
        &self,
        tag: u16,
        cmd_op: u32,
        buf_desc: BufDesc,
        result: i32,
    ) -> Result<RawOp, UblkError> {
        // Validate buffer descriptor compatibility with device capabilities
        buf_desc.validate_compatibility(self.dev_flags)?;

        // Map the buffer descriptor onto the io command's addr field (or
        // the auto-buf-reg SQE addr override)
        let (buf_addr, sqe_addr) = match buf_desc {
            BufDesc::Slice(slice) => {
                // For slice operations, pass a null address if the slice is
                // empty (user_copy mode)
                let buf_addr = if slice.is_empty() {
                    0
                } else {
                    slice.as_ptr() as u64
                };
                (buf_addr, None)
            }
            BufDesc::AutoReg(buf_reg_data) => {
                // On a shared ring an index outside the queue's slice is
                // another device's buffer slot: the target passed a bare
                // tag where `buf_index(tag)` belongs.
                debug_assert!(
                    !self.shared
                        || (self.buf_base..self.buf_base + self.q_depth)
                            .contains(&buf_reg_data.index),
                    "auto buf reg index {} is not from UblkQueue::buf_index()",
                    buf_reg_data.index
                );
                (
                    0,
                    Some(bindings::ublk_auto_buf_reg_to_sqe_addr(&buf_reg_data)),
                )
            }
            // For zoned append, the LBA rides the buffer address field
            BufDesc::ZonedAppendLba(lba) => (lba, None),
        };

        self.submit_io_cmd_async(tag, cmd_op, buf_addr, sqe_addr, result)
    }

    /// Submit I/O preparation command (UBLK_U_IO_FETCH_REQ)
    ///
    /// This function submits a fetch request to get a new I/O command from the kernel.
    /// It should typically be called once outside of loops for better performance.
    ///
    /// The buffer descriptor says how this tag's data travels for the
    /// life of the queue, and a copy-mode buffer is registered here:
    ///
    /// - `BufDesc::Slice(buf)`, non-empty: copy mode. The slice is
    ///   the tag's buffer, an `IoBuf` (`BufDesc::Slice(buf.as_slice())`)
    ///   or memory the target allocated some other way. It is
    ///   registered for the tag (its range mlocked under
    ///   `UBLK_DEV_F_MLOCK_IO_BUFFER`, and unlocked when a prep or
    ///   commit command for the tag returns `Err`), and the command
    ///   waits until every tag of this thread's partition has
    ///   registered its buffer, so no FETCH is
    ///   armed before all buffers exist -- the ordering
    ///   `submit_fetch_commands_unified()` gives the sync loop. The
    ///   caller keeps the memory valid until a prep or commit command
    ///   for the tag has failed (`QueueIsDown` at teardown).
    /// - `BufDesc::Slice(&[])`: `UBLK_F_USER_COPY`, no buffer.
    /// - `BufDesc::AutoReg(..)`: `UBLK_F_AUTO_BUF_REG` zero copy.
    /// - `BufDesc::ZonedAppendLba(..)`: zoned devices (user copy).
    ///
    /// # Arguments
    ///
    /// * `tag` - The tag ID for the I/O command
    /// * `buf_desc` - Buffer descriptor for the I/O operation
    ///
    /// # Returns
    ///
    /// Returns a Result containing the command result when complete.
    /// Returns `Err(UblkError::OtherError(-EPERM))` when a buffer of
    /// this device could not be mlocked under `UBLK_DEV_F_MLOCK_IO_BUFFER`.
    /// If the queue is down (UBLK_IO_RES_ABORT), returns `UblkError::QueueIsDown`.
    ///
    /// # Cancellation
    ///
    /// Once this future has armed the io command (its first poll after
    /// the registration wait), the kernel holds the address of the
    /// `BufDesc::Slice` buffer until the command
    /// completes or the queue is torn down. Dropping the future mid-await does NOT recall the
    /// command — only a best-effort cancel is issued — so on a running
    /// device the buffer must stay alive until queue teardown, not
    /// merely until the drop. The canonical per-tag io task never drops
    /// these futures while the device is live.
    #[inline]
    pub async fn submit_io_prep_cmd(
        &self,
        tag: u16,
        buf_desc: BufDesc<'_>,
    ) -> Result<i32, UblkError> {
        debug_assert!(
            self.owns_tag(tag),
            "tag {} is served by another io thread",
            tag
        );
        let res = self.prep_cmd(tag, buf_desc).await;
        if res.is_err() {
            // The task is about to drop its buffer: release the lock
            // while the buffer is still borrowed.
            self.munlock_slice_buf(tag);
        }
        res
    }

    async fn prep_cmd(&self, tag: u16, buf_desc: BufDesc<'_>) -> Result<i32, UblkError> {
        // Register the copy-mode buffer (mlocked when the device asks
        // for that) and wait for the whole queue's
        // registrations BEFORE arming the FETCH command: once the SQE is
        // pushed the kernel holds the buffer address, and failing out of
        // this function with the command armed would let the buffer be
        // freed while the (never-started) device still references it.
        if let BufDesc::Slice(slice) = &buf_desc {
            if !slice.is_empty() {
                self.register_slice_buf(tag, slice);
                self.wait_for_all_buffer_registrations().await;
            }
        }

        // Check if mlock failed and fail immediately if so, but only for FETCH_REQ operations
        if self.is_mlock_failed() {
            self.mark_stopping();
            return Err(UblkError::OtherError(-libc::EPERM));
        }

        // A sibling task failed before registering its buffer
        // (fail_buffer_registration released the wait above): the queue
        // is going down before the device ever starts — do not arm the
        // FETCH command.
        if self.is_stopping() {
            return Err(UblkError::QueueIsDown);
        }

        // FETCH_REQ carries no result; -1 is what the sync loop sends.
        let f = self.submit_io_cmd_unified(tag, crate::sys::UBLK_U_IO_FETCH_REQ, buf_desc, -1);
        match f {
            Ok(future) => {
                let res = future.await;
                if res == crate::sys::UBLK_IO_RES_ABORT {
                    // The reactor has marked the queue already when it is
                    // the thread's only one. It can't tell whose command
                    // this was otherwise, so the command says it itself.
                    self.mark_stopping();
                    Err(UblkError::QueueIsDown)
                } else {
                    Ok(res)
                }
            }
            Err(e) => {
                self.mark_stopping();
                Err(e)
            }
        }
    }

    /// Submit I/O commit command (UBLK_U_IO_COMMIT_AND_FETCH_REQ)
    ///
    /// This function commits the result of a previous I/O operation and fetches
    /// the next I/O command in a single operation.
    ///
    /// # Arguments
    ///
    /// * `tag` - The tag ID for the I/O command
    /// * `buf_desc` - Buffer descriptor for the I/O operation
    /// * `result` - Result value from the completed I/O operation
    ///
    /// # Returns
    ///
    /// Returns a Result containing the next command result when complete.
    /// If the queue is down (UBLK_IO_RES_ABORT), returns `UblkError::QueueIsDown`.
    ///
    /// When `UBLK_DEV_F_MLOCK_IO_BUFFER` is enabled, this method validates that
    /// the buffer address in `BufDesc::Slice` matches the registered buffer address
    /// stored in `UblkQueue::bufs[tag]`. This ensures mlock'd buffers are used
    /// consistently and prevents potential memory safety issues. Returns
    /// `Err(UblkError::OtherError(-EINVAL))` if buffer addresses don't match.
    ///
    /// Any `Err`, this `-EINVAL` included, drops the lock the prep
    /// command took on the tag's registered buffer.
    ///
    #[inline]
    pub async fn submit_io_commit_cmd(
        &self,
        tag: u16,
        buf_desc: BufDesc<'_>,
        result: i32,
    ) -> Result<i32, UblkError> {
        debug_assert!(
            self.owns_tag(tag),
            "tag {} is served by another io thread",
            tag
        );
        let res = self.commit_cmd(tag, buf_desc, result).await;
        if res.is_err() {
            // Whatever failed, the task is about to drop its buffer:
            // release the prep command's lock while it is still
            // borrowed. Done here, around the whole command, so that no
            // error return of `commit_cmd` can miss it.
            self.munlock_slice_buf(tag);
        }
        res
    }

    #[inline]
    async fn commit_cmd(
        &self,
        tag: u16,
        buf_desc: BufDesc<'_>,
        result: i32,
    ) -> Result<i32, UblkError> {
        // Buffer validation for UBLK_DEV_F_MLOCK_IO_BUFFER
        self.validate_mlock_buffer_consistency(tag, &buf_desc)?;
        let f = self.submit_io_cmd_unified(
            tag,
            crate::sys::UBLK_U_IO_COMMIT_AND_FETCH_REQ,
            buf_desc,
            result,
        );

        match f {
            Ok(future) => {
                let res = future.await;
                if res == crate::sys::UBLK_IO_RES_ABORT {
                    // The reactor has marked the queue already when it is
                    // the thread's only one. It can't tell whose command
                    // this was otherwise, so the command says it itself.
                    self.mark_stopping();
                    Err(UblkError::QueueIsDown)
                } else {
                    Ok(res)
                }
            }
            Err(e) => {
                self.mark_stopping();
                Err(e)
            }
        }
    }

    /// Submit one target-IO SQE on the queue ring, returning a future of
    /// its CQE result. The entry's `user_data` is overwritten with the op
    /// key.
    ///
    /// # Safety
    ///
    /// Any memory the SQE references must stay valid until the CQE is
    /// reaped — queue-slot buffers satisfy this by construction; see
    /// [`crate::ops::submit_sqe`] (which this delegates to) for the full
    /// contract.
    pub unsafe fn ublk_submit_sqe(&self, sqe: io_uring::squeue::Entry) -> Result<RawOp, UblkError> {
        unsafe { crate::ops::submit_sqe(sqe) }
    }

    /// Submit one target-IO SQE for the sync event loop. `data` is the
    /// handler word built by [`UblkIOCtx::build_user_data`] (with the
    /// target bit set); it is delivered back to the IO closure via
    /// `UblkIOCtx::user_data()` when the CQE arrives, while the on-ring
    /// `user_data` is a slab key owned by the op layer.
    ///
    /// An SQE that posts several CQEs (multishot, `SEND_ZC`) invokes the
    /// IO closure once per CQE, each time with the same `data`;
    /// [`UblkIOCtx::has_more`] is false for the last one.
    ///
    /// # Safety
    ///
    /// Any memory the SQE references must stay valid until its last CQE
    /// has been delivered to the IO closure -- the same contract as
    /// [`Self::ublk_submit_sqe`] and [`crate::ops::submit_sqe`]. The
    /// queue-slot buffers handed to
    /// [`Self::submit_fetch_commands_unified`] satisfy it by
    /// construction; anything else is the caller's to keep alive, and
    /// nothing cancels the SQE if the closure stops being called.
    #[inline]
    pub unsafe fn ublk_submit_sqe_sync(
        &self,
        sqe: io_uring::squeue::Entry,
        data: u64,
    ) -> Result<(), UblkError> {
        crate::op::submit_sync(|key| sqe.user_data(key), data, false)
    }

    fn submit_reg_unreg_io_buf(
        &self,
        op: u32,
        tag: u16,
        buf_index: u16,
    ) -> Result<RawOp, UblkError> {
        // REGISTER/UNREGISTER_IO_BUF are not counted as io commands: they
        // never carry an incoming io, so the queue-state accounting must
        // not observe their completions.
        let o = Op::submit(
            |key| self.build_io_cmd_sqe(tag, op, buf_index as u64, None, 0, key),
            Resources::None,
        )?;
        Ok(RawOp::new(o))
    }
    /// Submit manual buffer registration command
    ///
    /// Used when UBLK_F_AUTO_BUF_REG is enabled but auto registration fails
    /// and UBLK_AUTO_BUF_REG_FALLBACK was used.
    #[inline]
    pub fn submit_register_io_buf(&self, tag: u16, buf_index: u16) -> Result<RawOp, UblkError> {
        self.submit_reg_unreg_io_buf(sys::UBLK_U_IO_REGISTER_IO_BUF, tag, buf_index)
    }

    /// Submit manual buffer unregistration command
    ///
    /// Used when UBLK_F_AUTO_BUF_REG is enabled to manually unregister buffers.
    #[inline]
    pub fn submit_unregister_io_buf(&self, tag: u16, buf_index: u16) -> Result<RawOp, UblkError> {
        self.submit_reg_unreg_io_buf(sys::UBLK_U_IO_UNREGISTER_IO_BUF, tag, buf_index)
    }

    /// Submit all commands for fetching IO
    ///
    /// **OBSOLETED:** This method is obsoleted. Use [`UblkQueue::submit_fetch_commands_unified`] instead.
    ///
    /// **IMPORTANT:** `UBLK_DEV_F_MLOCK_IO_BUFFER` is not supported with this deprecated API.
    /// For mlock functionality, use the unified APIs: `submit_io_prep_cmd()`, `submit_io_commit_cmd()`,
    /// `submit_fetch_commands_unified()` and `complete_io_cmd_unified()`.
    ///
    /// Only called during queue initialization. After queue is setup,
    /// COMMIT_AND_FETCH_REQ command is used for both committing io command
    /// result and fetching new incoming IO
    fn submit_fetch_commands(self, bufs: Option<&Vec<IoBuf<u8>>>) -> Result<Self, UblkError> {
        for i in self.tags() {
            let buf_addr = match bufs {
                Some(b) => b[i as usize].as_mut_ptr(),
                None => std::ptr::null_mut(),
            };

            assert!(
                ((self.dev_flags & (crate::sys::UBLK_F_USER_COPY as u64)) != 0) == bufs.is_none()
            );
            self.queue_io_cmd(i, sys::UBLK_U_IO_FETCH_REQ, buf_addr as u64, -1)?;
        }
        Ok(self)
    }

    /// Submit all commands for fetching IO with auto buffer registration
    ///
    /// **OBSOLETED:** This method is obsoleted. Use [`UblkQueue::submit_fetch_commands_unified`] instead.
    ///
    /// # Arguments:
    ///
    /// * `buf_reg_data_list`: Array of auto buffer registration data for each tag
    ///
    /// This method supports zero-copy operations when UBLK_F_AUTO_BUF_REG is enabled.
    /// Each buffer is automatically registered using the provided registration data.
    /// Only called during queue initialization. After queue is setup,
    /// COMMIT_AND_FETCH_REQ command is used for both committing io command
    /// result and fetching new incoming IO.
    fn submit_fetch_commands_with_auto_buf_reg(
        self,
        buf_reg_data_list: &[sys::ublk_auto_buf_reg],
    ) -> Result<Self, UblkError> {
        assert!(
            self.support_auto_buf_zc(),
            "Auto buffer registration not supported"
        );
        assert!(
            buf_reg_data_list.len() >= self.q_depth as usize,
            "Buffer registration data list too short"
        );

        for i in self.tags() {
            let buf_reg_data = &buf_reg_data_list[i as usize];
            let auto_buf_addr = bindings::ublk_auto_buf_reg_to_sqe_addr(buf_reg_data);
            let data = UblkIOCtx::build_user_data(i, sys::UBLK_U_IO_FETCH_REQ, 0, false);

            self.__queue_io_cmd(
                i,
                sys::UBLK_U_IO_FETCH_REQ,
                0,
                Some(auto_buf_addr),
                data,
                -1,
            )?;
        }
        Ok(self)
    }

    /// Submit all commands for fetching IO using unified buffer descriptor list
    ///
    /// # Arguments:
    ///
    /// * `buf_desc_list`: unified buffer descriptor list supporting both traditional and zero-copy operations
    ///
    /// # Returns:
    ///
    /// * `Ok(Self)` - Queue instance for method chaining
    /// * `Err(UblkError)` - Error if buffer descriptor list is incompatible with device capabilities
    ///
    /// This unified method provides a single API for submitting fetch commands with both
    /// buffer slice lists and auto buffer registration lists. It dispatches to the appropriate
    /// existing method based on the buffer descriptor list variant while maintaining zero-cost
    /// abstraction principles.
    ///
    /// When buffer slices are provided, this method automatically registers the IO buffers
    /// before submitting fetch commands, eliminating the need for manual buffer registration.
    ///
    /// # Buffer Descriptor List Compatibility:
    ///
    /// * `BufDescList::Slices` - Compatible with traditional buffer management and `UBLK_F_USER_COPY`. Automatically registers buffers when provided.
    /// * `BufDescList::AutoRegs` - Requires `UBLK_F_AUTO_BUF_REG` to be enabled
    ///
    /// Only called during queue initialization. After queue is setup,
    /// COMMIT_AND_FETCH_REQ command is used for both committing io command
    /// result and fetching new incoming IO.
    ///
    /// For usage examples, see the module-level documentation.
    #[inline]
    pub fn submit_fetch_commands_unified(
        self,
        buf_desc_list: BufDescList,
    ) -> Result<Self, UblkError> {
        // The sync event loop serves one queue and owns the thread while
        // it does.
        if self.shared {
            return Err(UblkError::OtherError(-libc::EINVAL));
        }

        // Check if mlock failed and fail immediately if so
        if self.is_mlock_failed() {
            return Err(UblkError::OtherError(-libc::EPERM));
        }

        // Validate and dispatch based on buffer descriptor list variant
        match buf_desc_list {
            BufDescList::Slices(slice_opt) => {
                // For batch registration that doesn't use register_io_buf (when slice_opt is None),
                // we need to add permits since the check won't happen automatically
                if slice_opt.is_none() {
                    self.buf_reg_semaphore.add_permits(self.nr_tags as usize);
                }

                // Automatically register IO buffers if provided and not in zero-copy mode
                let queue_with_buffers = self.register_io_bufs(slice_opt);

                queue_with_buffers.submit_fetch_commands(slice_opt)
            }
            BufDescList::AutoRegs(auto_reg_slice) => {
                // AutoReg operations require UBLK_F_AUTO_BUF_REG
                if (self.dev_flags & sys::UBLK_F_AUTO_BUF_REG as u64) == 0 {
                    return Err(UblkError::OtherError(-libc::ENOTSUP));
                }

                // For auto buffer registration, add permits since buffers aren't registered through register_io_buf
                self.buf_reg_semaphore.add_permits(self.nr_tags as usize);

                self.submit_fetch_commands_with_auto_buf_reg(auto_reg_slice)
            }
        }
    }

    fn __submit_fetch_commands(&self) -> Result<(), UblkError> {
        for i in self.tags() {
            let buf_addr = self.get_io_buf_addr(i) as u64;
            self.queue_io_cmd(i, sys::UBLK_U_IO_FETCH_REQ, buf_addr, -1)?;
        }
        Ok(())
    }

    /// Complete one io command
    ///
    /// **OBSOLETED:** This method is obsoleted. Use [`UblkQueue::complete_io_cmd_unified`] instead.
    ///
    /// # Arguments:
    ///
    /// * `tag`: io command tag
    /// * `res`: io command result: bytes transferred, or a negative errno
    ///
    /// When calling this API, target code has to make sure that thread-local QUEUE_RING
    /// won't be borrowed.
    #[inline]
    fn complete_io_cmd(&self, tag: u16, buf_addr: *mut u8, res: i32) -> Result<(), UblkError> {
        self.commit_and_queue_io_cmd(tag, buf_addr as u64, res)
    }

    #[inline(always)]
    fn commit_and_queue_io_cmd_with_auto_buf_reg(
        &self,
        tag: u16,
        buf_reg_data: &sys::ublk_auto_buf_reg,
        io_cmd_result: i32,
    ) -> Result<(), UblkError> {
        let auto_buf_addr = bindings::ublk_auto_buf_reg_to_sqe_addr(buf_reg_data);
        let data = UblkIOCtx::build_user_data(tag, sys::UBLK_U_IO_COMMIT_AND_FETCH_REQ, 0, false);
        self.__queue_io_cmd(
            tag,
            sys::UBLK_U_IO_COMMIT_AND_FETCH_REQ,
            0,
            Some(auto_buf_addr),
            data,
            io_cmd_result,
        )?;
        Ok(())
    }

    /// Complete one io command with auto buffer registration
    ///
    /// **OBSOLETED:** This method is obsoleted. Use [`UblkQueue::complete_io_cmd_unified`] instead.
    ///
    /// # Arguments:
    ///
    /// * `tag`: io command tag
    /// * `buf_reg_data`: auto buffer registration data containing buffer index and flags
    /// * `res`: io command result: bytes transferred, or a negative errno
    ///
    /// This method supports zero-copy operations when UBLK_F_AUTO_BUF_REG is enabled.
    /// The buffer is automatically registered using the provided registration data.
    /// When calling this API, target code has to make sure that q_ring won't be borrowed.
    #[inline]
    fn complete_io_cmd_with_auto_buf_reg(
        &self,
        tag: u16,
        buf_reg_data: &sys::ublk_auto_buf_reg,
        res: i32,
    ) -> Result<(), UblkError> {
        self.commit_and_queue_io_cmd_with_auto_buf_reg(tag, buf_reg_data, res)
    }

    /// Complete one io command using unified buffer descriptor
    ///
    /// # Arguments:
    ///
    /// * `tag`: io command tag
    /// * `buf_desc`: unified buffer descriptor supporting both copy and zero-copy operations
    /// * `res`: io command result: bytes transferred, or a negative errno
    ///
    /// This unified method provides a single API for completing IO commands with both
    /// buffer slice and auto buffer registration modes. It dispatches to the appropriate
    /// existing method based on the buffer descriptor type while maintaining zero-cost
    /// abstraction principles.
    ///
    /// # Buffer Descriptor Compatibility:
    ///
    /// * `BufDesc::Slice` - Compatible with traditional buffer management and `UBLK_F_USER_COPY`
    /// * `BufDesc::AutoReg` - Requires `UBLK_F_AUTO_BUF_REG` to be enabled
    ///
    /// The method validates buffer descriptor compatibility with device capabilities
    /// before dispatching to ensure type safety and prevent runtime errors.
    ///
    /// When `UBLK_DEV_F_MLOCK_IO_BUFFER` is enabled, this method validates that
    /// the buffer address in `BufDesc::Slice` matches the registered buffer address
    /// stored in `UblkQueue::bufs[tag]`. This ensures mlock'd buffers are used
    /// consistently and prevents potential memory safety issues. Returns
    /// `Err(UblkError::OtherError(-EINVAL))` if buffer addresses don't match.
    ///
    /// When calling this API, target code has to make sure that q_ring won't be borrowed.
    #[inline]
    pub fn complete_io_cmd_unified(
        &self,
        tag: u16,
        buf_desc: BufDesc,
        res: i32,
    ) -> Result<(), UblkError> {
        // Validate buffer descriptor compatibility with device capabilities
        buf_desc.validate_compatibility(self.dev_flags)?;

        // Buffer validation for UBLK_DEV_F_MLOCK_IO_BUFFER
        self.validate_mlock_buffer_consistency(tag, &buf_desc)?;

        // Dispatch to appropriate method based on buffer descriptor type
        match buf_desc {
            BufDesc::Slice(slice) => {
                // For slice operations, return null pointer if slice is empty (user_copy mode)
                let buf_addr = if slice.len() == 0 {
                    std::ptr::null_mut()
                } else {
                    slice.as_ptr() as *mut u8
                };
                self.complete_io_cmd(tag, buf_addr, res)
            }
            BufDesc::AutoReg(buf_reg_data) => {
                // For auto buffer registration, use the specialized method
                self.complete_io_cmd_with_auto_buf_reg(tag, &buf_reg_data, res)
            }
            BufDesc::ZonedAppendLba(lba) => {
                // For zoned append LBA, pass the LBA value as the buffer address
                self.complete_io_cmd(tag, lba as *mut u8, res)
            }
        }
    }

    #[inline(always)]
    pub(crate) fn update_state_batch(&self, cnt: u32, aborted: bool) {
        let mut state = self.state.borrow_mut();

        log::trace!(
            "{}: (qid {} flags {:x} cnt {} aborted {} state {:?}",
            "update_state_batch",
            self.q_id,
            self.flags,
            cnt,
            aborted,
            state,
        );
        state.account_io_cmds(cnt, aborted);
    }

    #[inline(always)]
    fn handle_cqe<F>(&self, mut ops: F, e: &UblkIOCtx)
    where
        F: FnMut(&UblkQueue, u16, &UblkIOCtx),
    {
        let data = e.user_data();
        let res = e.result();
        let tag = UblkIOCtx::user_data_to_tag(data);
        let cmd_op = UblkIOCtx::user_data_to_op(data);

        {
            log::trace!(
                "{}: res {} (qid {} tag {} cmd_op {} target {}) state {:?}",
                "handle_cqe",
                res,
                self.q_id,
                tag,
                cmd_op,
                UblkIOCtx::is_target_io(data),
                self.state.borrow(),
            );
        }

        if UblkIOCtx::is_target_io(data) {
            let res = e.result();

            if res < 0 && res != -(libc::EAGAIN) {
                let data = e.user_data();
                log::error!(
                    "{}: failed tgt io: res {} qid {} tag {}, cmd_op {}\n",
                    "handle_tgt_cqe",
                    res,
                    self.q_id,
                    UblkIOCtx::user_data_to_tag(data),
                    UblkIOCtx::user_data_to_op(data)
                );
            }
            ops(self, tag, e);
            return;
        }

        if res == sys::UBLK_IO_RES_OK as i32 {
            assert!(tag < self.q_depth);
            ops(self, tag, e);
        }
    }

    fn discard_io_pages(&self) {
        // madvise(MADV_DONTNEED) removed: it raced with the kernel posting
        // CQEs for WRITE bios during the per-tag loop, causing silent data
        // corruption (the daemon would read a zero page instead of bio data).
        // See https://github.com/ublk-org/libublk-rs/issues/48
    }

    pub(crate) fn enter_queue_idle(&self) -> bool {
        let mut state = self.state.borrow_mut();

        // don't enter idle if mlock buffers is enabled
        if !self
            .dev
            .flags
            .intersects(UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER)
            && state.get_nr_cmd_inflight() == u32::from(self.nr_tags)
            && !state.is_idle()
        {
            log::debug!(
                "dev {} queue {} becomes idle",
                self.dev.dev_info.dev_id,
                self.q_id
            );
            state.set_idle(true);
            self.discard_io_pages();
            return true;
        }
        return false;
    }

    #[inline]
    pub(crate) fn exit_queue_idle(&self) -> bool {
        let idle = { self.state.borrow().is_idle() };

        if idle {
            log::debug!(
                "dev {} queue {} becomes busy",
                self.dev.dev_info.dev_id,
                self.q_id
            );
            self.state.borrow_mut().set_idle(false);
            return true;
        }
        return false;
    }

    #[inline]
    /// Returns `Ok(None)` when the bounded wait timed out with no CQE.
    fn __wait_ios(&self, to_wait: usize) -> Result<Option<i32>, UblkError> {
        let ts = types::Timespec::new().sec(Self::UBLK_QUEUE_IDLE_SECS as u64);
        let args = types::SubmitArgs::new().timespec(&ts);

        let state = self.state.borrow();

        // Check if mlock failed and fail immediately if so
        if state.is_mlock_failed() {
            return Err(UblkError::OtherError(-libc::EPERM));
        }

        log::trace!(
            "dev{}-q{}: to_submit {} inflight cmd {} stopping {}",
            self.dev.dev_info.dev_id,
            self.q_id,
            0,
            state.get_nr_cmd_inflight(),
            state.is_stopping(),
        );

        #[allow(clippy::collapsible_if)]
        if state.queue_is_done() {
            if with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| ring
                .submission()
                .is_empty())
            {
                return Err(UblkError::QueueIsDown);
            }
        }

        with_queue_ring_mut_internal!(|r: &mut IoUring<squeue::Entry>| {
            let ret = r.submitter().submit_with_args(to_wait, &args);
            match ret {
                Err(ref err) if err.raw_os_error() == Some(libc::ETIME) => {
                    return Ok(None);
                }
                Err(err) => return Err(UblkError::IOError(err)),
                Ok(_) => {}
            };

            let nr_cqes = r.completion().len() as i32;
            log::trace!(
                "nr_cqes {} stop {} idle {}",
                nr_cqes,
                state.is_stopping(),
                state.is_idle(),
            );
            Ok(Some(nr_cqes))
        })
    }

    #[inline]
    fn wait_ios(&self, to_wait: usize) -> Result<i32, UblkError> {
        match self.__wait_ios(to_wait)? {
            Some(nr_cqes) => {
                if nr_cqes > 0 {
                    self.exit_queue_idle();
                }
                Ok(nr_cqes)
            }
            None => {
                with_queue_ring_mut_internal!(|r: &mut IoUring<io_uring::squeue::Entry>| {
                    if r.submission().is_empty() {
                        self.enter_queue_idle();
                    }
                });
                Ok(0)
            }
        }
    }

    /// Wait and handle incoming IO (io commands and target IOs) from the
    /// queue ring: the sync event loop.
    ///
    /// # Arguments:
    ///
    /// * `ops`: IO handling closure, called for every incoming CQE
    ///
    /// Called in queue context. Does not return until the queue is down
    /// or an error is observed.
    ///
    /// # The IO handling closure
    ///
    /// Target IO handling is implemented in the closure. If an IO is
    /// fast to complete (ramdisk, null), it can be handled right there
    /// and the io command completed with the raw result (bytes
    /// transferred, or a negative errno) via
    /// [`complete_io_cmd_unified`](Self::complete_io_cmd_unified).
    ///
    /// Most IO is slow and is handled asynchronously: submit the target
    /// IO through the queue ring from the closure with
    /// [`ublk_submit_sqe_sync`](Self::ublk_submit_sqe_sync), keyed by a
    /// `user_data` built with [`UblkIOCtx::build_user_data`] on the same
    /// tag. When that target IO completes, the closure is called again
    /// with its CQE, recognisable by [`UblkIOCtx::is_tgt_io`]; it then
    /// either completes the io command or submits more IO to drive its
    /// logic.
    ///
    /// Work that cannot be done through io_uring (extra computation,
    /// IO offloaded to another thread) still has to complete the io
    /// command from the queue context: poll an eventfd through the ring
    /// and complete the commands from the closure when it fires.
    pub fn wait_and_handle_io<F>(&self, mut ops: F)
    where
        F: FnMut(&UblkQueue, u16, &UblkIOCtx),
    {
        loop {
            let mut is_first = true;
            let result = self.flush_and_wake_io_tasks(
                |user_data, cqe, is_last| {
                    let ctx = UblkIOCtx(
                        cqe,
                        user_data,
                        if is_first {
                            is_first = false;
                            UblkIOCtx::UBLK_IO_F_FIRST
                        } else {
                            0
                        } | if is_last {
                            UblkIOCtx::UBLK_IO_F_LAST
                        } else {
                            0
                        },
                    );
                    self.handle_cqe(&mut ops, &ctx);
                },
                1,
            );

            match result {
                Err(_) => break,
                _ => continue,
            }
        }

        self.unregister_io_bufs();
    }

    /// Flush queued SQEs to io_uring, then wait and wake up io tasks
    ///
    /// # Arguments:
    ///
    /// * `wake_handler`: handler called per drained CQE with the handler
    /// word stored at submission (`UblkIOCtx::build_user_data` format),
    /// resolved through the op slab — the on-ring `user_data` is a slab
    /// key, see the keyspace contract in the `op` module.
    ///
    /// * `to_wait`: passed to io_uring_enter(), wait until `to_wait` events
    /// are available. It won't block in waiting for events if `to_wait` is
    /// zero.
    ///
    /// Returns how many CQEs handled in this batch.
    ///
    /// This API is useful if user needs target specific batch handling.
    pub fn flush_and_wake_io_tasks<F>(
        &self,
        mut wake_handler: F,
        to_wait: usize,
    ) -> Result<i32, UblkError>
    where
        F: FnMut(u64, &cqueue::Entry, bool),
    {
        let deferred = DEFERRED_QUEUE_CQES.with(|cqes| cqes.borrow().len());
        let ring_result = if deferred > 0 && deferred >= to_wait {
            with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| {
                ring.submit_and_wait(0).map_err(UblkError::IOError)?;
                Ok(ring.completion().len() as i32)
            })
        } else {
            self.wait_ios(to_wait.saturating_sub(deferred))
        };
        // On a ring error, still deliver any deferred CQEs before
        // surfacing it: they were parked precisely so they would not be
        // lost, and dropping them can eat a batch PROVIDE/COMMIT
        // completion and wedge is_shutdown_complete() forever.
        let (ring_done, ring_err) = match ring_result {
            Ok(n) => (n, None),
            Err(e) => (0, Some(e)),
        };
        if let Some(e) = ring_err {
            if deferred == 0 {
                return Err(e);
            }
            let _ = self.deliver_cqes(&mut wake_handler, deferred);
            return Err(e);
        }
        self.deliver_cqes(&mut wake_handler, deferred + ring_done as usize)
    }

    /// Drain and dispatch `done` CQEs (deferred ones first, then the
    /// ring), batching the io-command state accounting.
    fn deliver_cqes<F>(&self, wake_handler: &mut F, done: usize) -> Result<i32, UblkError>
    where
        F: FnMut(u64, &cqueue::Entry, bool),
    {
        let mut cmd_cnt = 0;
        let mut aborted = false;

        for i in 0..done {
            let cqe = pop_deferred_queue_cqe().or_else(|| {
                with_queue_ring_mut_internal!(|ring: &mut IoUring<squeue::Entry>| {
                    ring.completion().next()
                })
            });
            let cqe = match cqe {
                None => {
                    if cmd_cnt > 0 {
                        self.update_state_batch(cmd_cnt, aborted);
                    }
                    return Err(UblkError::OtherError(-libc::EINVAL));
                }
                Some(r) => r,
            };

            let user_data = cqe.user_data();
            let (data, is_io_cmd, orphaned) = match crate::op::classify_user_data(user_data) {
                // SQEs pushed on the ring directly (e.g. by the
                // batch transport, whose multishot fetches cannot
                // ride a single-shot slab entry) keep their own
                // target-bit user_data; deliver it untouched.
                crate::op::CqeOwner::Target => (Some(user_data), false, false),
                crate::op::CqeOwner::Sentinel => (None, false, false),
                crate::op::CqeOwner::Op(key) => {
                    crate::op::take_sync_entry(key, cqe.result(), cqe.flags())
                }
            };
            // Account io-command completions whether or not the entry
            // was sync-mode: an async io command submitted on this
            // queue incremented cmd_inflight the same way, and its
            // completion draining through this loop must balance it.
            // An orphaned command's ABORT is stale (possibly from a
            // previously dropped queue on this thread) and must not
            // flip this queue into stopping.
            if is_io_cmd {
                cmd_cnt += 1;
                if !orphaned && cqe.result() == sys::UBLK_IO_RES_ABORT {
                    aborted = true;
                }
            }
            let Some(data) = data else {
                // Reserved sentinel or op-future CQE (delivered to
                // its future by take_sync_entry): nothing for the
                // sync handler.
                continue;
            };
            wake_handler(data, &cqe, i == done - 1);
        }
        if cmd_cnt > 0 {
            self.update_state_batch(cmd_cnt, aborted);
        }
        Ok(done as i32)
    }
}

/// Layout checks for the [`RawSqe`] view. Pure layout, so they run in
/// the reactor-only configuration too.
#[cfg(test)]
mod raw_sqe_layout {
    use super::{AsRawSqe, RawSqe};
    use io_uring::{opcode, squeue, types};

    /// The compile-time asserts fix RawSqe's size and alignment, but
    /// not where each field sits. Build entries whose values the
    /// io-uring builders place for us, then read them back through the
    /// view: if either side reorders a field, this fails.
    #[test]
    fn fields_land_where_the_builders_put_them() {
        const FD: i32 = 0x1234_5678;
        const ADDR: u64 = 0xdead_beef;
        const LEN: u32 = 0x1122_3344;
        const OFF: u64 = 0x5566_7788_99aa_bbcc;

        let mut sqe = opcode::Read::new(types::Fd(FD), ADDR as *mut u8, LEN)
            .offset(OFF)
            .build();
        let raw: &mut RawSqe = sqe.as_raw_sqe();
        assert_eq!(raw.fd, FD, "fd moved");
        assert_eq!(raw.off, OFF, "off moved");
        assert_eq!(raw.addr, ADDR, "addr moved");
        assert_eq!(raw.len, LEN, "len moved");
        assert_eq!(raw.opcode, u8::from(opcode::Read::CODE), "opcode moved");

        // buf_index and ioprio are the two fields override_sqe! exists
        // for, so pin them against builders that do set them.
        const IDX: u16 = 0x0abc;
        let mut fixed = opcode::ReadFixed::new(types::Fd(FD), ADDR as *mut u8, LEN, IDX).build();
        assert_eq!(fixed.as_raw_sqe().buf_index, IDX, "buf_index moved");

        const ZC_FLAGS: u16 = 1 << 3;
        let mut zc = opcode::SendZc::new(types::Fd(FD), ADDR as *const u8, LEN)
            .zc_flags(ZC_FLAGS)
            .build();
        assert_eq!(zc.as_raw_sqe().ioprio, ZC_FLAGS, "ioprio moved");
    }

    /// user_data is written by the op layer through io-uring's own
    /// setter, so the view must agree with it on placement.
    #[test]
    fn user_data_agrees_with_the_io_uring_setter() {
        const KEY: u64 = 0x4242_4242_4242_4242;
        let mut sqe: squeue::Entry = opcode::Nop::new().build().user_data(KEY);
        assert_eq!(sqe.as_raw_sqe().user_data, KEY, "user_data moved");
    }
}

#[cfg(test)]
mod user_data_tests {
    use super::UblkIOCtx;
    use crate::UblkUringData;

    #[test]
    fn build_user_data_keeps_all_16_tgt_data_bits() {
        // Regression: `tgt_data << 24` computed in u32 dropped bits
        // 8..16, so 0x0100 and 0x0200 built identical words.
        let d = UblkIOCtx::build_user_data(0x12, 0xab, 0xbeef, true);
        assert_eq!(d & 0xffff, 0x12);
        assert_eq!((d >> 16) & 0xff, 0xab);
        assert_eq!((d >> 24) & 0xffff, 0xbeef);
        assert_ne!(d & (UblkUringData::Target as u64), 0);
        assert_ne!(
            UblkIOCtx::build_user_data(0, 0, 0x0100, false),
            UblkIOCtx::build_user_data(0, 0, 0x0200, false),
        );
    }

    /// The sync IO closure runs once per CQE of a multi-CQE SQE, and
    /// the CQE flags are the only way to tell those calls apart.
    #[test]
    fn io_ctx_exposes_cqe_flags() {
        use io_uring::types::{TimeoutFlags, Timespec};

        let mut ring = io_uring::IoUring::new(4).unwrap();
        let ts = Timespec::new().nsec(100_000);
        let sqe = io_uring::opcode::Timeout::new(&ts)
            .count(2)
            .flags(TimeoutFlags::MULTISHOT)
            .build();
        unsafe { ring.submission().push(&sqe).unwrap() };
        let mut cqes: Vec<io_uring::cqueue::Entry> = Vec::new();
        loop {
            ring.submit_and_wait(1).unwrap();
            cqes.extend(ring.completion());
            if !io_uring::cqueue::more(cqes.last().unwrap().flags()) {
                break;
            }
        }
        if cqes[0].result() == -libc::EINVAL {
            return; // no IORING_TIMEOUT_MULTISHOT before Linux 6.4
        }
        assert_eq!(cqes.len(), 2);

        let first = UblkIOCtx(&cqes[0], 0, 0);
        assert!(first.has_more());
        assert_eq!(first.cqe_flags(), cqes[0].flags());
        let last = UblkIOCtx(&cqes[1], 0, 0);
        assert!(!last.has_more());
        assert_eq!(last.cqe_flags(), cqes[1].flags());
    }
}

// These tests drive real devices through UblkRuntime.
#[cfg(all(test, feature = "tokio"))]
mod tests {
    use crate::ctrl::UblkCtrlBuilder;
    use crate::io::{
        with_task_io_ring, with_task_io_ring_mut, BufDesc, UblkDev, UblkQueue, UblkTgt,
    };
    use crate::test_helpers::device_handler_async;
    use crate::{sys, UblkError, UblkFlags};
    use io_uring::IoUring;
    use std::os::unix::io::AsRawFd;

    fn __submit_uring_nop(ring: &mut IoUring<io_uring::squeue::Entry>) -> Result<usize, UblkError> {
        let nop_e = io_uring::opcode::Nop::new().build().user_data(0x42).into();

        unsafe {
            let mut queue = ring.submission();
            queue.push(&nop_e).expect("queue is full");
        }

        ring.submit_and_wait(1).map_err(UblkError::IOError)
    }

    #[test]
    fn test_queue_uring_op() {
        let ctrl = UblkCtrlBuilder::default()
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();

        let dev = std::sync::Arc::new(UblkDev::new(ctrl.get_name(), |_| Ok(()), &ctrl).unwrap());
        let _q = UblkQueue::new(0, &dev).unwrap();
        with_task_io_ring(|ring: &IoUring<io_uring::squeue::Entry>| {
            // unregister_files() might fail if no files are registered - that's OK
            let _ = ring.submitter().unregister_files();
            ring.submitter()
                .register_files(&dev.tgt.fds)
                .map_err(UblkError::IOError)
        })
        .unwrap();
        with_task_io_ring_mut(
            |ring: &mut IoUring<io_uring::squeue::Entry>| -> Result<usize, UblkError> {
                __submit_uring_nop(ring)
            },
        )
        .unwrap();
    }

    /// `add_fd` hands out fixed-file indexes in order and refuses what
    /// a queue could not register; `fds()` clamps a count that came
    /// from a JSON file instead of slicing out of range with it.
    #[test]
    fn test_tgt_add_fd_fills_the_fixed_file_table() {
        let mut tgt = UblkTgt::default();
        assert!(tgt.fds().is_empty());
        assert_eq!(tgt.add_fd(7).unwrap(), 0);
        assert_eq!(tgt.add_fd(9).unwrap(), 1);
        assert_eq!(tgt.fds(), &[7, 9]);

        assert!(matches!(tgt.add_fd(-1), Err(UblkError::InvalidVal)));
        assert_eq!(tgt.fds(), &[7, 9]);

        for fd in 2..32 {
            assert_eq!(tgt.add_fd(fd).unwrap(), fd as u16);
        }
        assert!(matches!(tgt.add_fd(100), Err(UblkError::InvalidVal)));
        assert_eq!(tgt.fds().len(), 32);

        for (nr_fds, len) in [(-1, 0), (2, 2), (33, 32), (i32::MAX, 32)] {
            let mut json = serde_json::to_value(&tgt).unwrap();
            json["nr_fds"] = nr_fds.into();
            let back: UblkTgt = serde_json::from_value(json).unwrap();
            assert_eq!(back.fds().len(), len, "nr_fds {nr_fds}");
        }
    }

    /// What the queues rely on comes from the driver: the device info
    /// and flags are read through getters, the io buffers are sized by
    /// the driver's `max_io_buf_bytes`, and a queue registers the char
    /// device plus every fd the init closure added.
    #[test]
    fn test_dev_info_and_fds_come_from_the_driver() {
        let ctrl = UblkCtrlBuilder::default()
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        let mut fixed = None;
        let dev = UblkDev::new(
            ctrl.get_name(),
            |dev| {
                fixed = Some(dev.tgt.add_fd(null.as_raw_fd())?);
                Ok(())
            },
            &ctrl,
        )
        .unwrap();

        assert_eq!(fixed, Some(1));
        assert_eq!(dev.tgt.fds().len(), 2);
        assert_eq!(dev.tgt.fds()[1], null.as_raw_fd());

        let info = ctrl.dev_info();
        assert_eq!(dev.dev_info().dev_id, info.dev_id);
        assert_eq!(dev.dev_info().queue_depth, info.queue_depth);
        assert_eq!(dev.dev_info().max_io_buf_bytes, info.max_io_buf_bytes);
        assert!(dev.flags().contains(UblkFlags::UBLK_DEV_F_ADD_DEV));
        let bufs = dev.alloc_queue_io_bufs();
        assert_eq!(bufs.len(), info.queue_depth as usize);
        assert!(bufs
            .iter()
            .all(|b| b.len() == info.max_io_buf_bytes as usize));

        // Fixed file 1 is /dev/null on the queue ring: reading it gives
        // EOF (0), where an unregistered index gives -EBADF.
        let dev = std::sync::Arc::new(dev);
        let _q = UblkQueue::new(0, &dev).unwrap();
        let mut byte = [0u8; 1];
        let res = with_task_io_ring_mut(|ring: &mut IoUring<io_uring::squeue::Entry>| {
            let read = io_uring::opcode::Read::new(io_uring::types::Fixed(1), byte.as_mut_ptr(), 1)
                .build()
                .user_data(0x43);
            // SAFETY: `byte` outlives the submit_and_wait below, which
            // waits for this read's completion.
            unsafe { ring.submission().push(&read).expect("queue is full") };
            ring.submit_and_wait(1).unwrap();
            let cqe = ring.completion().next().expect("a completion");
            assert_eq!(cqe.user_data(), 0x43);
            cqe.result()
        });
        assert_eq!(res, 0);
    }

    #[test]
    fn test_flush_and_wake_io_tasks_delivers_deferred_cqes_first() {
        let ctrl = UblkCtrlBuilder::default()
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();

        let dev = std::sync::Arc::new(UblkDev::new(ctrl.get_name(), |_| Ok(()), &ctrl).unwrap());
        let queue = UblkQueue::new(0, &dev).unwrap();
        let run = || -> Result<(), UblkError> {
            let target = crate::UblkUringData::Target as u64;
            let deferred_user_data = target | 0x41;
            let ring_user_data = target | 0x42;

            with_task_io_ring_mut(|ring| -> Result<(), UblkError> {
                let entry = io_uring::opcode::Nop::new()
                    .build()
                    .user_data(deferred_user_data);
                unsafe {
                    ring.submission()
                        .push(&entry)
                        .map_err(|_| UblkError::OtherError(-libc::EBUSY))?;
                }
                ring.submit_and_wait(1).map_err(UblkError::IOError)?;
                let cqe = ring.completion().next().ok_or(UblkError::InvalidVal)?;
                assert_eq!(cqe.user_data(), deferred_user_data);
                super::defer_queue_cqe(cqe);

                let entry = io_uring::opcode::Nop::new()
                    .build()
                    .user_data(ring_user_data);
                unsafe {
                    ring.submission()
                        .push(&entry)
                        .map_err(|_| UblkError::OtherError(-libc::EBUSY))?;
                }
                Ok(())
            })?;

            let mut handled = Vec::new();
            let count = queue.flush_and_wake_io_tasks(
                |user_data, _cqe, is_last| handled.push((user_data, is_last)),
                2,
            )?;

            assert_eq!(count, 2);
            assert_eq!(
                handled,
                vec![(deferred_user_data, false), (ring_user_data, true)]
            );
            assert!(super::DEFERRED_QUEUE_CQES.with(|cqes| cqes.borrow().is_empty()));
            assert!(with_task_io_ring_mut(|ring| ring.completion().is_empty()));
            Ok(())
        };

        run().unwrap();
    }

    #[test]
    fn test_buf_desc_validation() {
        let buffer = [0u8; 1024];
        let slice_desc = BufDesc::Slice(&buffer);
        let auto_reg_desc = BufDesc::AutoReg(sys::ublk_auto_buf_reg {
            index: 0,
            flags: 0,
            reserved0: 0,
            reserved1: 0,
        });

        // Test with no special flags (traditional buffer management)
        let no_flags = 0u64;
        assert!(slice_desc.validate_compatibility(no_flags).is_ok());
        assert!(auto_reg_desc.validate_compatibility(no_flags).is_err());

        // Test with UBLK_F_USER_COPY
        let user_copy_flags = sys::UBLK_F_USER_COPY as u64;
        assert!(slice_desc.validate_compatibility(user_copy_flags).is_ok());
        assert!(auto_reg_desc
            .validate_compatibility(user_copy_flags)
            .is_err());

        // Test with UBLK_F_AUTO_BUF_REG
        let auto_buf_reg_flags = sys::UBLK_F_AUTO_BUF_REG as u64;
        assert!(slice_desc
            .validate_compatibility(auto_buf_reg_flags)
            .is_err());
        assert!(auto_reg_desc
            .validate_compatibility(auto_buf_reg_flags)
            .is_ok());

        // Test with UBLK_F_USER_COPY and UBLK_F_AUTO_BUF_REG
        let zc_uc_flags = (sys::UBLK_F_AUTO_BUF_REG | sys::UBLK_F_USER_COPY) as u64;
        assert!(slice_desc.validate_compatibility(zc_uc_flags).is_ok());
        assert!(auto_reg_desc.validate_compatibility(zc_uc_flags).is_ok());
    }

    #[test]
    fn test_buf_desc_helpers() {
        use crate::helpers::IoBuf;

        let buffer = [0u8; 1024];
        let _slice_desc = BufDesc::Slice(&buffer);

        // Test AutoReg variant
        let _auto_reg_desc = BufDesc::AutoReg(sys::ublk_auto_buf_reg {
            index: 0,
            flags: 0,
            reserved0: 0,
            reserved1: 0,
        });

        // Test from_io_buf helper
        let io_buf = IoBuf::<u8>::new(512);
        let _desc_from_io_buf = BufDesc::from_io_buf(&io_buf);
    }

    #[test]
    fn test_init_task_ring_api() {
        use crate::ublk_init_task_ring;
        use std::cell::RefCell;

        // Test custom initialization
        let result = ublk_init_task_ring(|cell| {
            if cell.get().is_none() {
                let ring = IoUring::builder()
                    .setup_cqsize(64)
                    .build(32)
                    .map_err(UblkError::IOError)?;

                cell.set(RefCell::new(ring))
                    .map_err(|_| UblkError::OtherError(-libc::EEXIST))?;
            }
            Ok(())
        });

        assert!(result.is_ok(), "Failed to initialize queue ring");

        // Test that subsequent calls don't overwrite
        let result2 = ublk_init_task_ring(|cell| {
            // This should be a no-op since it's already initialized
            assert!(
                cell.get().is_some(),
                "Queue ring should already be initialized"
            );
            Ok(())
        });

        assert!(result2.is_ok(), "Second initialization call should succeed");

        // Test that we can access the initialized ring
        let access_result = with_queue_ring_internal!(|ring: &IoUring<io_uring::squeue::Entry>| {
            // Just verify we can access the ring
            ring.params().sq_entries()
        });

        assert_eq!(
            access_result, 32,
            "Should match the custom sq_entries we set"
        );

        // Test the new public functions (they require a UblkQueue but we can't create one in tests)
        // So we'll just verify the functions exist and can be called in a controlled environment
        // The functions are tested through real usage when UblkQueue is created
    }

    #[test]
    fn test_with_queue_ring_api() {
        use crate::{io::init_task_ring_default, with_task_io_ring, with_task_io_ring_mut};

        let ctrl = UblkCtrlBuilder::default()
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();

        let tgt_init = |_dev: &mut UblkDev| {
            init_task_ring_default(16, 32)?;

            // Test with_task_io_ring() - read-only access
            let sq_entries = with_task_io_ring(|ring| ring.params().sq_entries());
            assert!(sq_entries == 16, "Should have 16 sq_entries");

            // Test with_task_io_ring_mut() - mutable access
            let cq_entries = with_task_io_ring_mut(|ring| ring.params().cq_entries());
            assert!(cq_entries == 32, "Should have 32 cq_entries");

            Ok(())
        };

        UblkDev::new(ctrl.get_name(), tgt_init, &ctrl).unwrap();
    }

    /// `from_io_buf` is `Slice(buf.as_slice())`, the copy-mode buffer.
    #[test]
    fn test_buf_desc_io_buf() {
        use crate::helpers::IoBuf;
        use crate::sys;

        let buf = IoBuf::<u8>::new(4096);
        let desc = BufDesc::from_io_buf(&buf);
        assert!(matches!(desc, BufDesc::Slice(s) if std::ptr::eq(s.as_ptr(), buf.as_ptr())));

        assert!(desc.validate_compatibility(0).is_ok());
        assert!(desc
            .validate_compatibility(sys::UBLK_F_USER_COPY as u64)
            .is_ok());
        assert!(desc
            .validate_compatibility(sys::UBLK_F_AUTO_BUF_REG as u64)
            .is_err());
        assert!(desc
            .validate_compatibility((sys::UBLK_F_AUTO_BUF_REG | sys::UBLK_F_USER_COPY) as u64)
            .is_ok());
    }

    #[test]
    fn test_buffer_registration_synchronization() {
        use crate::ctrl::UblkCtrlBuilder;
        use crate::helpers::IoBuf;
        use crate::UblkFlags;

        // Test that semaphore-based synchronization works correctly
        let ctrl = UblkCtrlBuilder::default()
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .depth(4) // Small depth for easier testing
            .build()
            .unwrap();

        let dev = std::sync::Arc::new(UblkDev::new(ctrl.get_name(), |_| Ok(()), &ctrl).unwrap());
        {
            let q = UblkQueue::new(0, &dev).unwrap();

            // Test that semaphore starts with 0 permits
            assert!(
                q.buf_reg_semaphore.try_acquire().is_none(),
                "Semaphore should start with 0 permits"
            );

            // Test that counter starts at 0
            assert_eq!(*q.buf_reg_counter.borrow(), 0, "Counter should start at 0");

            // Register some buffers - should not add permits until ALL are registered
            let buf1 = IoBuf::<u8>::new(4096);
            let buf2 = IoBuf::<u8>::new(4096);
            let buf3 = IoBuf::<u8>::new(4096);
            let buf4 = IoBuf::<u8>::new(4096);

            q.register_io_buf_internal(0, &buf1);
            assert_eq!(
                *q.buf_reg_counter.borrow(),
                1,
                "Counter should be 1 after first registration"
            );
            assert!(
                q.buf_reg_semaphore.try_acquire().is_none(),
                "Should have no permits until all buffers registered"
            );

            q.register_io_buf_internal(1, &buf2);
            assert_eq!(
                *q.buf_reg_counter.borrow(),
                2,
                "Counter should be 2 after second registration"
            );
            assert!(
                q.buf_reg_semaphore.try_acquire().is_none(),
                "Should have no permits until all buffers registered"
            );

            q.register_io_buf_internal(2, &buf3);
            assert_eq!(
                *q.buf_reg_counter.borrow(),
                3,
                "Counter should be 3 after third registration"
            );
            assert!(
                q.buf_reg_semaphore.try_acquire().is_none(),
                "Should have no permits until all buffers registered"
            );

            // Register the last buffer - this should add all permits
            q.register_io_buf_internal(3, &buf4);
            assert_eq!(
                *q.buf_reg_counter.borrow(),
                4,
                "Counter should be 4 after all registrations"
            );

            // Now we should have 4 permits available
            let permit1 = q.buf_reg_semaphore.try_acquire();
            assert!(
                permit1.is_some(),
                "Should have permits after all buffers registered"
            );

            let permit2 = q.buf_reg_semaphore.try_acquire();
            assert!(permit2.is_some(), "Should have multiple permits available");

            println!("Optimized buffer registration synchronization test completed successfully");
        }
    }

    #[test]
    fn test_buffer_registration_sync() {
        use crate::ctrl::UblkCtrlBuilder;
        use crate::UblkFlags;

        // Test that our new synchronization mechanism works
        let ctrl = UblkCtrlBuilder::default()
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .nr_queues(2)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            // Test initial state
            let (lock, _) = &*dev.buf_reg_sync;
            let state = lock.lock().unwrap();
            assert_eq!(state.registered_queues, 0);
            assert!(!state.mlock_failed);
            assert!(!state.queue_setup_failed);
            drop(state);

            // Test notification of buffer registration without mlock failure
            dev.notify_buffer_registration_complete(false);
            let state = lock.lock().unwrap();
            assert_eq!(state.registered_queues, 1);
            assert!(!state.mlock_failed);
            assert!(!state.queue_setup_failed);
            drop(state);

            // Test notification of buffer registration with mlock failure
            dev.notify_buffer_registration_complete(true);
            let state = lock.lock().unwrap();
            assert_eq!(state.registered_queues, 2);
            assert!(state.mlock_failed);
            assert!(!state.queue_setup_failed);
            drop(state);

            // Test that wait_for_buffer_registration fails when mlock_failed is true
            let result = dev.wait_for_buffer_registration(2);
            match result {
                Err(crate::UblkError::OtherError(code)) => {
                    assert_eq!(code, -libc::EPERM);
                }
                _ => panic!("Expected EPERM error for mlock failure"),
            }

            println!("Buffer registration synchronization test completed successfully");
            Ok(())
        };

        UblkDev::new(ctrl.get_name(), tgt_init, &ctrl).unwrap();
    }

    #[test]
    fn test_queue_setup_failure_is_not_reported_as_mlock_failure() {
        use crate::ctrl::UblkCtrlBuilder;
        use crate::UblkFlags;

        let ctrl = UblkCtrlBuilder::default()
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.notify_queue_setup_failed();

            let (lock, _) = &*dev.buf_reg_sync;
            let state = lock.lock().unwrap();
            assert_eq!(state.registered_queues, 1);
            assert!(!state.mlock_failed);
            assert!(state.queue_setup_failed);
            drop(state);

            assert!(matches!(
                dev.wait_for_buffer_registration(1),
                Err(crate::UblkError::OtherError(code)) if code == -libc::EIO
            ));
            Ok(())
        };

        UblkDev::new(ctrl.get_name(), tgt_init, &ctrl).unwrap();
    }

    #[test]
    fn test_mlock_failure() {
        crate::test_helpers::ublk_block_on_ctrl(async {
            device_handler_async(
                UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER,
            )
            .await
            .unwrap();
        });
    }
}

#[cfg(test)]
mod tag_partition_tests {
    use super::UblkQueue;

    /// Partitions cover `0..depth` exactly once and are balanced to
    /// within one tag in both layouts; one thread owns the whole queue.
    /// Interleaved: thread `k` owns `k, k + n, ...`. Sequential: thread
    /// `k` owns one contiguous block, and the blocks are in thread order.
    #[test]
    fn tag_partition_covers_depth_once() {
        for sequential in [false, true] {
            for depth in [1u16, 2, 3, 64, 65, 100, 128, 4096] {
                for n in [1u16, 2, 3, 4, 7, 8, 16] {
                    let mut seen = vec![0u32; depth as usize];
                    let mut sizes = Vec::new();
                    let mut next_first = 0u32;
                    for k in 0..n {
                        let (first, step, count) =
                            UblkQueue::tag_partition(depth, n, k, sequential);
                        let tags: Vec<u32> = (0..count)
                            .map(|i| u32::from(first) + u32::from(i) * u32::from(step))
                            .collect();
                        if sequential {
                            assert_eq!(step, 1);
                            if count > 0 {
                                assert_eq!(first as u32, next_first, "depth {depth} n {n} k {k}");
                                next_first += u32::from(count);
                            }
                        } else {
                            assert_eq!((first, step), (k, n));
                            assert!(tags.iter().all(|t| t % n as u32 == k as u32));
                        }
                        for t in tags {
                            seen[t as usize] += 1;
                        }
                        sizes.push(count);
                    }
                    assert!(
                        seen.iter().all(|&c| c == 1),
                        "sequential {sequential} depth {depth} n {n}: {seen:?}"
                    );
                    let (lo, hi) = (*sizes.iter().min().unwrap(), *sizes.iter().max().unwrap());
                    assert!(
                        hi - lo <= 1,
                        "sequential {sequential} depth {depth} n {n}: {sizes:?}"
                    );
                }
            }
        }
        assert_eq!(UblkQueue::tag_partition(128, 1, 0, false), (0, 1, 128));
        assert_eq!(UblkQueue::tag_partition(128, 2, 1, false), (1, 2, 64));
        assert_eq!(UblkQueue::tag_partition(65, 4, 0, false), (0, 4, 17));
        assert_eq!(UblkQueue::tag_partition(65, 4, 3, false), (3, 4, 16));
        // more threads than tags: the extra thread owns nothing
        assert_eq!(UblkQueue::tag_partition(2, 3, 2, false), (2, 3, 0));
        // nr_threads 0 is treated as 1
        assert_eq!(UblkQueue::tag_partition(128, 0, 0, false), (0, 1, 128));

        // sequential: the first `depth % n` threads get one extra tag
        assert_eq!(UblkQueue::tag_partition(128, 1, 0, true), (0, 1, 128));
        assert_eq!(UblkQueue::tag_partition(128, 2, 1, true), (64, 1, 64));
        assert_eq!(UblkQueue::tag_partition(65, 4, 0, true), (0, 1, 17));
        assert_eq!(UblkQueue::tag_partition(65, 4, 1, true), (17, 1, 16));
        assert_eq!(UblkQueue::tag_partition(65, 4, 3, true), (49, 1, 16));
        assert_eq!(UblkQueue::tag_partition(2, 3, 2, true), (2, 1, 0));
        assert_eq!(UblkQueue::tag_partition(128, 0, 0, true), (0, 1, 128));
    }
}
