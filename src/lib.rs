//! # libublk
//!
//! A library for building linux ublk block device in userspace, see related
//! docs in `<https://github.com/ming1/ubdsrv/blob/master/doc/external_links.rst>`
//! and introduction doc in
//! `<https://github.com/ming1/ubdsrv/blob/master/doc/ublk_intro.pdf>`

#![warn(missing_debug_implementations)]

use bitflags::bitflags;

mod bindings;
pub mod ctrl;
pub mod ctrl_async;
mod devwatch;
pub mod executor;
pub mod helpers;
pub mod io;
mod multishot;
mod op;
pub mod ops;
pub mod reactor;
#[cfg(feature = "tokio")]
pub mod runtime;
pub mod shmem;
pub mod sys;
// The shared test helpers drive devices through UblkRuntime; the
// reactor-only build tests the reactor directly instead.
#[cfg(all(test, feature = "tokio"))]
pub mod test_helpers;

// Re-export io_uring: `squeue::Entry` and `cqueue::Entry` appear in this
// crate's public API (`ops::submit_sqe`, `UblkQueue::ublk_submit_sqe`,
// the `flush_and_wake_io_tasks` handler, the ring accessors), so a
// target must build those values from the *same* io-uring version the
// library was compiled against. Name it as `libublk::io_uring` instead
// of declaring a separate dependency that has to be kept in lockstep.
pub use io_uring;

// Re-export tokio so targets use the same runtime version as the library
// (tasks are spawned with `tokio::task::spawn_local` or the
// executor-agnostic `crate::executor::spawn_local` inside
// `UblkRuntime::block_on`).
#[cfg(feature = "tokio")]
pub use tokio;

#[cfg(feature = "tokio")]
pub use runtime::UblkRuntime;

// Re-export important types for unified buffer management
pub use io::{
    ublk_init_task_ring, with_task_io_ring, with_task_io_ring_mut, BufDesc, BufDescList,
    UblkBatchBuffers, UblkBatchCompletion, UblkBatchConfig, UblkBatchQueue,
};

// Re-export control ring initialization and access
pub use ctrl::{ublk_init_ctrl_task_ring, with_ctrl_ring, with_ctrl_ring_mut};

// Re-export the shared-memory zero-copy types
pub use shmem::{ShmemBuf, ShmemBufs, ShmemZcAddr};

// Re-export executor contract and utilities
pub use executor::{
    spawn_local, with_ambient_spawner, TaskHandle, UblkExecutor, UblkSpawner, UblkTask,
};

/// Ublk io_uring user_data constants, used by the legacy sync event
/// loop's tag-encoded `user_data` (async ops are slab-keyed and carry no
/// bit-encoded metadata)
///
/// Non-exhaustive: the reserved `user_data` bits are a wire format
/// shared with the kernel, and further bits may be spoken for later.
#[repr(u64)]
#[non_exhaustive]
#[derive(Debug)]
pub enum UblkUringData {
    /// The `user_data` word is owned by the target: the library
    /// interprets none of its other bits, does not account its
    /// completion, and hands the word back untouched. It reaches the
    /// ring in two ways: `UblkIOCtx::build_user_data(.., true)` builds a
    /// sync-mode target-IO word for `UblkQueue::ublk_submit_sqe_sync`
    /// (the library stores it and keys the SQE itself), and a raw SQE
    /// pushed on the queue ring (e.g. by the batch transport) must carry
    /// it in its own `user_data`.
    ///
    /// **Sync event loop only.** Such a word is delivered by
    /// `UblkQueue::wait_and_handle_io` (the closure sees it with
    /// `UblkIOCtx::is_tgt_io()` set) and by the `flush_and_wake_io_tasks`
    /// wake handler. The reactor -- `UblkRuntime` and any other
    /// `UblkExecutor`, i.e. `reactor::wait_and_reap_events` -- has no
    /// consumer for it: a raw target-owned CQE is dropped and its SQE is
    /// invisible to `reactor::has_pending_ops`; a `ublk_submit_sqe_sync`
    /// entry is reclaimed on its CQE without delivering the word. Async
    /// targets use neither; they submit their own IO through `ops::*` or
    /// `ops::submit_sqe`, whose entries are slab-keyed and awaited.
    Target = 1_u64 << 63,
}

bitflags! {
    #[derive(Default, Debug, PartialEq, Eq, Copy, Clone)]
    /// UblkFlags: top 8bits are reserved for internal use
    pub struct UblkFlags: u32 {
        /// tell UblkCtrl that we are adding one new device
        const UBLK_DEV_F_ADD_DEV = 0b00000010;

        /// tell UblkCtrl that we are recovering one old device
        const UBLK_DEV_F_RECOVER_DEV = 0b00000100;

        /// tell UblkCtrl that we are deleted in async
        const UBLK_DEV_F_DEL_DEV_ASYNC = 0b00001000;

        /// enable single CPU affinity optimization: select one random CPU
        /// from queue's affinity instead of setting all CPUs
        const UBLK_DEV_F_SINGLE_CPU_AFFINITY = 0b00010000;

        /// enable mlock for io buffers: lock user IO buffer pages in memory
        /// to prevent swapping. Requires CAP_IPC_LOCK capability.
        /// It is required for ublk to be used as swap disk
        const UBLK_DEV_F_MLOCK_IO_BUFFER = 0b00100000;

        /// with `UblkCtrlBuilder::io_threads_per_queue(n > 1)`, give each
        /// io thread one contiguous block of its queue's tags (thread `k`
        /// owns `depth / n` tags from `k * (depth / n) + min(k, depth % n)`,
        /// the first `depth % n` threads one tag more) instead of the
        /// default interleaved set (`k, k + n, k + 2n, ...`). The default
        /// is the right choice when the submitter's queue depth is below
        /// the ublk queue depth (blk-mq allocates tags sequentially, so
        /// the tags in flight form a rotating window that a contiguous
        /// split leaves on one or two threads); sequential blocks avoid
        /// sharing io-descriptor cache lines between threads and map each
        /// thread to one contiguous range of the io buffer. But a batch of
        /// requests submitted together also gets contiguous tags, so one
        /// thread takes the whole batch: measured with one batching
        /// submitter it was 13% slower even with the queue full, and 27%
        /// slower at QD < depth (see README). Treat it as an experiment
        /// knob for workloads with several submitters per hw queue, and
        /// measure before switching. No effect with one io thread per
        /// queue. It reaches the exported JSON inside `target_flags`,
        /// and a recovery (`UBLK_DEV_F_RECOVER_DEV`) restores it from
        /// there together with the io thread count, unless the builder's
        /// `io_threads_per_queue()` was called: then pass it again.
        const UBLK_DEV_F_SEQ_TAG_PARTITION = 0b01000000;

        /// Exclude every synchronous queue wait from CPU iowait accounting,
        /// even before the queue becomes idle. This also gives up the
        /// schedutil iowait boost for busy queues. It covers the whole queue
        /// ring, including target IO, in [`io::UblkQueue::wait_and_handle_io`]
        /// and [`io::UblkQueue::flush_and_wake_io_tasks`]. It does not
        /// change the async reactor's waits. Set this flag again when
        /// recovering a device to keep the same accounting.
        ///
        /// Control creation fails with `-EOPNOTSUPP` if the kernel lacks
        /// `IORING_FEAT_NO_IOWAIT` (Linux 6.15).
        const UBLK_DEV_F_NO_IOWAIT = 0b10000000;

        /// Reserved for libublk's own use; targets must not set the
        /// top 8 bits.
        const UBLK_DEV_F_INTERNAL_0 = 1_u32 << 31;
        /// Reserved for libublk's own use.
        const UBLK_DEV_F_INTERNAL_1 = 1_u32 << 30;
        /// Reserved for libublk's own use.
        const UBLK_DEV_F_INTERNAL_2 = 1_u32 << 29;
        /// Reserved for libublk's own use.
        const UBLK_DEV_F_INTERNAL_3 = 1_u32 << 28;
        /// Reserved for libublk's own use.
        const UBLK_DEV_F_INTERNAL_4 = 1_u32 << 27;
    }
}

macro_rules! ublk_internal_flags_all {
    () => {
        UblkFlags::UBLK_DEV_F_INTERNAL_0
            | UblkFlags::UBLK_DEV_F_INTERNAL_1
            | UblkFlags::UBLK_DEV_F_INTERNAL_2
            | UblkFlags::UBLK_DEV_F_INTERNAL_3
            | UblkFlags::UBLK_DEV_F_INTERNAL_4
    };
}

pub(crate) use ublk_internal_flags_all;

/// Every fallible libublk operation reports this error.
///
/// Use [`UblkError::errno`] to turn one into the negative errno a ublk
/// server completes a failed io command with. The enum is
/// `#[non_exhaustive]`: match with a `_` arm.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum UblkError {
    /// An io_uring operation completed with a negative errno, carried
    /// verbatim as the CQE reported it.
    #[error("io_uring IO failure: {}", errno_msg(*.0))]
    UringIOError(i32),

    /// Device parameters or the recovery JSON failed to (de)serialize.
    #[error("json failure")]
    JsonError(#[from] serde_json::Error),

    /// The queue is being torn down and accepts no further io. Queue
    /// handlers normally treat this as the signal to return cleanly.
    #[error("queue down failure")]
    QueueIsDown,

    /// A syscall or `/dev/ublk-control` operation failed; wraps the
    /// underlying [`std::io::Error`].
    #[error("other IO failure")]
    IOError(#[from] std::io::Error),

    /// An argument was rejected before anything was submitted: a buffer
    /// descriptor incompatible with the device flags, an out-of-range
    /// length, a bad configuration.
    #[error("Invalid input")]
    InvalidVal,

    /// A failure with no more specific variant, as a negative errno.
    #[error("other failure: {}", errno_msg(*.0))]
    OtherError(i32),
}

/// What the OS says about `errno`, of either sign, for the messages of
/// [`UblkError`]: "Device or resource busy (os error 16)".
fn errno_msg(errno: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(errno.wrapping_abs())
}

impl UblkError {
    /// Map this error to a negative errno, the form a ublk server uses
    /// to complete a failed io command (and the form io_uring CQEs
    /// report), so target code can propagate any [`UblkError`] into an
    /// io completion.
    pub fn errno(&self) -> i32 {
        let e = match self {
            UblkError::UringIOError(res) | UblkError::OtherError(res) => *res,
            UblkError::IOError(err) => -err.raw_os_error().unwrap_or(libc::EIO),
            UblkError::JsonError(_) => -libc::EINVAL,
            UblkError::InvalidVal => -libc::EINVAL,
            UblkError::QueueIsDown => -libc::ENODEV,
        };
        if e > 0 {
            -e
        } else if e == 0 {
            -libc::EIO
        } else {
            e
        }
    }
}

#[cfg(test)]
mod libublk {
    use crate::UblkError;

    #[test]
    fn test_io_res_size() {
        let sz = core::mem::size_of::<Result<i32, UblkError>>();
        assert!(sz == 16);
    }

    /// Every public type implements `Debug` (the crate warns on one that
    /// does not, `missing_debug_implementations`), and `TgtFd` the value
    /// traits a plain fd description should have.
    #[test]
    fn test_public_types_implement_debug() {
        fn is_debug<T: std::fmt::Debug>() {}
        fn is_value<T: std::fmt::Debug + Copy + Eq + std::hash::Hash>() {}

        is_debug::<crate::ctrl::UblkCtrl>();
        is_debug::<crate::ctrl_async::UblkCtrlAsync>();
        is_debug::<crate::executor::TaskHandle>();
        is_debug::<crate::io::RawSqe>();
        is_debug::<crate::io::UblkIOCtx<'static>>();
        is_debug::<crate::io::UblkDev>();
        is_debug::<crate::io::UblkQueue>();
        is_debug::<crate::io::UblkBatchQueue<'static>>();
        is_debug::<crate::UblkUringData>();
        is_debug::<crate::ops::BufOp>();
        is_debug::<crate::ops::RawOp>();
        is_debug::<crate::ops::Sleep>();
        is_debug::<crate::ops::Accept>();
        is_debug::<crate::ops::SendZcOp>();
        is_debug::<crate::ops::ZcNotif>();
        is_debug::<crate::ops::PollMulti>();
        is_debug::<crate::ops::TimeoutMulti>();
        is_value::<crate::ops::TgtFd>();
        #[cfg(feature = "tokio")]
        is_debug::<crate::UblkRuntime>();

        assert_eq!(format!("{:?}", crate::ops::TgtFd::Fixed(1)), "Fixed(1)");
        assert_ne!(crate::ops::TgtFd::Raw(1), crate::ops::TgtFd::Fixed(1));
        #[cfg(feature = "tokio")]
        assert_eq!(
            format!("{:?}", crate::UblkRuntime::new().unwrap()),
            "UblkRuntime { .. }"
        );
    }

    /// The control handles stay usable from `catch_unwind`, as before
    /// the async command lock was added to `UblkCtrlAsync`.
    #[test]
    fn test_ctrl_handles_are_unwind_safe() {
        fn is_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}
        is_unwind_safe::<crate::ctrl::UblkCtrl>();
        is_unwind_safe::<crate::ctrl_async::UblkCtrlAsync>();
    }

    /// The errno-carrying variants name their errno: there is no
    /// `source()` to find it through.
    #[test]
    fn test_errno_variants_display_the_errno() {
        let busy = std::io::Error::from_raw_os_error(libc::EBUSY).to_string();
        assert!(busy.ends_with("(os error 16)"), "{busy}");

        let e = UblkError::UringIOError(-libc::EBUSY);
        assert_eq!(e.to_string(), format!("io_uring IO failure: {busy}"));
        let e = UblkError::OtherError(-libc::EBUSY);
        assert_eq!(e.to_string(), format!("other failure: {busy}"));
        // Some callers store the errno positive.
        let e = UblkError::OtherError(libc::EBUSY);
        assert_eq!(e.to_string(), format!("other failure: {busy}"));
        // No value makes the message panic.
        let e = UblkError::UringIOError(i32::MIN);
        assert!(e.to_string().starts_with("io_uring IO failure: "));
    }
}
