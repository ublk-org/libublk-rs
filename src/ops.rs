//! Async io_uring operation constructors and their futures.
//!
//! Every function submits one SQE on the thread-local queue ring and
//! returns a future resolving to the CQE result — the OP-based analog of
//! hand-building SQEs and bit-encoding `user_data`. Owned-buffer ops move
//! a `Box<[u8]>` into the op for its lifetime and hand it back on
//! completion, so they are safe under arbitrary future cancellation. Raw
//! ops carry only a pointer and are the hot-path variants for queue-slot
//! buffers; see their safety contracts.
//!
//! The catalog covers the target-side IO a ublk server needs: file-backed
//! storage (read/write/fsync/fallocate/sync_file_range), sockets for
//! network targets like nbd or nvme-tcp (accept/recv/send), ring timers
//! ([`sleep`], [`sleep_until`]), fd readiness ([`poll_add`]), and an escape
//! hatch for any other opcode ([`submit_sqe`]).
//!
//! # Completion-type convention
//!
//! Catalog ops resolve to the raw CQE result (`i32`, negative errno on
//! failure): a ublk server usually completes the incoming io with that
//! value verbatim, so [`RawOp`] and [`BufOp`] do not translate it.
//! Dedicated future types translate to `Result` only where the raw value
//! is not what the caller wants: [`Sleep`] folds the timer's `-ETIME`
//! into success, and [`Accept`] wraps the returned descriptor in an
//! [`OwnedFd`].
//!
//! # Panics
//!
//! The ring these ops submit on is thread-local, so every function here
//! panics when called from a thread that has none. Create the queue's
//! [`UblkQueue`](crate::io::UblkQueue) — or call
//! [`ublk_init_task_ring`](crate::io::ublk_init_task_ring) — on the
//! thread that will run the ops, and keep each queue's futures on that
//! thread. (The control-ring ops panic likewise without
//! [`ublk_init_ctrl_task_ring`](crate::ctrl::ublk_init_ctrl_task_ring)
//! or a `UblkCtrl`.) An `Err` return means the SQE could not be
//! queued, never that the ring was missing.

use std::future::Future;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::{Duration, Instant};

use io_uring::{cqueue, opcode, squeue, types};

use crate::op::{InlineFold, MultiOp, Op, Resources, Slots};
use crate::UblkError;

/// A target IO's file: a raw fd, or an index into the queue ring's
/// registered fixed-file table. Get the latter from
/// [`UblkQueue::fixed_fd`](crate::io::UblkQueue::fixed_fd), which maps
/// a queue's file number (0 is the ublk char device; targets typically
/// register their backing file as 1) to its ring index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TgtFd {
    /// A plain (non-registered) file descriptor.
    Raw(RawFd),
    /// An index into the ring's registered fixed-file table.
    Fixed(u16),
}

/// `Debug` for op handles: what they hold is a slab key and a ring id,
/// which mean nothing to a reader, so only the type is shown.
macro_rules! opaque_debug {
    ($($ty:ident),* $(,)?) => {$(
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($ty)).finish_non_exhaustive()
            }
        }
    )*};
}

opaque_debug!(
    BufOp,
    RawOp,
    Sleep,
    Accept,
    SendZcOp,
    ZcNotif,
    PollMulti,
    TimeoutMulti
);

/// Build one opcode against either fd form.
macro_rules! with_tgt_fd {
    ($file:expr, |$fd:ident| $build:expr) => {
        match $file {
            TgtFd::Raw(raw) => {
                let $fd = types::Fd(raw);
                $build
            }
            TgtFd::Fixed(idx) => {
                let $fd = types::Fixed(idx.into());
                $build
            }
        }
    };
}

fn buf_len(buf: &[u8]) -> Result<u32, UblkError> {
    u32::try_from(buf.len()).map_err(|_| UblkError::InvalidVal)
}

/// Future of an op that owns one buffer; resolves to the CQE result plus
/// the buffer handed back.
#[must_use = "the op was submitted when created; dropping it without `.await` cancels it"]
pub struct BufOp {
    op: Op,
}

impl Future for BufOp {
    type Output = (i32, Box<[u8]>);

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (result, resources) = ready!(self.op.poll_single(cx));
        Poll::Ready((result, resources.into_buffer()))
    }
}

/// Future of an op without owned resources; resolves to the CQE result
/// (negative errno on failure, as io_uring reports it).
///
/// Like every op type here it is submitted when the function creating
/// it returns, so one dropped without `.await` is cancelled at once.
/// The op types are `#[must_use]`, which makes that a warning:
///
/// ```compile_fail
/// #![deny(unused_must_use)]
/// fn sync_later(fd: libublk::ops::TgtFd) -> Result<(), libublk::UblkError> {
///     libublk::ops::fsync(fd, false)?; // submitted, then cancelled
///     Ok(())
/// }
/// ```
///
/// ```no_run
/// #![deny(unused_must_use)]
/// async fn sync_now(fd: libublk::ops::TgtFd) -> Result<i32, libublk::UblkError> {
///     Ok(libublk::ops::fsync(fd, false)?.await)
/// }
/// ```
#[must_use = "the op was submitted when created; dropping it without `.await` cancels it"]
pub struct RawOp {
    op: Op,
}

impl RawOp {
    pub(crate) fn new(op: Op) -> Self {
        RawOp { op }
    }
}

impl Future for RawOp {
    type Output = i32;

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (result, _) = ready!(self.op.poll_single(cx));
        Poll::Ready(result)
    }
}

/// Submit a resource-free SQE; its `user_data` is overwritten with the
/// op key.
#[inline]
fn submit_raw(sqe: squeue::Entry) -> Result<RawOp, UblkError> {
    let op = Op::submit(|key| sqe.user_data(key), Resources::None)?;
    Ok(RawOp::new(op))
}

/// Submit an SQE referencing `buf`, keeping the buffer alive in the op
/// until the CQE hands it back; `user_data` is overwritten with the op
/// key.
#[inline]
fn submit_buf(sqe: squeue::Entry, buf: Box<[u8]>) -> Result<BufOp, UblkError> {
    let op = Op::submit(|key| sqe.user_data(key), Resources::Buffer(buf))?;
    Ok(BufOp { op })
}

/// Read from `file` at `offset` into an owned buffer.
pub fn read_at(file: TgtFd, mut buf: Box<[u8]>, offset: u64) -> Result<BufOp, UblkError> {
    let len = buf_len(&buf)?;
    let ptr = buf.as_mut_ptr();
    let sqe = with_tgt_fd!(file, |fd| opcode::Read::new(fd, ptr, len)
        .offset(offset)
        .build());
    submit_buf(sqe, buf)
}

/// Write `buf` to `file` at `offset`.
pub fn write_at(file: TgtFd, buf: Box<[u8]>, offset: u64) -> Result<BufOp, UblkError> {
    let len = buf_len(&buf)?;
    let ptr = buf.as_ptr();
    let sqe = with_tgt_fd!(file, |fd| opcode::Write::new(fd, ptr, len)
        .offset(offset)
        .build());
    submit_buf(sqe, buf)
}

/// Positional read into caller-managed memory (queue-slot buffers).
///
/// # Safety
///
/// `ptr..ptr+len` must remain valid and unaliased for writes until this
/// op's CQE has been reaped — which, if the returned future is dropped
/// before completion, is *later* than the drop: the caller must keep the
/// memory alive until queue teardown confirms no ops are pending.
#[inline]
pub unsafe fn read_at_raw(
    file: TgtFd,
    ptr: *mut u8,
    len: u32,
    offset: u64,
) -> Result<RawOp, UblkError> {
    submit_raw(with_tgt_fd!(file, |fd| opcode::Read::new(fd, ptr, len)
        .offset(offset)
        .build()))
}

/// Positional write from caller-managed memory.
///
/// # Safety
///
/// Same contract as [`read_at_raw`] (reads the buffer only).
#[inline]
pub unsafe fn write_at_raw(
    file: TgtFd,
    ptr: *const u8,
    len: u32,
    offset: u64,
) -> Result<RawOp, UblkError> {
    submit_raw(with_tgt_fd!(file, |fd| opcode::Write::new(fd, ptr, len)
        .offset(offset)
        .build()))
}

/// Read from `file` at `offset` into the ring-registered fixed buffer
/// `buf_index` (`IORING_OP_READ_FIXED`).
///
/// `addr` follows the fixed-buffer convention of the registration type:
/// an address inside a user-registered buffer, or the plain byte offset
/// into a kernel-registered one (ublk `UBLK_F_AUTO_BUF_REG` request
/// buffers, which have no userspace mapping: `0` is the start of the
/// request's data). Every `_fixed` op takes `addr` this way.
///
/// # Safety
///
/// The fixed-buffer slot must stay registered, and any memory it maps
/// valid, until this op's CQE has been reaped.
#[inline]
pub unsafe fn read_at_fixed(
    file: TgtFd,
    buf_index: u16,
    addr: u64,
    len: u32,
    offset: u64,
) -> Result<RawOp, UblkError> {
    submit_raw(with_tgt_fd!(file, |fd| opcode::ReadFixed::new(
        fd,
        addr as *mut u8,
        len,
        buf_index
    )
    .offset(offset)
    .build()))
}

/// Write to `file` at `offset` from the ring-registered fixed buffer
/// `buf_index` (`IORING_OP_WRITE_FIXED`); `addr` as for
/// [`read_at_fixed`].
///
/// # Safety
///
/// As for [`read_at_fixed`].
#[inline]
pub unsafe fn write_at_fixed(
    file: TgtFd,
    buf_index: u16,
    addr: u64,
    len: u32,
    offset: u64,
) -> Result<RawOp, UblkError> {
    submit_raw(with_tgt_fd!(file, |fd| opcode::WriteFixed::new(
        fd,
        addr as *const u8,
        len,
        buf_index
    )
    .offset(offset)
    .build()))
}

/// `fsync(2)` / `fdatasync(2)` via the ring.
#[inline]
pub fn fsync(file: TgtFd, datasync: bool) -> Result<RawOp, UblkError> {
    let flags = if datasync {
        types::FsyncFlags::DATASYNC
    } else {
        types::FsyncFlags::empty()
    };
    submit_raw(with_tgt_fd!(file, |fd| opcode::Fsync::new(fd)
        .flags(flags)
        .build()))
}

/// `sync_file_range(2)` via the ring (`flags` is the `SYNC_FILE_RANGE_*`
/// bitset, passed through verbatim).
#[inline]
pub fn sync_file_range(file: TgtFd, offset: u64, len: u32, flags: u32) -> Result<RawOp, UblkError> {
    submit_raw(with_tgt_fd!(file, |fd| opcode::SyncFileRange::new(fd, len)
        .offset(offset)
        .flags(flags)
        .build()))
}

/// `fallocate(2)` via the ring (`FALLOC_FL_*` modes: punch-hole,
/// zero-range, ... — the file target's discard/write-zeroes primitive).
#[inline]
pub fn fallocate(file: TgtFd, mode: i32, offset: u64, len: u64) -> Result<RawOp, UblkError> {
    submit_raw(with_tgt_fd!(file, |fd| opcode::Fallocate::new(fd, len)
        .offset(offset)
        .mode(mode)
        .build()))
}

/// Future of a ring timer.
#[must_use = "the op was submitted when created; dropping it without `.await` cancels it"]
pub struct Sleep {
    op: RawOp,
    /// From [`sleep_until`]: the future resolves no earlier than this.
    deadline: Option<Instant>,
}

impl Future for Sleep {
    type Output = Result<(), UblkError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            match ready!(Pin::new(&mut self.op).poll(cx)) {
                // -ETIME is the normal "timer fired" completion.
                0 => {}
                err if err == -libc::ETIME => {}
                err => return Poll::Ready(Err(UblkError::OtherError(err))),
            }
            let left = self.deadline.map_or(Duration::ZERO, |d| {
                d.saturating_duration_since(Instant::now())
            });
            if left.is_zero() {
                return Poll::Ready(Ok(()));
            }
            // An absolute timer fired early: see `sleep_until`.
            self.op = submit_timeout(left, types::TimeoutFlags::empty())?;
        }
    }
}

/// Sleep via `IORING_OP_TIMEOUT` — the timer primitive on queue threads
/// (Tokio's time driver is disabled there).
///
/// The kernel starts counting `duration` when the thread next enters it,
/// not when this is called, so time the thread spends running before
/// that adds to the sleep. Use [`sleep_until`] to wake at a fixed time.
pub fn sleep(duration: Duration) -> Result<Sleep, UblkError> {
    Ok(Sleep {
        op: submit_timeout(duration, types::TimeoutFlags::empty())?,
        deadline: None,
    })
}

/// Sleep until `deadline` via `IORING_OP_TIMEOUT` with
/// `IORING_TIMEOUT_ABS` on `CLOCK_MONOTONIC`, the clock [`Instant`]
/// reads on Linux. Unlike [`sleep`], the wake-up does not move with how
/// long the SQE waits for the thread to enter the kernel. A deadline
/// already past completes at once.
///
/// The future resolves `Ok(())` no earlier than `deadline`. Before
/// Linux 7.1 the kernel reads an absolute timeout on the host's clock
/// even inside a time namespace: a timer that fires early there is
/// re-armed for the rest, and one whose namespace clock runs ahead of
/// the host's wakes late by that offset.
pub fn sleep_until(deadline: Instant) -> Result<Sleep, UblkError> {
    Ok(Sleep {
        op: submit_timeout(monotonic_time(deadline), types::TimeoutFlags::ABS)?,
        deadline: Some(deadline),
    })
}

/// `deadline` as a `CLOCK_MONOTONIC` time.
fn monotonic_time(deadline: Instant) -> Duration {
    // Read `Instant` first: the gap until `clock_gettime` then makes the
    // result later, never earlier, than `deadline`.
    let ahead = deadline.saturating_duration_since(Instant::now());
    let mut now = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: clock_gettime writes a whole timespec through the pointer.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, now.as_mut_ptr()) };
    assert_eq!(
        rc,
        0,
        "clock_gettime(CLOCK_MONOTONIC): {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the call succeeded, so `now` is initialized.
    let now = unsafe { now.assume_init() };
    Duration::new(now.tv_sec as u64, now.tv_nsec as u32).saturating_add(ahead)
}

/// Submit a TIMEOUT for `at`: a span, or with `ABS` a clock time.
fn submit_timeout(at: Duration, flags: types::TimeoutFlags) -> Result<RawOp, UblkError> {
    // The kernel rejects a negative tv_sec: clamp a huge `at` instead.
    let ts = Box::new(
        types::Timespec::new()
            .sec(at.as_secs().min(i64::MAX as u64))
            .nsec(at.subsec_nanos()),
    );
    let ts_ptr: *const types::Timespec = &*ts;
    let op = Op::submit(
        |key| {
            opcode::Timeout::new(ts_ptr)
                .flags(flags)
                .build()
                .user_data(key)
        },
        Resources::Timespec(ts),
    )?;
    Ok(RawOp::new(op))
}

/// No-op via the ring (`IORING_OP_NOP`): completes immediately with 0 —
/// an instant "target IO" for tests and benchmarks.
#[inline]
pub fn nop() -> Result<RawOp, UblkError> {
    submit_raw(opcode::Nop::new().build())
}

/// Wait for `fd` to become ready for the given `poll(2)` event mask
/// (e.g. `libc::POLLIN`) via one-shot `IORING_OP_POLL_ADD`; completes
/// with the returned events mask. Re-issue to wait again.
pub fn poll_add(fd: TgtFd, events: u32) -> Result<RawOp, UblkError> {
    submit_raw(with_tgt_fd!(fd, |f| opcode::PollAdd::new(f, events).build()))
}

pub use crate::multishot::{MultishotItem, PollMulti, TimeoutMulti};

/// Repeating timer via multishot `IORING_OP_TIMEOUT`
/// (`IORING_TIMEOUT_MULTISHOT`, Linux 6.4+): fires every `interval`,
/// `count` times (0: until the handle is dropped). Expiries are counted,
/// so a slow consumer never makes anything queue up:
///
/// ```no_run
/// # async fn f() -> Result<(), libublk::UblkError> {
/// let mut t = libublk::ops::timeout_multi(std::time::Duration::from_millis(10), 0)?;
/// while let Some(ticks) = t.next().await {
///     let fired = ticks?; // expiries since the last iteration
///     # let _ = fired;
/// }
/// # Ok(()) }
/// ```
pub fn timeout_multi(interval: Duration, count: u32) -> Result<TimeoutMulti, UblkError> {
    TimeoutMulti::new(interval, count)
}

/// Keep watching `fd` for the given `poll(2)` event mask (multishot
/// `IORING_OP_POLL_ADD`): unlike [`poll_add`], one submission reports
/// readiness again and again until the handle is dropped. Wakeups that
/// arrive between two `next()` calls are merged into one event mask.
pub fn poll_multi(fd: TgtFd, events: u32) -> Result<PollMulti, UblkError> {
    PollMulti::new(fd, events)
}

/// Future resolving to one accepted connection.
#[must_use = "the op was submitted when created; dropping it without `.await` cancels it"]
pub struct Accept {
    op: RawOp,
}

impl Future for Accept {
    type Output = Result<OwnedFd, UblkError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let result = ready!(Pin::new(&mut self.op).poll(cx));
        if result < 0 {
            return Poll::Ready(Err(UblkError::OtherError(result)));
        }
        // SAFETY: a successful accept CQE carries a fresh fd owned by us.
        Poll::Ready(Ok(unsafe { OwnedFd::from_raw_fd(result as RawFd) }))
    }
}

/// Accept one connection on a listening socket.
///
/// Dropping the future before consuming its completion does not leak
/// the connection: if an accept still lands (racing the cancel), the
/// reaper closes the unclaimed fd.
pub fn accept(fd: TgtFd) -> Result<Accept, UblkError> {
    let sqe = with_tgt_fd!(fd, |f| opcode::Accept::new(
        f,
        std::ptr::null_mut(),
        std::ptr::null_mut()
    )
    .build());
    // ResultFd: a successful accept CQE carries a live fd; the reaper
    // must close it if this future is dropped unconsumed.
    let op = Op::submit(|key| sqe.user_data(key), Resources::ResultFd)?;
    Ok(Accept { op: RawOp::new(op) })
}

/// Receive from a socket into an owned buffer. `flags` is the
/// `recv(2)` `MSG_*` bitset (e.g. `libc::MSG_WAITALL` for a
/// full-length receive), passed through verbatim.
pub fn recv(fd: TgtFd, mut buf: Box<[u8]>, flags: i32) -> Result<BufOp, UblkError> {
    let len = buf_len(&buf)?;
    let ptr = buf.as_mut_ptr();
    submit_buf(
        with_tgt_fd!(fd, |f| opcode::Recv::new(f, ptr, len).flags(flags).build()),
        buf,
    )
}

/// Send an owned buffer on a socket; `flags` as for [`recv`].
pub fn send(fd: TgtFd, buf: Box<[u8]>, flags: i32) -> Result<BufOp, UblkError> {
    let len = buf_len(&buf)?;
    let ptr = buf.as_ptr();
    submit_buf(
        with_tgt_fd!(fd, |f| opcode::Send::new(f, ptr, len).flags(flags).build()),
        buf,
    )
}

/// Receive into caller-managed memory (queue-slot buffers); `flags` as
/// for [`recv`].
///
/// # Safety
///
/// Same contract as [`read_at_raw`].
#[inline]
pub unsafe fn recv_raw(fd: TgtFd, ptr: *mut u8, len: u32, flags: i32) -> Result<RawOp, UblkError> {
    submit_raw(with_tgt_fd!(fd, |f| opcode::Recv::new(f, ptr, len)
        .flags(flags)
        .build()))
}

/// Receive into the ring-registered fixed buffer `buf_index`. `addr`
/// as for [`read_at_fixed`] -- resuming a partial receive continues at
/// the consumed byte count. `flags` as for [`recv`].
///
/// # Safety
///
/// As for [`read_at_fixed`]: the fixed-buffer slot must stay registered
/// until this op's CQE has been reaped.
pub unsafe fn recv_fixed(
    fd: TgtFd,
    buf_index: u16,
    addr: u64,
    len: u32,
    flags: i32,
) -> Result<RawOp, UblkError> {
    let mut sqe = with_tgt_fd!(fd, |f| opcode::Recv::new(f, addr as *mut u8, len)
        .flags(flags)
        .build());
    crate::override_sqe!(&mut sqe, ioprio, |=, IORING_RECVSEND_FIXED_BUF);
    crate::override_sqe!(&mut sqe, buf_index, buf_index);
    submit_raw(sqe)
}

/// Send from caller-managed memory; `flags` as for [`recv`], `linked`
/// as for [`send_fixed`] (including the same-poll rule for the link
/// partner).
///
/// # Safety
///
/// Same contract as [`read_at_raw`] (reads the buffer only).
#[inline]
pub unsafe fn send_raw(
    fd: TgtFd,
    ptr: *const u8,
    len: u32,
    flags: i32,
    linked: bool,
) -> Result<RawOp, UblkError> {
    let sqe = with_tgt_fd!(fd, |f| opcode::Send::new(f, ptr, len).flags(flags).build());
    submit_raw(link_sqe(sqe, linked))
}

/// Chain `sqe` to the SQE pushed after it (`IOSQE_IO_LINK`) when `linked`.
#[inline]
fn link_sqe(sqe: squeue::Entry, linked: bool) -> squeue::Entry {
    if linked {
        sqe.flags(squeue::Flags::IO_LINK)
    } else {
        sqe
    }
}

/// Send from the ring-registered fixed buffer `buf_index` with a plain
/// single-completion send -- the zero-copy-registration write path for
/// sockets where `SEND_ZC` is unavailable (AF_UNIX). `addr` as for
/// [`read_at_fixed`]; `flags` as for [`recv`]; `linked` chains the send
/// before the next pushed SQE (`IOSQE_IO_LINK`).
///
/// A link partner must be pushed from the same poll, with no `await` in
/// between. The library also pushes SQEs on the queue ring -- the
/// reactor's control-ring poll bridge when the executor parks, and an
/// `ASYNC_CANCEL` when an op future is dropped -- so suspending
/// mid-chain can link one of those instead of the intended partner (and
/// a failed send then cancels it).
///
/// The kernel closes any open chain at the end of a submission pass,
/// and the push path flushes the SQ when it fills up -- a flush landing
/// between two linked SQEs therefore splits the chain silently (the
/// earlier part runs unlinked from the rest). Respecting `IO_LINK` is
/// the caller's job: keep `sq_depth` deep enough for everything one
/// poll pushes, and keep chains short.
///
/// # Safety
///
/// As for [`read_at_fixed`]: the fixed-buffer slot must stay registered
/// until this op's CQE has been reaped.
pub unsafe fn send_fixed(
    fd: TgtFd,
    buf_index: u16,
    addr: u64,
    len: u32,
    flags: i32,
    linked: bool,
) -> Result<RawOp, UblkError> {
    let sqe = with_tgt_fd!(fd, |f| opcode::Send::new(f, addr as *const u8, len)
        .flags(flags)
        .build());
    let mut sqe = link_sqe(sqe, linked);
    crate::override_sqe!(&mut sqe, ioprio, |=, IORING_RECVSEND_FIXED_BUF);
    crate::override_sqe!(&mut sqe, buf_index, buf_index);
    submit_raw(sqe)
}

/// `IORING_RECVSEND_FIXED_BUF` (SQE ioprio bit): `addr`/`len` describe a
/// range inside the registered buffer `buf_index`. Not in the io-uring
/// crate's public API for plain send/recv.
const IORING_RECVSEND_FIXED_BUF: u16 = 1 << 2;
/// `IORING_SEND_ZC_REPORT_USAGE`: the notification CQE reports whether
/// the kernel copied (bit 31 of its result) instead of sending
/// zero-copy.
const SEND_ZC_REPORT_USAGE: u16 = 1 << 3;
/// Notification-CQE result bit set when a "zero-copy" send actually
/// copied (loopback always copies). Not an errno.
const NOTIF_ZC_COPIED: i32 = 1 << 31;

/// Handle to an in-flight zero-copy send.
///
/// ZC sends complete in two CQEs: the send result first (awaited via
/// [`SendZcOp::sent`]), then a notification once the kernel drops its
/// last reference to the pages ([`SendZcOp::into_notif`]).
///
/// The notification future must be **awaited to completion** before any
/// referenced memory is reused or freed. Dropping the handle is not an
/// alternative: it only orphans the slab entry and issues a best-effort
/// `ASYNC_CANCEL`, which cannot un-pin pages the kernel already holds,
/// so the send may still be reading the buffer afterwards.
///
/// Not `Send`: the op lives in its thread's ring and slab.
///
/// ```compile_fail
/// fn assert_send<T: Send>() {}
/// assert_send::<libublk::ops::SendZcOp>();
/// ```
#[must_use = "the send was submitted when created; await `sent()`, then the \
              `into_notif()` future, before the buffer is reused"]
pub struct SendZcOp {
    op: MultiOp<ZcFold>,
}

impl SendZcOp {
    /// Await the send CQE: bytes accepted into the socket, or a negative
    /// errno. Call once, before [`Self::into_notif`].
    pub async fn sent(&mut self) -> i32 {
        std::future::poll_fn(|cx| self.op.poll_with(cx, ZcFold::take_sent))
            .await
            // The result CQE always precedes termination; a bare
            // termination means the op was cancelled under teardown.
            .unwrap_or(-libc::ECANCELED)
    }

    /// The notification future gating buffer reuse. Take it even when
    /// the send failed: an errored ZC send may still have pinned pages
    /// and post a notification; if it did not, the future resolves
    /// immediately.
    pub fn into_notif(self) -> ZcNotif {
        ZcNotif { op: self.op }
    }
}

/// Future of a ZC send's notification CQE; resolves to `true` when the
/// kernel reports it copied the data rather than sending zero-copy
/// (always the case on loopback).
#[must_use = "await the notification before the sent buffer is reused or freed"]
pub struct ZcNotif {
    op: MultiOp<ZcFold>,
}

impl Future for ZcNotif {
    type Output = bool;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let copied = ready!(self.op.poll_with(cx, ZcFold::take_copied));
        // No notification at all: the send failed without pinning pages.
        Poll::Ready(copied.unwrap_or(false))
    }
}

/// A zero-copy send's two CQEs, told apart by what they are rather than
/// by arrival order: the send result goes to slot 0, the notification
/// (`IORING_CQE_F_NOTIF`) to slot 1.
pub(crate) struct ZcFold;

impl ZcFold {
    const SENT: u8 = 1;
    const NOTIF: u8 = 2;

    pub(crate) fn take_sent(slots: &mut Slots) -> Option<i32> {
        (slots.tag & Self::SENT != 0).then(|| {
            slots.tag &= !Self::SENT;
            slots.v[0]
        })
    }

    pub(crate) fn take_copied(slots: &mut Slots) -> Option<bool> {
        (slots.tag & Self::NOTIF != 0).then(|| {
            slots.tag &= !Self::NOTIF;
            slots.v[1] & NOTIF_ZC_COPIED != 0
        })
    }
}

impl InlineFold for ZcFold {
    fn on_cqe(slots: &mut Slots, res: i32, flags: u32, _orphaned: bool) -> bool {
        // Nothing to release when orphaned: neither CQE carries a resource.
        if cqueue::notif(flags) {
            slots.v[1] = res;
            slots.tag |= Self::NOTIF;
        } else {
            slots.v[0] = res;
            slots.tag |= Self::SENT;
        }
        true
    }
}

/// Zero-copy send from caller-managed memory (`IORING_OP_SEND_ZC`);
/// completes in two CQEs -- see [`SendZcOp`]. `flags` as for [`recv`];
/// `linked` as for [`send_fixed`], including the same-poll rule for the
/// link partner. To send from a registered buffer instead, use
/// [`send_zc_fixed`].
///
/// # Safety
///
/// The memory must stay valid until the **terminal** CQE -- the
/// notification -- has been reaped, not merely until [`SendZcOp::sent`]
/// resolves.
pub unsafe fn send_zc(
    fd: TgtFd,
    ptr: *const u8,
    len: u32,
    flags: i32,
    linked: bool,
) -> Result<SendZcOp, UblkError> {
    send_zc_sqe(fd, ptr, len, flags, None, linked)
}

/// Zero-copy send from the ring-registered fixed buffer `buf_index`
/// (`IORING_OP_SEND_ZC` with a registered buffer): the kernel reuses the
/// registration instead of pinning pages per send. `addr` as for
/// [`read_at_fixed`]; `flags`, `linked` and the two-CQE completion are
/// as for [`send_zc`].
///
/// # Safety
///
/// The fixed-buffer slot must stay registered until the **terminal**
/// CQE -- the notification -- has been reaped, not merely until
/// [`SendZcOp::sent`] resolves.
pub unsafe fn send_zc_fixed(
    fd: TgtFd,
    buf_index: u16,
    addr: u64,
    len: u32,
    flags: i32,
    linked: bool,
) -> Result<SendZcOp, UblkError> {
    send_zc_sqe(fd, addr as *const u8, len, flags, Some(buf_index), linked)
}

/// Shared SEND_ZC submission: `buf_index` selects the registered-buffer
/// form, in which `ptr` carries the in-buffer address or offset.
unsafe fn send_zc_sqe(
    fd: TgtFd,
    ptr: *const u8,
    len: u32,
    flags: i32,
    buf_index: Option<u16>,
    linked: bool,
) -> Result<SendZcOp, UblkError> {
    let op = MultiOp::submit(|key| {
        let sqe = with_tgt_fd!(fd, |f| opcode::SendZc::new(f, ptr, len)
            .buf_index(buf_index)
            .flags(flags)
            .zc_flags(SEND_ZC_REPORT_USAGE)
            .build());
        link_sqe(sqe, linked).user_data(key)
    })?;
    Ok(SendZcOp { op })
}

/// Vectored send described by a caller-managed `msghdr`
/// (`IORING_OP_SENDMSG`) -- the gather primitive for stream protocols:
/// one op ships many frames' headers and payloads in order. `flags` as
/// for [`recv`] (`MSG_WAITALL` makes the kernel resume short sends);
/// `linked` as for [`send_fixed`].
///
/// # Safety
///
/// `msg`, its iovec array and every buffer they reference must remain
/// valid (reads only) until this op's CQE has been reaped.
pub unsafe fn sendmsg_raw(
    fd: TgtFd,
    msg: *const libc::msghdr,
    flags: i32,
    linked: bool,
) -> Result<RawOp, UblkError> {
    let sqe = with_tgt_fd!(fd, |f| opcode::SendMsg::new(f, msg)
        .flags(flags as u32)
        .build());
    submit_raw(link_sqe(sqe, linked))
}

/// Zero-copy vectored send (`IORING_OP_SENDMSG_ZC`); two CQEs and
/// `linked` as for [`send_zc`].
///
/// # Safety
///
/// As [`sendmsg_raw`], but everything must stay valid until the
/// **terminal** (notification) CQE has been reaped.
pub unsafe fn sendmsg_zc(
    fd: TgtFd,
    msg: *const libc::msghdr,
    flags: i32,
    linked: bool,
) -> Result<SendZcOp, UblkError> {
    let op = MultiOp::submit(|key| {
        let sqe = with_tgt_fd!(fd, |f| opcode::SendMsgZc::new(f, msg)
            .flags(flags as u32)
            .build());
        let mut sqe = link_sqe(sqe, linked);
        // SENDMSG_ZC takes its zc flags in ioprio like SEND_ZC does; the
        // io-uring crate's SendMsgZc builder calls the field `ioprio`
        // rather than exposing a zc_flags() alias, so OR the bit in the
        // same way either name would land it.
        crate::override_sqe!(&mut sqe, ioprio, |=, SEND_ZC_REPORT_USAGE);
        sqe.user_data(key)
    })?;
    Ok(SendZcOp { op })
}

/// Build an `IORING_OP_URING_CMD` SQE with a 16-byte inline payload
/// (64-byte SQE, queue ring format).
#[inline]
pub(crate) fn uring_cmd16_sqe(file: TgtFd, cmd_op: u32, cmd: [u8; 16]) -> squeue::Entry {
    with_tgt_fd!(file, |fd| opcode::UringCmd16::new(fd, cmd_op)
        .cmd(cmd)
        .build())
}

/// Build an `IORING_OP_URING_CMD` SQE with an 80-byte inline payload
/// (128-byte SQE, control ring format).
pub(crate) fn uring_cmd80_sqe(fd: RawFd, cmd_op: u32, cmd: [u8; 80]) -> squeue::Entry128 {
    opcode::UringCmd80::new(types::Fd(fd), cmd_op)
        .cmd(cmd)
        .build()
}

/// `IORING_OP_URING_CMD` with a 16-byte inline payload on the queue ring
/// — the driver-command primitive for char devices (ublk io commands,
/// nvme passthrough, ...).
///
/// # Safety
///
/// Any memory the command payload references (embedded pointers the
/// driver dereferences) must remain valid until this op's CQE has been
/// reaped — same contract as [`read_at_raw`].
pub unsafe fn uring_cmd16(file: TgtFd, cmd_op: u32, cmd: [u8; 16]) -> Result<RawOp, UblkError> {
    submit_raw(uring_cmd16_sqe(file, cmd_op, cmd))
}

/// `IORING_OP_URING_CMD` with an 80-byte inline payload on the
/// thread-local control ring (128-byte SQEs) — the ublk control-command
/// primitive.
///
/// # Safety
///
/// Same contract as [`uring_cmd16`].
pub unsafe fn uring_cmd80(fd: RawFd, cmd_op: u32, cmd: [u8; 80]) -> Result<RawOp, UblkError> {
    let op = Op::submit_ctrl(
        |key| uring_cmd80_sqe(fd, cmd_op, cmd).user_data(key),
        Resources::None,
    )?;
    Ok(RawOp::new(op))
}

/// As [`uring_cmd80`], with `buf` owned by the op while the command is
/// in flight and handed back on completion — for commands whose payload
/// references caller memory (e.g. the unprivileged-mode dev-path
/// buffer), making them safe under future cancellation.
///
/// # Safety
///
/// Every pointer the command payload references must point into `buf`
/// (whose liveness the op guarantees) or stay valid until the CQE is
/// reaped, as for [`uring_cmd16`].
pub unsafe fn uring_cmd80_buf(
    fd: RawFd,
    cmd_op: u32,
    cmd: [u8; 80],
    buf: Box<[u8]>,
) -> Result<BufOp, UblkError> {
    let op = Op::submit_ctrl(
        |key| uring_cmd80_sqe(fd, cmd_op, cmd).user_data(key),
        Resources::Buffer(buf),
    )?;
    Ok(BufOp { op })
}

/// Wait on the control ring until `fd` reports one of `events` or
/// `timeout` passes (`POLL_ADD` linked to a `LINK_TIMEOUT`). Resolves with
/// the event mask, or `-ECANCELED` on timeout. A thread running async
/// control commands always has the control ring, and its park wakes on it.
pub(crate) fn ctrl_poll_timeout(
    fd: RawFd,
    events: u32,
    timeout: Duration,
) -> Result<RawOp, UblkError> {
    // Read by the kernel when the timeout is submitted; owned by the op.
    let ts = Box::new(
        types::Timespec::new()
            .sec(timeout.as_secs())
            .nsec(timeout.subsec_nanos()),
    );
    let ts_ptr: *const types::Timespec = &*ts;
    let op = Op::submit_ctrl_linked(
        |key| {
            [
                opcode::PollAdd::new(types::Fd(fd), events)
                    .build()
                    .flags(squeue::Flags::IO_LINK)
                    .user_data(key),
                opcode::LinkTimeout::new(ts_ptr)
                    .build()
                    .user_data(crate::op::IGNORE_USER_DATA),
            ]
        },
        Resources::Timespec(ts),
    )?;
    Ok(RawOp::new(op))
}

/// [`ctrl_poll_timeout`] for `POLLIN`, as `devwatch::retry_async`'s hook:
/// `None` if it cannot be submitted, else a future that is `false` only
/// if the poll failed (a timeout is not a failure).
pub(crate) fn ctrl_poll_readable(
    fd: RawFd,
    timeout: Duration,
) -> Option<impl Future<Output = bool>> {
    let op = ctrl_poll_timeout(fd, libc::POLLIN as u32, timeout).ok()?;
    Some(async move {
        let res = op.await;
        res >= 0 || res == -libc::ECANCELED
    })
}

/// Submit an arbitrary SQE on the queue ring — the escape hatch for
/// opcodes without a dedicated constructor. The entry's `user_data` is
/// overwritten with the op key.
///
/// The returned handle is single-shot: the SQE must produce exactly
/// one completion. Do not submit multishot opcodes (`.multi(true)`
/// poll/accept/recv, multishot timeouts -- use [`poll_multi`] /
/// [`timeout_multi`]; multishot accept and recv are not supported) or
/// two-CQE opcodes (`SendZc`/`SendMsgZc` — use [`send_zc`]/[`sendmsg_zc`])
/// through it: the first CQE resolves the
/// future and every later completion for the SQE is dropped (debug
/// builds assert).
///
/// # Safety
///
/// Every pointer the SQE carries must remain valid until the SQE's
/// *last* CQE has been reaped — same contract as [`read_at_raw`].
pub unsafe fn submit_sqe(sqe: squeue::Entry) -> Result<RawOp, UblkError> {
    submit_raw(sqe)
}

// These tests drive real devices through UblkRuntime.
#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use crate::runtime::UblkRuntime;
    use crate::UblkError;
    use io_uring::opcode;
    use std::time::{Duration, Instant};

    fn test_runtime() -> Result<UblkRuntime, UblkError> {
        crate::io::init_task_ring_default(64, 64)?;
        UblkRuntime::new()
    }

    /// A connected TCP loopback pair (SEND_ZC does not support AF_UNIX).
    fn socketpair() -> (std::net::TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let a = std::net::TcpStream::connect(addr).unwrap();
        let (b, _) = listener.accept().unwrap();
        (a, b)
    }

    /// A multishot timer under the real runtime: awaiting `next()` until
    /// the end yields every tick exactly once, however the park hook
    /// batches them.
    #[test]
    fn test_ops_timeout_multi() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        let ticks = rt.block_on(async {
            let mut t = timeout_multi(Duration::from_micros(200), 5)?;
            let mut total = 0;
            while let Some(item) = t.next().await {
                total += item?;
            }
            Ok::<u32, UblkError>(total)
        });
        match ticks {
            // No IORING_TIMEOUT_MULTISHOT before Linux 6.4.
            Err(e) if e.errno() == -libc::EINVAL => Ok(()),
            res => {
                assert_eq!(res?, 5);
                Ok(())
            }
        }
    }

    /// A multishot poll under the real runtime reports readiness of a
    /// written eventfd, keeps reporting after more writes, and is
    /// cancelled cleanly when dropped.
    #[test]
    fn test_ops_poll_multi() -> Result<(), UblkError> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

        let rt = test_runtime()?;
        let efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        assert!(efd >= 0);
        let efd = unsafe { OwnedFd::from_raw_fd(efd) };
        let write = |fd: &OwnedFd| {
            let one: u64 = 1;
            let n = unsafe { libc::write(fd.as_raw_fd(), &one as *const u64 as *const _, 8) };
            assert_eq!(n, 8);
        };
        rt.block_on(async {
            let mut p = poll_multi(TgtFd::Raw(efd.as_raw_fd()), libc::POLLIN as u32)?;
            for _ in 0..2 {
                write(&efd);
                let mask = p.next().await.expect("poll ended")?;
                assert_ne!(mask & libc::POLLIN as u32, 0);
            }
            Ok::<(), UblkError>(())
        })?;
        // Dropping the handle cancelled the poll; let the runtime reap it.
        rt.block_on(async {
            for _ in 0..100 {
                if !crate::reactor::has_pending_ops() {
                    break;
                }
                let _ = sleep(Duration::from_millis(1))?.await;
            }
            Ok::<(), UblkError>(())
        })?;
        assert!(!crate::reactor::has_pending_ops());
        Ok(())
    }

    /// The send result and the notification land in their own slots by
    /// what the CQE is (IORING_CQE_F_NOTIF), not by arrival order, and
    /// the copied bit is read from the notification.
    #[test]
    fn zc_fold_tells_the_notification_apart() {
        use crate::op::{InlineFold, Slots};
        // uapi values of IORING_CQE_F_MORE / IORING_CQE_F_NOTIF.
        let more = 1 << 1;
        let notif = 1 << 3;

        let mut s = Slots::default();
        assert!(ZcFold::on_cqe(&mut s, 4096, more, false));
        assert!(ZcFold::on_cqe(&mut s, NOTIF_ZC_COPIED, notif, false));
        assert_eq!(ZcFold::take_sent(&mut s), Some(4096));
        assert_eq!(ZcFold::take_sent(&mut s), None);
        assert_eq!(ZcFold::take_copied(&mut s), Some(true));

        // A notification never reorders into the send result's slot.
        let mut s = Slots::default();
        ZcFold::on_cqe(&mut s, 0, notif, false);
        assert_eq!(ZcFold::take_sent(&mut s), None);
        assert_eq!(ZcFold::take_copied(&mut s), Some(false));
    }

    /// Zero-copy send: both CQEs (send result + notification) must be
    /// consumed through the two-phase SendZcOp, and the payload must
    /// arrive intact.
    #[test]
    fn test_ops_send_zc() -> Result<(), UblkError> {
        use std::os::fd::AsRawFd;

        let rt = test_runtime()?;
        let (a, b) = socketpair();
        rt.block_on(async {
            let payload = b"zero copy payload".to_vec().into_boxed_slice();
            // SAFETY: `payload` outlives the notification await below.
            let mut op = unsafe {
                send_zc(
                    TgtFd::Raw(a.as_raw_fd()),
                    payload.as_ptr(),
                    payload.len() as u32,
                    0,
                    false,
                )
            }?;
            let sent = op.sent().await;
            assert_eq!(sent as usize, payload.len());
            // Loopback TCP sends usually fall back to copying; either
            // way, consume the notification CQE.
            let _copied = op.into_notif().await;

            let (res, rbuf) = recv(
                TgtFd::Raw(b.as_raw_fd()),
                vec![0u8; 64].into_boxed_slice(),
                0,
            )?
            .await;
            assert_eq!(res as usize, payload.len());
            assert_eq!(&rbuf[..res as usize], &payload[..]);
            Ok(())
        })
    }

    /// recv_fixed must land the data in the ring-registered buffer at
    /// the requested offset.
    #[test]
    fn test_ops_recv_fixed() -> Result<(), UblkError> {
        use std::os::fd::AsRawFd;

        let rt = test_runtime()?;
        let (a, b) = socketpair();

        // Register one 4k buffer with the task ring
        let buf = crate::helpers::IoBuf::<u8>::new(4096);
        let iovec = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: 4096,
        };
        crate::io::with_task_io_ring_mut(|ring| {
            // SAFETY: `buf` outlives the ring usage in this test.
            unsafe { ring.submitter().register_buffers(&[iovec]) }.map_err(UblkError::IOError)
        })?;

        rt.block_on(async {
            let msg = b"fixed landing";
            let sent = send(
                TgtFd::Raw(a.as_raw_fd()),
                msg.to_vec().into_boxed_slice(),
                0,
            )?
            .await;
            assert_eq!(sent.0 as usize, msg.len());

            // SAFETY: buffer 0 stays registered until after the await.
            let res = unsafe {
                recv_fixed(
                    TgtFd::Raw(b.as_raw_fd()),
                    0,
                    buf.as_mut_ptr() as u64 + 128,
                    msg.len() as u32,
                    libc::MSG_WAITALL,
                )
            }?
            .await;
            if res == -libc::EINVAL {
                // Registered-buffer recv needs a recent kernel
                println!("skipping recv_fixed test: kernel does not support it");
                return Ok(());
            }
            assert_eq!(res as usize, msg.len());
            assert_eq!(&buf.as_slice()[128..128 + msg.len()], &msg[..]);
            Ok(())
        })
    }

    /// Test submit_sqe with NOP operation
    #[test]
    fn test_ops_submit_sqe_nop() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        rt.block_on(async {
            let nop_sqe = opcode::Nop::new().build();
            // SAFETY: NOP references no memory.
            let result = unsafe { submit_sqe(nop_sqe) }?.await;
            assert_eq!(result, 0); // NOP should return 0
            Ok(())
        })
    }

    /// Test the ring timer
    #[test]
    fn test_ops_sleep() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        rt.block_on(async {
            let start = Instant::now();
            sleep(Duration::from_millis(100))?.await?;
            let elapsed = start.elapsed();

            // Timer should fire in approximately 100ms
            assert!(elapsed >= Duration::from_millis(90));
            assert!(elapsed <= Duration::from_millis(200));
            Ok(())
        })
    }

    /// An absolute timer wakes at its deadline, never before it.
    #[test]
    fn test_ops_sleep_until() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        rt.block_on(async {
            let deadline = Instant::now() + Duration::from_millis(100);
            sleep_until(deadline)?.await?;
            let woke = Instant::now();
            assert!(woke >= deadline, "woke {:?} early", deadline - woke);
            let late = woke - deadline;
            assert!(late < Duration::from_millis(50), "woke {late:?} late");
            Ok(())
        })
    }

    /// The deadline holds however long the SQE waits before the thread
    /// next enters the kernel: a relative timer would start counting
    /// only then, and wake a whole `busy` late.
    #[test]
    fn test_ops_sleep_until_ignores_submit_delay() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        rt.block_on(async {
            let deadline = Instant::now() + Duration::from_millis(150);
            let timer = sleep_until(deadline)?;
            let busy = Duration::from_millis(100);
            std::thread::sleep(busy);
            timer.await?;
            let late = Instant::now().saturating_duration_since(deadline);
            assert!(late < busy / 2, "woke {late:?} late");
            Ok(())
        })
    }

    /// A `sleep_until` timer whose CQE arrives before the deadline, as an
    /// absolute timeout can before Linux 7.1 in a time namespace whose
    /// clock runs behind the host's, waits out the rest.
    #[test]
    fn test_ops_sleep_until_rearms_an_early_timer() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        rt.block_on(async {
            let deadline = Instant::now() + Duration::from_millis(100);
            let early = Sleep {
                op: submit_timeout(Duration::from_millis(10), types::TimeoutFlags::empty())?,
                deadline: Some(deadline),
            };
            early.await?;
            let woke = Instant::now();
            assert!(woke >= deadline, "woke {:?} early", deadline - woke);
            Ok(())
        })
    }

    /// A deadline already past completes at once, as success.
    #[test]
    fn test_ops_sleep_until_past_deadline() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        rt.block_on(async {
            let start = Instant::now();
            sleep_until(start - Duration::from_millis(10))?.await?;
            let took = start.elapsed();
            assert!(took < Duration::from_millis(50), "took {took:?}");
            Ok(())
        })
    }

    /// Test multiple concurrent operations
    #[test]
    fn test_ops_concurrent() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        rt.block_on(async {
            let tasks: Vec<_> = (0..5)
                .map(|_| {
                    tokio::task::spawn_local(async {
                        let nop_sqe = opcode::Nop::new().build();
                        // SAFETY: NOP references no memory.
                        let result = unsafe { submit_sqe(nop_sqe) }.unwrap().await;
                        assert_eq!(result, 0);
                    })
                })
                .collect();
            for task in tasks {
                task.await.unwrap();
            }
        });
        Ok(())
    }

    /// Test error handling with an invalid operation
    #[test]
    fn test_ops_error_handling() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        rt.block_on(async {
            use io_uring::types::Fd;

            let close_sqe = opcode::Close::new(Fd(-1)).build();
            // SAFETY: CLOSE references no memory.
            let result = unsafe { submit_sqe(close_sqe) }?.await;
            // Close with invalid fd should return -EBADF (-9)
            assert_eq!(result, -9);
            Ok(())
        })
    }

    /// Test that read_at/write_at hand the buffer back
    #[test]
    fn test_ops_file_read_write() -> Result<(), UblkError> {
        let rt = test_runtime()?;
        let file = tempfile::NamedTempFile::new().map_err(UblkError::IOError)?;
        let fd = {
            use std::os::fd::AsRawFd;
            file.as_file().as_raw_fd()
        };
        rt.block_on(async move {
            let data = vec![0x5au8; 4096].into_boxed_slice();
            let (res, _buf) = write_at(TgtFd::Raw(fd), data, 0)?.await;
            assert_eq!(res, 4096);

            let (res, buf) = read_at(TgtFd::Raw(fd), vec![0u8; 4096].into_boxed_slice(), 0)?.await;
            assert_eq!(res, 4096);
            assert!(buf.iter().all(|b| *b == 0x5a));

            let res = fsync(TgtFd::Raw(fd), false)?.await;
            assert_eq!(res, 0);
            Ok(())
        })
    }

    /// With only a control ring (as `UblkCtrlAsync` runs), the linked
    /// timeout ends an idle poll on time, not at the 1 s park timeout.
    #[test]
    fn ctrl_poll_timeout_times_out() {
        let (rd, _wr) = std::os::unix::net::UnixStream::pair().unwrap();
        let start = Instant::now();
        let res = crate::test_helpers::ublk_block_on_ctrl(async {
            use std::os::fd::AsRawFd;
            ctrl_poll_timeout(
                rd.as_raw_fd(),
                libc::POLLIN as u32,
                Duration::from_millis(20),
            )
            .unwrap()
            .await
        });
        let took = start.elapsed();
        assert_eq!(res, -libc::ECANCELED);
        assert!(
            took >= Duration::from_millis(20) && took < Duration::from_millis(500),
            "{:?}",
            took
        );
    }

    /// The async devwatch wait over `ctrl_poll_timeout` wakes on the
    /// inotify event for a node another thread creates.
    #[test]
    fn ctrl_poll_timeout_drives_the_devwatch_wait() {
        use crate::devwatch::{retry_async, Attempt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        let p2 = path.clone();
        let creator = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            std::fs::write(&p2, b"").unwrap();
            Instant::now()
        });
        let tries = std::cell::Cell::new(0);
        let found = crate::test_helpers::ublk_block_on_ctrl(retry_async(
            &path,
            libc::IN_CREATE,
            Duration::from_secs(5),
            Duration::from_secs(5),
            || async {
                tries.set(tries.get() + 1);
                if path.exists() {
                    Attempt::Done(Instant::now())
                } else {
                    Attempt::Again(Instant::now())
                }
            },
            ctrl_poll_readable,
        ));
        let created = creator.join().unwrap();
        let late = found.duration_since(created);
        assert!(
            late < Duration::from_millis(50),
            "{:?} after the create",
            late
        );
        // The backoff timeouts fired in between: 1+1+2+...+100 ms.
        assert!((5..20).contains(&tries.get()), "{} tries", tries.get());
    }

    /// Events about other files add no tries to the async wait.
    #[test]
    fn ctrl_poll_readable_waits_through_other_events() {
        use crate::devwatch::{retry_async, Attempt};
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node");
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let (s2, other) = (stop.clone(), dir.path().join("other"));
        let churn = std::thread::spawn(move || {
            let mut n = 0u64;
            while !s2.load(Ordering::Relaxed) {
                std::fs::write(&other, b"").unwrap();
                std::fs::remove_file(&other).unwrap();
                n += 1;
            }
            n
        });
        let tries = std::cell::Cell::new(0);
        crate::test_helpers::ublk_block_on_ctrl(retry_async(
            &path,
            libc::IN_CREATE,
            Duration::from_millis(400),
            Duration::from_millis(100),
            || async {
                tries.set(tries.get() + 1);
                Attempt::Again(())
            },
            ctrl_poll_readable,
        ));
        stop.store(true, Ordering::Relaxed);
        let others = churn.join().unwrap();
        assert!(others > 100, "only {} other events", others);
        assert!(tries.get() < 20, "{} tries", tries.get());
    }
}
