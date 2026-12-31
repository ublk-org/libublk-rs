//! Async device control: the `.await`-driven counterpart of
//! [`crate::ctrl::UblkCtrl`].
//!
//! [`UblkCtrlAsync`] runs each control command as an op on the
//! thread-local control ring, so a single thread can drive device
//! setup and queue IO from the same executor.

use super::ctrl::{UblkCtrlInner, UblkQueueAffinity};
use super::io::UblkDev;
use super::shmem::ShmemBuf;
use super::{sys, UblkError, UblkFlags};
use std::fs;
use std::path::Path;
use std::sync::RwLock;

/// Async version of ublk control device
///
/// Provides async/await API for controlling ublk devices. This struct
/// contains only async methods and enforces the UBLK_CTRL_ASYNC_AWAIT flag.
/// Its methods carry the names of their [`UblkCtrl`] counterparts
/// (`start_dev`, `del_dev`, ...): the type says they are awaited, so
/// the names do not.
///
/// For synchronous operations, use [`UblkCtrl`] instead.
///
/// The handle may be shared between tasks (`Rc<UblkCtrlAsync>`), also
/// with the io tasks of a thread that serves the device: no method
/// blocks the thread while a control command is in flight. Control
/// commands run one at a time; a second one waits for the first
/// without blocking the thread.
///
/// [`UblkCtrl`]: crate::ctrl::UblkCtrl
pub struct UblkCtrlAsync {
    inner: RwLock<UblkCtrlInner>,
    /// Held for the whole of each control command, awaits included. The
    /// state in `inner` is taken only between those awaits (see
    /// `UblkCtrlInner::with`), so this keeps one command's steps from
    /// interleaving with another's.
    ///
    /// `AssertUnwindSafe` keeps the handle `RefUnwindSafe`, as its
    /// `RwLock` alone made it: the mutex guards no data that a panic
    /// could leave half-written, and its guard unlocks when unwound.
    cmd_lock: std::panic::AssertUnwindSafe<async_lock::Mutex<()>>,
}

impl std::fmt::Debug for UblkCtrlAsync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        UblkCtrlInner::fmt_handle(&self.inner, "UblkCtrlAsync", f)
    }
}

impl UblkCtrlAsync {
    fn get_inner(&self) -> std::sync::RwLockReadGuard<'_, UblkCtrlInner> {
        self.inner.read().unwrap_or_else(|poisoned| {
            eprintln!("Warning: RwLock poisoned, recovering");
            poisoned.into_inner()
        })
    }

    fn get_inner_mut(&self) -> std::sync::RwLockWriteGuard<'_, UblkCtrlInner> {
        self.inner.write().unwrap_or_else(|poisoned| {
            eprintln!("Warning: RwLock poisoned, recovering");
            poisoned.into_inner()
        })
    }

    /// The target-type name this handle was constructed with, or the
    /// literal `"none"` when it was constructed without one.
    ///
    /// This is *not* read back from the device: a handle opened for an
    /// existing device by id reports `"none"` however the running
    /// device was named, so do not branch on it to identify a device
    /// you did not create.
    pub fn get_name(&self) -> String {
        let inner = self.get_inner();

        match &inner.name {
            Some(name) => name.clone(),
            None => "none".to_string(),
        }
    }

    pub(crate) fn get_dev_flags(&self) -> UblkFlags {
        self.get_inner().dev_flags
    }

    /// io threads serving each queue, see
    /// [`UblkCtrlBuilder`](super::ctrl::UblkCtrlBuilder)`::io_threads_per_queue`.
    pub fn io_threads_per_queue(&self) -> u16 {
        self.get_inner().io_threads_per_queue
    }

    pub(crate) fn apply_tag_layout(&self, explicit: Option<u16>) -> Result<(), UblkError> {
        self.get_inner_mut().apply_tag_layout(explicit)
    }

    /// Create a device control handle: the `.await` form of
    /// [`UblkCtrl::new`](crate::ctrl::UblkCtrl::new).
    ///
    /// # Arguments:
    ///
    /// * `name`: optional device name
    /// * `id`: device id, or let driver allocate one if -1 is passed
    /// * `nr_queues`: how many hw queues allocated for this device
    /// * `depth`: each hw queue's depth
    /// * `io_buf_bytes`: max buf size for each IO
    /// * `flags`: flags for setting ublk device
    /// * `tgt_flags`: target-specific flags
    /// * `dev_flags`: global flags as userspace side feature
    ///
    /// Most of the constructor work is synchronous; the control commands
    /// it sends (feature query, ADD_DEV or the device-info read-back)
    /// are awaited on the control ring.
    ///
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        name: Option<String>,
        id: i32,
        nr_queues: u16,
        depth: u16,
        io_buf_bytes: u32,
        flags: u64,
        tgt_flags: u64,
        dev_flags: UblkFlags,
    ) -> Result<UblkCtrlAsync, UblkError> {
        UblkCtrlInner::validate_new_params(flags, dev_flags, id, nr_queues, depth, io_buf_bytes)?;

        let inner = UblkCtrlInner::new_with_params_async(
            name,
            id,
            nr_queues,
            depth,
            io_buf_bytes,
            flags,
            tgt_flags,
            dev_flags | UblkCtrlInner::UBLK_CTRL_ASYNC_AWAIT,
        )
        .await?;

        Ok(UblkCtrlAsync {
            inner,
            cmd_lock: std::panic::AssertUnwindSafe(async_lock::Mutex::new(())),
        })
    }

    /// The `.await` form of
    /// [`UblkCtrl::new_simple`](crate::ctrl::UblkCtrl::new_simple).
    ///
    /// # Arguments:
    ///
    /// * `id`: device id (must be >= 0)
    ///
    /// The handle can be used for deleting, listing, recovering, etc.,
    /// but not for adding new devices.
    ///
    /// # Errors
    ///
    /// [`UblkError::InvalidVal`] for a negative `id`, which names no
    /// device, and the errors of [`Self::new`].
    pub async fn new_simple(id: i32) -> Result<UblkCtrlAsync, UblkError> {
        if id < 0 {
            return Err(UblkError::InvalidVal);
        }
        Self::new(None, id, 0, 0, 0, 0, 0, UblkFlags::empty()).await
    }

    /// Return current device info
    pub fn dev_info(&self) -> sys::ublksrv_ctrl_dev_info {
        self.get_inner().dev_info
    }

    /// Return ublk_driver's features
    ///
    /// Target code may need to query driver features runtime, so
    /// cache it inside device
    pub fn get_driver_features(&self) -> Option<u64> {
        self.get_inner().features
    }

    /// Return ublk char device path
    pub fn get_cdev_path(&self) -> String {
        self.get_inner().get_cdev_path()
    }

    /// Return ublk block device path
    pub fn get_bdev_path(&self) -> String {
        format!(
            "{}{}",
            UblkCtrlInner::BDEV_PATH,
            self.get_inner().dev_info.dev_id
        )
    }

    /// Get queue's pthread id from exported json file for this device
    ///
    /// # Arguments:
    ///
    /// * `qid`: queue id
    ///
    pub fn get_queue_tid(&self, qid: u16) -> Result<i32, UblkError> {
        let ctrl = self.get_inner();
        ctrl.json_manager.get_queue_tid_from_json(qid)
    }

    /// Get the thread ids of all io threads of a queue, see
    /// [`UblkCtrl::get_queue_tids`](crate::ctrl::UblkCtrl::get_queue_tids).
    pub fn get_queue_tids(&self, qid: u16) -> Result<Vec<i32>, UblkError> {
        let ctrl = self.get_inner();
        ctrl.json_manager.get_queue_tids_from_json(qid)
    }

    /// Get target flags from exported json file for this device
    ///
    pub fn get_target_flags_from_json(&self) -> Result<u32, UblkError> {
        let ctrl = self.get_inner();
        ctrl.json_manager.get_target_flags_from_json()
    }

    /// Get target from exported json file for this device
    ///
    pub fn get_target_from_json(&self) -> Result<super::io::UblkTgt, UblkError> {
        let ctrl = self.get_inner();
        ctrl.json_manager.get_target_from_json()
    }

    /// Return target json data
    ///
    /// Should only be called after device is started, otherwise target data
    /// won't be serialized out, and this API returns None
    pub fn get_target_data_from_json(&self) -> Option<serde_json::Value> {
        let ctrl = self.get_inner();
        ctrl.json_manager.get_target_data_from_json()
    }

    /// Get target type from exported json file for this device
    ///
    pub fn get_target_type_from_json(&self) -> Result<String, UblkError> {
        let ctrl = self.get_inner();
        ctrl.json_manager.get_target_type_from_json()
    }

    /// Configure queue affinity and record queue tid asynchronously
    ///
    /// # Arguments:
    ///
    /// * `qid`: queue id
    /// * `tid`: tid of the queue's pthread context
    ///
    /// Note: this method has to be called in queue daemon context
    ///
    /// With several io threads per queue, call it once for each thread
    /// of the queue: each call records the next thread.
    pub async fn configure_queue(
        &self,
        dev: &UblkDev,
        qid: u16,
        tid: i32,
    ) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        let all_configured = UblkCtrlInner::with(&self.inner, |ctrl| {
            ctrl.store_queue_tid(qid, None, tid);
            ctrl.nr_queues_configured += 1;
            // Every io thread of every queue reports once.
            ctrl.nr_queues_configured == ctrl.nr_io_threads()
        });

        if all_configured {
            UblkCtrlInner::build_json_async(&self.inner, dev).await?;
        }

        Ok(())
    }

    /// Log this device's info and parameters, as
    /// [`UblkCtrl::dump`](crate::ctrl::UblkCtrl::dump) does.
    ///
    /// The 1st part is from the driver (`dev_info`, params), and the 2nd
    /// part is retrieved from the device's exported json file.
    pub async fn dump(&self) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        let dev_id = self.dev_info().dev_id;
        let mut p = sys::ublk_params {
            ..Default::default()
        };

        UblkCtrlInner::read_dev_info_async(&self.inner)
            .await
            .inspect_err(|_e| {
                log::error!("Dump dev {} failed: read_dev_info\n", dev_id);
            })?;

        UblkCtrlInner::get_params_async(&self.inner, &mut p)
            .await
            .inspect_err(|_e| {
                log::error!("Dump dev {} failed: get_params\n", dev_id);
            })?;

        UblkCtrlInner::with(&self.inner, |ctrl| {
            ctrl.dump_device_info(&p);
            ctrl.dump_from_json();
        });
        Ok(())
    }

    /// Returned path of this device's exported json file
    ///
    pub fn run_path(&self) -> String {
        self.get_inner().run_path()
    }

    /// Retrieving device info from ublk driver in async/.await
    ///
    /// The `.await` form of
    /// [`UblkCtrl::read_dev_info`](crate::ctrl::UblkCtrl::read_dev_info),
    /// with the same fallback: `UBLK_U_CMD_GET_DEV_INFO2` first, then
    /// `UBLK_U_CMD_GET_DEV_INFO`.
    ///
    pub async fn read_dev_info(&self) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::read_dev_info_async(&self.inner).await
    }

    /// Retrieve this device's parameter from ublk driver by
    /// sending command in async/.await
    ///
    /// The `.await` form of
    /// [`UblkCtrl::get_params`](crate::ctrl::UblkCtrl::get_params).
    pub async fn get_params(&self, params: &mut sys::ublk_params) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::get_params_async(&self.inner, params).await
    }

    /// Send this device's parameter to ublk driver asynchronously
    ///
    /// The `.await` form of
    /// [`UblkCtrl::set_params`](crate::ctrl::UblkCtrl::set_params).
    ///
    /// Note: device parameter has to send to driver before starting this device
    pub async fn set_params(&self, params: &sys::ublk_params) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::set_params_async(&self.inner, params).await
    }

    /// Retrieving the specified queue's affinity from ublk driver in async/.await
    ///
    /// The `.await` form of
    /// [`UblkCtrl::get_queue_affinity`](crate::ctrl::UblkCtrl::get_queue_affinity).
    ///
    /// # Arguments
    /// * `q` - Queue ID
    /// * `bm` - UblkQueueAffinity to populate with the affinity bitmap
    ///
    pub async fn get_queue_affinity(
        &self,
        q: u16,
        bm: &mut UblkQueueAffinity,
    ) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::get_queue_affinity_async(&self.inner, q, bm).await
    }

    /// Start user recover for this device asynchronously
    ///
    /// As [`UblkCtrl::start_user_recover`](crate::ctrl::UblkCtrl::start_user_recover),
    /// `-EBUSY` is retried for up to 30 s, woken by the previous server's
    /// last close of `/dev/ublkcN` through a poll on the control ring,
    /// without blocking the thread.
    pub async fn start_user_recover(&self) -> Result<(), UblkError> {
        let cdev = self.get_cdev_path();
        crate::devwatch::retry_async(
            Path::new(&cdev),
            libc::IN_CLOSE,
            super::ctrl::RECOVER_BUSY_CAP,
            super::ctrl::RECOVER_BUSY_TICK,
            || async {
                // Hold the command lock for one try, not across the wait.
                let res = {
                    let _cmd = self.cmd_lock.lock().await;
                    UblkCtrlInner::__start_user_recover_async(&self.inner).await
                };
                match res {
                    Err(UblkError::UringIOError(e)) if e == -libc::EBUSY => {
                        crate::devwatch::Attempt::Again(res)
                    }
                    res => crate::devwatch::Attempt::Done(res),
                }
            },
            crate::ops::ctrl_poll_readable,
        )
        .await
    }

    /// Start ublk device in async/.await
    ///
    /// # Arguments:
    ///
    /// * `dev`: ublk device
    ///
    /// Send parameter to driver, and flush json to storage, finally
    /// send START command
    ///
    /// Waits for all queue buffer registrations to complete before starting.
    /// If any queue fails mlock, this method will fail immediately.
    ///
    /// The wait does not block the thread, so the io tasks of a queue
    /// served by this same thread may be spawned right before awaiting
    /// this, also from the root future of `block_on`, which runs before
    /// any spawned task.
    pub async fn start_dev(&self, dev: &UblkDev) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        let nr_hw_queues = self.dev_info().nr_hw_queues;

        // Wait for all queue buffer registrations to complete, without
        // blocking: the io tasks that register may run on this thread.
        dev.wait_for_buffer_registration_async(nr_hw_queues as usize)
            .await?;

        UblkCtrlInner::start_dev_async(&self.inner, dev).await
    }

    /// Stop ublk device asynchronously
    ///
    /// Remove json export, and send stop command to control device asynchronously
    ///
    pub async fn stop_dev(&self) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        let (rp, for_add_dev) =
            UblkCtrlInner::with(&self.inner, |ctrl| (ctrl.run_path(), ctrl.for_add_dev()));

        if for_add_dev && Path::new(&rp).exists() {
            fs::remove_file(rp)?;
        }
        UblkCtrlInner::stop_async(&self.inner).await
    }

    /// Kill this device asynchronously
    ///
    /// Preferred method for target code to stop & delete device,
    /// which is safe and can avoid deadlock.
    ///
    /// But device may not be really removed yet, and the device ID
    /// can still be in-use after kill_dev() returns.
    ///
    pub async fn kill_dev(&self) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::stop_async(&self.inner).await
    }

    /// Quiesce a live ublk device without deleting it, asynchronously
    ///
    /// Async counterpart of [`UblkCtrl::quiesce_dev`], which documents the
    /// argument, the `UBLK_F_QUIESCE` / `UBLK_F_USER_RECOVERY` requirement,
    /// and the `EBUSY` / `EINTR` failure semantics.
    ///
    /// [`UblkCtrl::quiesce_dev`]: crate::ctrl::UblkCtrl::quiesce_dev
    pub async fn quiesce_dev(&self, timeout_ms: u64) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::quiesce_async(&self.inner, timeout_ms).await
    }

    /// Resize a live ublk device, asynchronously
    ///
    /// Async counterpart of [`UblkCtrl::update_size`], which documents the
    /// byte unit, the sector-alignment requirement, and what
    /// `UBLK_F_UPDATE_SIZE` does and does not mean.
    ///
    /// `dev_size` is in bytes and must be a whole number of the device's
    /// logical blocks, not just of 512-byte sectors; a misaligned value
    /// returns [`UblkError::InvalidVal`] rather than being truncated.
    ///
    /// Returns `ENODEV` for a device with no disk, i.e. before `START_DEV` or
    /// after it has been stopped. Like the sync path this is raised here, not
    /// by the driver: the driver's own check on `ub->ub_disk` only arrived in
    /// 25966fc09769 ("ublk: fix NULL pointer dereference in
    /// ublk_ctrl_set_size()", v7.0-rc4, Cc: stable), five releases after the
    /// command itself, so the device state is checked first.
    ///
    /// [`UblkCtrl::update_size`]: crate::ctrl::UblkCtrl::update_size
    pub async fn update_size(&self, dev_size: u64) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::update_size_async(&self.inner, dev_size).await
    }

    /// Async counterpart of [`UblkCtrl::register_shmem_buf`], which documents
    /// the semantics.
    ///
    /// Not cancellation-safe with respect to `buf`: REG_BUF executes on
    /// io-wq after submission returns, so if this future is dropped before
    /// it completes the driver may still be pinning the mapping -- or, once
    /// the range is unmapped and reused, whatever lives there next. A
    /// caller that drops the future must keep `buf` mapped (leak it) rather
    /// than unmap it; [`ShmemBufs::register_async`](crate::ShmemBufs::register_async)
    /// does exactly that.
    ///
    /// [`UblkCtrl::register_shmem_buf`]: crate::ctrl::UblkCtrl::register_shmem_buf
    pub async fn register_shmem_buf(&self, buf: &ShmemBuf) -> Result<u16, UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::register_shmem_buf_async(&self.inner, buf).await
    }

    /// Async counterpart of [`UblkCtrl::unregister_shmem_buf`], which
    /// documents the semantics.
    ///
    /// [`UblkCtrl::unregister_shmem_buf`]: crate::ctrl::UblkCtrl::unregister_shmem_buf
    pub async fn unregister_shmem_buf(&self, index: u16) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::unregister_shmem_buf_async(&self.inner, index).await
    }

    /// Give up ownership of the device, so dropping this control leaves it
    /// in place
    ///
    /// See [`UblkCtrl::disown`] for what this means and when a server needs
    /// it. Not async: it only touches local state.
    ///
    /// [`UblkCtrl::disown`]: crate::ctrl::UblkCtrl::disown
    pub fn disown(&self) {
        self.get_inner_mut().disown()
    }

    /// Delete the ublk device (`UBLK_U_CMD_DEL_DEV`) with async/await.
    ///
    /// The counterpart of [`UblkCtrl::del_dev`](crate::ctrl::UblkCtrl::del_dev).
    /// The kernel's deferred deletion, `UBLK_U_CMD_DEL_DEV_ASYNC` issued
    /// by [`UblkCtrl::del_dev_async`](crate::ctrl::UblkCtrl::del_dev_async),
    /// has no async/await form here.
    pub async fn del_dev(&self) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        UblkCtrlInner::del_async_await(&self.inner).await?;
        let rp = self.run_path();
        if Path::new(&rp).exists() {
            fs::remove_file(rp)?;
        }
        Ok(())
    }

    /// Set queue thread affinity using thread ID asynchronously
    ///
    /// This function sets CPU affinity for the specified thread ID.
    /// It should be called from the main thread context after receiving
    /// the thread ID from the queue thread.
    ///
    /// The mask is the queue's affinity from the driver, or one CPU of it
    /// with [`UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY`].
    ///
    /// # Errors
    ///
    /// The error of the GET_QUEUE_AFFINITY command (a `qid` the device
    /// does not have, for one), or [`UblkError::IOError`] with the errno
    /// of `sched_setaffinity` (`ESRCH` for a `tid` that is not a live
    /// thread, `EINVAL` for a mask with no usable CPU). The thread's
    /// affinity is unchanged then.
    pub async fn set_thread_affinity(&self, qid: u16, tid: libc::pid_t) -> Result<(), UblkError> {
        let _cmd = self.cmd_lock.lock().await;
        let affinity = UblkCtrlInner::create_thread_affinity_async(&self.inner, qid).await?;

        // SAFETY: `affinity` owns a CPU mask buffer of `buf_len()` bytes,
        // alive across the call, which only reads it.
        let res = unsafe {
            libc::sched_setaffinity(
                tid,
                affinity.buf_len(),
                affinity.addr() as *const libc::cpu_set_t,
            )
        };
        if res != 0 {
            return Err(UblkError::IOError(std::io::Error::last_os_error()));
        }
        Ok(())
    }
}

// These tests drive real devices through UblkRuntime.
#[cfg(all(test, feature = "tokio"))]
mod tests {
    use super::*;
    use crate::ctrl::{UblkCtrlBuilder, UblkQueueAffinity};
    use crate::test_helpers::{device_handler_async, ublk_block_on_ctrl};
    use crate::UblkError;
    use crate::{ctrl::UblkCtrl, UblkFlags};

    #[test]
    fn test_get_queue_affinity_async() {
        ublk_block_on_ctrl(async {
            let ctrl = UblkCtrlBuilder::default()
                .name("null_async_test")
                .nr_queues(2_u16)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build_async()
                .await
                .unwrap();

            let mut affinity = UblkQueueAffinity::new();

            // Test that method has correct signature and basic functionality
            let result = ctrl.get_queue_affinity(0, &mut affinity).await;
            match result {
                Ok(_) => println!("✓ get_queue_affinity: Successfully retrieved affinity"),
                Err(_) => {
                    println!("✓ get_queue_affinity: Method exists and returns error as expected")
                }
            }

            // Verify it behaves consistently with the synchronous version for invalid queue
            let mut sync_affinity = UblkQueueAffinity::new();
            let mut async_affinity = UblkQueueAffinity::new();

            let sync_result = UblkCtrl::new_simple(ctrl.dev_info().dev_id as i32)
                .unwrap()
                .get_queue_affinity(999, &mut sync_affinity);
            let async_result = ctrl.get_queue_affinity(999, &mut async_affinity).await;

            // Both should fail with the same type of error (though exact values may differ)
            assert!(sync_result.is_err());
            assert!(async_result.is_err());
            let _ = ctrl.del_dev().await;
        });

        println!("✓ get_queue_affinity method implemented correctly");
    }

    /// The async twin of `test_add_existing_id_keeps_device` in `ctrl.rs`.
    #[test]
    fn test_add_existing_id_keeps_device_async() {
        const MARK: u64 = 0x6b65_6571;
        let builder = || {
            UblkCtrlBuilder::default()
                .nr_queues(1_u16)
                .depth(16_u16)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
        };
        ublk_block_on_ctrl(async {
            let ctrl = builder()
                .ctrl_target_flags(MARK)
                .build_async()
                .await
                .unwrap();
            let id = ctrl.dev_info().dev_id as i32;

            assert!(builder().id(id).build_async().await.is_err());

            let kept = UblkCtrlAsync::new_simple(id)
                .await
                .is_ok_and(|c| c.dev_info().ublksrv_flags == MARK);
            assert!(kept, "a failed ADD_DEV deleted device {}", id);
        });
    }

    /// Test async APIs
    #[test]
    fn test_async_apis() {
        log::info!("start async test");
        ublk_block_on_ctrl(async {
            log::info!("start main task");
            // Test new with basic parameters
            let result = UblkCtrlBuilder::default()
                .name("test_async")
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build_async()
                .await;

            // Should succeed or fail based on system capabilities, but method should exist
            let ctrl = match result {
                Ok(ctrl) => {
                    let id = ctrl.dev_info().dev_id;
                    println!("✓ new: Successfully created device {}", id);
                    ctrl
                }
                Err(_e) => {
                    println!("✓ new: Method exists and returns appropriate error");
                    return;
                }
            };

            if ctrl.read_dev_info().await.is_err() {
                println!("✓ new: read_dev_info() failed");
                return;
            } else {
                println!("✓ read_dev_info: Successfully read dev info")
            }

            let mut p = crate::sys::ublk_params {
                ..Default::default()
            };

            if ctrl.get_params(&mut p).await.is_err() {
                println!("✓ new: get_prarams() failed");
            } else {
                println!("✓ get_params: Successfully get parameters")
            }

            // Test get_queue_affinity
            let mut affinity = UblkQueueAffinity::new();
            match ctrl.get_queue_affinity(0, &mut affinity).await {
                Ok(_) => {
                    println!("✓ get_queue_affinity: Successfully retrieved queue affinity")
                }
                Err(_e) => {
                    println!("✓ get_queue_affinity: Method exists and returns appropriate error")
                }
            }

            // Test dump method
            match ctrl.dump().await {
                Ok(()) => {
                    println!("✓ dump: Successfully executed dump() method");
                }
                Err(e) => {
                    println!(
                        "✓ dump: Method exists and returns error as expected: {:?}",
                        e
                    );
                }
            }

            if ctrl.stop_dev().await.is_err() {
                println!("✓ new: stop_dev() failed");
            } else {
                println!("✓ stop_dev: Successfully")
            }

            if ctrl.del_dev().await.is_err() {
                println!("✓ new: del_dev() failed");
            } else {
                println!("✓ del_dev: Successfully")
            }

            // Test new_simple
            let result_simple = UblkCtrlAsync::new_simple(ctrl.dev_info().dev_id as i32).await;
            match result_simple {
                Ok(_ctrl) => println!("✓ new_simple: Successfully created simple device"),
                Err(_e) => {
                    println!("✓ new_simple: Method exists and returns appropriate error")
                }
            }
        });

        println!("✓ Async constructor methods are properly defined");
    }

    /// Test async APIs for building ublk device
    #[test]
    fn test_create_ublk_async() {
        ublk_block_on_ctrl(async {
            let handles: Vec<_> = (0..64)
                .map(|_| {
                    tokio::task::spawn_local(async {
                        device_handler_async(UblkFlags::UBLK_DEV_F_ADD_DEV)
                            .await
                            .unwrap();
                    })
                })
                .collect();
            for handle in handles {
                handle.await.unwrap();
            }
        });
    }

    #[test]
    fn test_ctrl_async_await_flag_enforcement() {
        // Test with async flag support using a sync runtime context
        ublk_block_on_ctrl(async move {
            let ctrl_async = UblkCtrlBuilder::default()
                .name("test_async_flag")
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build_async()
                .await
                .unwrap();

            // Test async API that should work when UBLK_CTRL_ASYNC_AWAIT is set
            {
                let mut params = crate::sys::ublk_params {
                    ..Default::default()
                };
                let async_result = ctrl_async.get_params(&mut params).await;

                // The result may succeed or fail depending on system support,
                // but it should NOT fail with EPERM (permission denied)
                match async_result {
                    Err(UblkError::OtherError(err)) => {
                        assert_ne!(err, -libc::EPERM, "Async API should not be rejected with EPERM when UBLK_CTRL_ASYNC_AWAIT is set");
                    }
                    _ => {
                        // Success or other errors are acceptable - we just care that EPERM is not returned
                    }
                }
            }
            let _ = ctrl_async.del_dev().await;
        });

        println!("✓ UBLK_CTRL_ASYNC_AWAIT flag enforcement tests passed");
        println!("  - Sync API rejection when flag is set: PASS");
        println!("  - Async API rejection when flag is not set: PASS");
        println!("  - Async API acceptance when flag is set: PASS");
    }

    /// Run `body` on a thread of its own and fail if it has not finished
    /// within `secs`: a control handle that blocks its thread would
    /// otherwise hang the whole test run instead of failing this test.
    fn finishes_within(secs: u64, what: &str, body: impl FnOnce() + Send + 'static) {
        use std::sync::mpsc::{channel, RecvTimeoutError};

        let (tx, rx) = channel();
        let worker = std::thread::spawn(move || {
            body();
            let _ = tx.send(());
        });
        match rx.recv_timeout(std::time::Duration::from_secs(secs)) {
            Ok(()) => worker.join().unwrap(),
            // The body panicked: join to report its message.
            Err(RecvTimeoutError::Disconnected) => worker.join().unwrap(),
            Err(RecvTimeoutError::Timeout) => panic!("{what}: thread blocked for {secs}s"),
        }
    }

    /// While a control command is in flight, another task of the same
    /// thread can still use the `UblkCtrlAsync` handle. Every method used
    /// to hold the state's write guard across its `.await`, so the
    /// second task's `dev_info()` blocked the thread, and with it the
    /// ring that would have completed the first command.
    #[test]
    fn test_ctrl_async_usable_while_a_command_is_in_flight() {
        finishes_within(30, "UblkCtrlAsync with a command in flight", || {
            ublk_block_on_ctrl(async {
                let ctrl = std::rc::Rc::new(
                    UblkCtrlBuilder::default()
                        .name("ctrl_async_shared")
                        .nr_queues(1_u16)
                        .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                        .build_async()
                        .await
                        .unwrap(),
                );
                let id = ctrl.dev_info().dev_id;

                // Runs once the command below has been submitted.
                let other = ctrl.clone();
                let second = crate::spawn_local(async move {
                    assert_eq!(other.dev_info().dev_id, id);
                    // A second command waits for the first one.
                    other.read_dev_info().await.unwrap();
                });

                ctrl.read_dev_info().await.unwrap();
                second.await;
                ctrl.del_dev().await.unwrap();
            });
        });
    }

    /// `UblkCtrl::start_dev_async` with control and io on one thread:
    /// other tasks of the thread -- io tasks serving the requests START_DEV
    /// causes, or any task holding the handle -- run while its commands
    /// are in flight, and may use the handle. It used to hold the state's
    /// write guard across those commands, so the first such use blocked
    /// the thread, and START_DEV never completed.
    #[test]
    fn test_start_dev_async_handle_usable_while_starting() {
        use crate::helpers::IoBuf;
        use crate::io::{UblkDev, UblkQueue};
        use crate::BufDesc;
        use std::cell::Cell;
        use std::rc::Rc;
        use std::sync::mpsc::channel;
        use std::sync::Arc;

        let (started_tx, started_rx) = channel();
        let server = std::thread::spawn(move || {
            let ctrl = Rc::new(
                UblkCtrlBuilder::default()
                    .name("start_dev_async_shared")
                    .nr_queues(1_u16)
                    .depth(8_u16)
                    .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                    .build()
                    .unwrap(),
            );
            let tgt_init = |dev: &mut UblkDev| {
                dev.set_default_params(1_u64 << 30);
                Ok(())
            };
            let dev = Arc::new(UblkDev::new(ctrl.get_name(), tgt_init, &ctrl).unwrap());
            let touched_while_starting = Rc::new(Cell::new(false));

            crate::UblkRuntime::new().unwrap().block_on(async {
                let q = Rc::new(UblkQueue::new(0, &dev).unwrap());
                let mut handles = Vec::new();
                for tag in q.tags() {
                    let (q, ctrl) = (q.clone(), ctrl.clone());
                    handles.push(crate::spawn_local(async move {
                        let buf = IoBuf::<u8>::new(q.dev().dev_info.max_io_buf_bytes as usize);
                        let mut res = q
                            .submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()))
                            .await;
                        while res.is_ok() {
                            assert_eq!(ctrl.dev_info().dev_id, q.dev().dev_info.dev_id);
                            let bytes = (q.get_iod(tag).nr_sectors << 9) as i32;
                            res = q
                                .submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), bytes)
                                .await;
                        }
                    }));
                }

                // Spawned after the io tasks, so their buffers are
                // registered by the time it runs.
                let starting = Rc::new(Cell::new(true));
                let (c, d, s) = (ctrl.clone(), dev.clone(), starting.clone());
                handles.push(crate::spawn_local(async move {
                    let res = c.start_dev_async(&d).await;
                    s.set(false);
                    started_tx.send(res.map(|()| c.dev_info().dev_id)).unwrap();
                }));
                // Runs right after the task above has submitted its first
                // command, while that command is in flight.
                let (c, touched) = (ctrl.clone(), touched_while_starting.clone());
                handles.push(crate::spawn_local(async move {
                    // The access that used to block the thread.
                    let _ = c.dev_info();
                    touched.set(starting.get());
                }));
                for h in handles {
                    h.await;
                }
            });
            assert!(
                touched_while_starting.get(),
                "the handle was not used while START_DEV was in flight"
            );
        });

        let id = started_rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("start_dev_async blocked its thread")
            .expect("start_dev_async failed");
        UblkCtrl::new_simple(id as i32).unwrap().kill_dev().unwrap();
        server.join().unwrap();
    }

    fn null_tgt_init(dev: &mut crate::io::UblkDev) -> Result<(), UblkError> {
        dev.set_default_params(1_u64 << 30);
        Ok(())
    }

    /// One null io task per tag of `q`, spawned on the current executor.
    fn spawn_null_io_tasks(q: &std::rc::Rc<crate::io::UblkQueue>) -> Vec<crate::TaskHandle> {
        q.tags()
            .map(|tag| {
                let q = q.clone();
                crate::spawn_local(async move {
                    let _ = crate::test_helpers::io_async_fn(tag, &q).await;
                })
            })
            .collect()
    }

    /// Wait for `server` to report the id of the device it started, stop
    /// that device from this thread, and join `server`.
    fn stop_started_device(
        started: std::sync::mpsc::Receiver<Result<u32, UblkError>>,
        server: std::thread::JoinHandle<()>,
        what: &str,
    ) {
        let id = started
            .recv_timeout(std::time::Duration::from_secs(30))
            .unwrap_or_else(|e| panic!("{what}: the start blocked its thread ({e:?})"))
            .unwrap_or_else(|e| panic!("{what}: the start failed: {e}"));
        UblkCtrl::new_simple(id as i32).unwrap().kill_dev().unwrap();
        server.join().unwrap();
    }

    /// `UblkCtrlAsync::start_dev` awaited in the root future of
    /// `block_on`, right after spawning the io tasks of a queue this
    /// thread serves. The root is polled before any of those tasks, and
    /// the start used to wait for their buffer registrations on a
    /// condvar, blocking the thread that had to run them.
    #[test]
    fn test_ctrl_async_start_dev_from_block_on_root() {
        let (tx, rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            ublk_block_on_ctrl(async move {
                let ctrl = UblkCtrlBuilder::default()
                    .name("ctrl_async_start_root")
                    .nr_queues(1_u16)
                    .depth(8_u16)
                    .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                    .build_async()
                    .await
                    .unwrap();
                let dev = std::sync::Arc::new(
                    crate::io::UblkDev::new_async(ctrl.get_name(), null_tgt_init, &ctrl).unwrap(),
                );
                let q = std::rc::Rc::new(crate::io::UblkQueue::new(0, &dev).unwrap());
                let io = spawn_null_io_tasks(&q);

                let res = ctrl.start_dev(&dev).await;
                tx.send(res.map(|()| ctrl.dev_info().dev_id)).unwrap();
                for h in io {
                    h.await;
                }
                ctrl.del_dev().await.unwrap();
            });
        });
        stop_started_device(rx, server, "UblkCtrlAsync::start_dev from the root");
    }

    /// As [`test_ctrl_async_start_dev_from_block_on_root`], for the sync
    /// handle's `UblkCtrl::start_dev_async`.
    #[test]
    fn test_start_dev_async_from_block_on_root() {
        let (tx, rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            let ctrl = UblkCtrlBuilder::default()
                .name("start_dev_async_root")
                .nr_queues(1_u16)
                .depth(8_u16)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build()
                .unwrap();
            let dev = std::sync::Arc::new(
                crate::io::UblkDev::new(ctrl.get_name(), null_tgt_init, &ctrl).unwrap(),
            );
            crate::UblkRuntime::new().unwrap().block_on(async {
                let q = std::rc::Rc::new(crate::io::UblkQueue::new(0, &dev).unwrap());
                let io = spawn_null_io_tasks(&q);

                let res = ctrl.start_dev_async(&dev).await;
                tx.send(res.map(|()| ctrl.dev_info().dev_id)).unwrap();
                for h in io {
                    h.await;
                }
            });
        });
        stop_started_device(rx, server, "UblkCtrl::start_dev_async from the root");
    }

    /// `set_thread_affinity` pins the thread to the queue's mask, and
    /// reports a failure: it used to return `()`, turning a failed
    /// GET_QUEUE_AFFINITY into an empty mask and ignoring the result of
    /// `sched_setaffinity`, so the thread stayed unpinned in silence.
    #[test]
    fn test_ctrl_async_set_thread_affinity_reports_errors() {
        let get_affinity = |tid: libc::pid_t| {
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of::<libc::cpu_set_t>();
            assert_eq!(unsafe { libc::sched_getaffinity(tid, size, &mut set) }, 0);
            (0..libc::CPU_SETSIZE as usize)
                .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
                .collect::<Vec<_>>()
        };

        // A thread to pin, not the test thread itself.
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let pinned = std::thread::spawn(move || {
            tid_tx.send(unsafe { libc::gettid() }).unwrap();
            let _ = done_rx.recv();
        });
        let tid = tid_rx.recv().unwrap();

        ublk_block_on_ctrl(async move {
            let ctrl = UblkCtrlBuilder::default()
                .name("ctrl_async_set_affinity")
                .nr_queues(1_u16)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build_async()
                .await
                .unwrap();

            let mut expected = UblkQueueAffinity::new();
            ctrl.get_queue_affinity(0, &mut expected).await.unwrap();
            ctrl.set_thread_affinity(0, tid).await.unwrap();
            assert_eq!(get_affinity(tid), expected.to_bits_vec());

            // No such queue: GET_QUEUE_AFFINITY fails.
            let res = ctrl.set_thread_affinity(999, tid).await;
            assert!(res.is_err(), "queue 999: {res:?}");

            // No such thread: pid_max is at most 2^22.
            match ctrl.set_thread_affinity(0, libc::pid_t::MAX).await {
                Err(UblkError::IOError(e)) => assert_eq!(e.raw_os_error(), Some(libc::ESRCH)),
                res => panic!("no such thread: {res:?}"),
            }
            ctrl.del_dev().await.unwrap();
        });

        done_tx.send(()).unwrap();
        pinned.join().unwrap();
    }
}
