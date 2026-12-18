//! Device lifecycle control: add, start, stop, delete and recover
//! ublk devices through `/dev/ublk-control`.
//!
//! [`UblkCtrlBuilder`] configures a device, [`UblkCtrl`] owns it and
//! runs the control commands; the async variant lives in
//! [`crate::ctrl_async`].
//!
//! Only a handle that *created* the device (`UBLK_DEV_F_ADD_DEV`)
//! deletes it on drop, and only while it still owns it -- see
//! [`UblkCtrl::disown`]. A handle opened for an existing device, as a
//! query or recovery tool does, never deletes anything when dropped.

use super::io::{UblkDev, UblkTgt};
use super::shmem::ShmemBuf;
use super::{sys, UblkError, UblkFlags};
use crate::op::{Op, Resources};
use bitmaps::Bitmap;
use derive_setters::*;
use io_uring::{squeue, IoUring};
use log::{error, trace};
use serde::Deserialize;
use std::cell::RefCell;
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, RwLock};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

const CTRL_PATH: &str = "/dev/ublk-control";

const MAX_BUF_SZ: u32 = 32_u32 << 20;

/// How long `START_USER_RECOVERY` is retried on `-EBUSY`, while the old
/// server still holds `/dev/ublkcN`.
pub(crate) const RECOVER_BUSY_CAP: std::time::Duration = std::time::Duration::from_secs(30);
/// The retry tick when inotify is unavailable.
pub(crate) const RECOVER_BUSY_TICK: std::time::Duration = std::time::Duration::from_millis(100);

// per-thread control uring, set up by ublk_init_ctrl_task_ring()
//
std::thread_local! {
    pub(crate) static CTRL_URING: RefCell<Option<IoUring::<squeue::Entry128>>> =
        const { RefCell::new(None) };
}

/// Run `f` on this thread's control ring cell (`None` inside until the
/// ring is set up).
///
/// Only the address is fetched through `LocalKey::with`, which keeps the
/// TLS access inlined into every caller; see `op::with_local`.
#[inline(always)]
pub(crate) fn with_ctrl_ring_cell<R>(
    f: impl FnOnce(&RefCell<Option<IoUring<squeue::Entry128>>>) -> R,
) -> R {
    // `#[inline(always)]`: as in `io::with_queue_ring_cell`.
    crate::op::with_local(
        &CTRL_URING,
        #[inline(always)]
        |cell| f(cell),
    )
}

// Internal macro versions for backwards compatibility within the crate
macro_rules! with_ctrl_ring_internal {
    ($closure:expr) => {
        $crate::ctrl::with_ctrl_ring_cell(|cell| {
            let ring_ref = cell.borrow();
            if let Some(ref ring) = *ring_ref {
                $closure(ring)
            } else {
                panic!("Control ring not initialized. Call ublk_init_ctrl_task_ring() first or use UblkCtrl constructor.")
            }
        })
    };
}

macro_rules! with_ctrl_ring_mut_internal {
    ($closure:expr) => {
        $crate::ctrl::with_ctrl_ring_cell(|cell| {
            let mut ring_ref = cell.borrow_mut();
            if let Some(ref mut ring) = *ring_ref {
                $closure(ring)
            } else {
                panic!("Control ring not initialized. Call ublk_init_ctrl_task_ring() first or use UblkCtrl constructor.")
            }
        })
    };
}

// Crate-internal: never `#[macro_export]`, which would publish them at
// the crate root as public API.
pub(crate) use with_ctrl_ring_mut_internal;

/// Execute a closure with access to the thread-local control ring
///
/// This function provides access to the control ring for read-only operations.
/// The control ring must be initialized first via `ublk_init_ctrl_task_ring()`
/// or by creating a `UblkCtrl` instance.
///
/// # Arguments
/// * `closure` - A closure that receives `&IoUring<squeue::Entry128>` and returns `T`
///
/// # Returns
/// The result of executing the closure
///
/// # Panics
/// Panics if the control ring is not initialized
///
/// # Examples
/// ```no_run
/// use libublk::{with_ctrl_ring, ublk_init_ctrl_task_ring};
/// use io_uring::{IoUring, squeue};
/// use std::os::fd::AsRawFd;
///
/// // Initialize the control ring first
/// ublk_init_ctrl_task_ring(|ring_opt| {
///     if ring_opt.is_none() {
///         *ring_opt = Some(IoUring::<squeue::Entry128>::builder().build(32)?);
///     }
///     Ok(())
/// })?;
///
/// // Now access it read-only
/// let fd = with_ctrl_ring(|ring| ring.as_raw_fd());
/// println!("Control ring fd: {}", fd);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn with_ctrl_ring<T, F>(closure: F) -> T
where
    F: FnOnce(&IoUring<squeue::Entry128>) -> T,
{
    with_ctrl_ring_internal!(closure)
}

/// Execute a closure with mutable access to the thread-local control ring
///
/// This function provides access to the control ring for read-write operations.
/// The control ring must be initialized first via `ublk_init_ctrl_task_ring()`
/// or by creating a `UblkCtrl` instance.
///
/// # Arguments
/// * `closure` - A closure that receives `&mut IoUring<squeue::Entry128>` and returns `T`
///
/// # Returns
/// The result of executing the closure
///
/// # Panics
/// Panics if the control ring is not initialized
///
/// # Examples
/// ```no_run
/// use libublk::{with_ctrl_ring_mut, ublk_init_ctrl_task_ring};
/// use io_uring::{IoUring, squeue};
///
/// // Initialize the control ring first
/// ublk_init_ctrl_task_ring(|ring_opt| {
///     if ring_opt.is_none() {
///         *ring_opt = Some(IoUring::<squeue::Entry128>::builder().build(32)?);
///     }
///     Ok(())
/// })?;
///
/// // Now access it with mutable access
/// with_ctrl_ring_mut(|ring| {
///     // Perform operations that need mutable access
///     ring.submission().sync();
/// });
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn with_ctrl_ring_mut<T, F>(closure: F) -> T
where
    F: FnOnce(&mut IoUring<squeue::Entry128>) -> T,
{
    with_ctrl_ring_mut_internal!(closure)
}

/// Initialize the thread-local control ring using a custom closure
///
/// This API allows users to customize the io_uring initialization for control operations.
/// The closure receives a mutable reference to the Option and can conditionally initialize
/// it if not already set. If the thread-local variable is already initialized, the closure
/// does nothing.
///
/// # Arguments
/// * `init_fn` - Closure that receives &mut Option<IoUring<squeue::Entry128>> and returns
///   Result<(), UblkError>. Should set the Option to Some(ring) to initialize.
///
/// # Examples
///
/// ## Basic custom initialization:
/// ```no_run
/// use libublk::ublk_init_ctrl_task_ring;
/// use io_uring::IoUring;
///
/// fn example() -> Result<(), Box<dyn std::error::Error>> {
///     // Custom initialization before creating UblkCtrl
///     ublk_init_ctrl_task_ring(|ring_opt| {
///         if ring_opt.is_none() {
///             let ring = IoUring::builder()
///                 .setup_cqsize(256)  // Custom completion queue size
///                 .setup_coop_taskrun()  // Enable cooperative task running
///                 .build(128)?;  // Custom submission queue size
///             *ring_opt = Some(ring);
///         }
///         Ok(())
///     })?;
///     
///     // Now create UblkCtrl - it will use the pre-initialized ring
///     println!("Control ring initialized!");
///     Ok(())
/// }
/// ```
///
/// ## Advanced initialization with custom flags and size:
/// ```no_run
/// use libublk::ublk_init_ctrl_task_ring;
/// use io_uring::IoUring;
///
/// fn advanced_example() -> Result<(), Box<dyn std::error::Error>> {
///     ublk_init_ctrl_task_ring(|ring_opt| {
///         if ring_opt.is_none() {
///             let ring = IoUring::builder()
///                 .setup_cqsize(512)
///                 .setup_sqpoll(1000)  // Enable SQPOLL mode
///                 .setup_iopoll()      // Enable IOPOLL for high performance
///                 .build(256)?;
///             *ring_opt = Some(ring);
///         }
///         Ok(())
///     })?;
///     println!("Advanced control ring initialized!");
///     Ok(())
/// }
/// ```
pub fn ublk_init_ctrl_task_ring<F>(init_fn: F) -> Result<(), UblkError>
where
    F: FnOnce(&mut Option<IoUring<squeue::Entry128>>) -> Result<(), UblkError>,
{
    CTRL_URING.with(|cell| {
        let mut ring_ref = cell.borrow_mut();
        init_fn(&mut ring_ref)
    })
}

/// Ask the driver to stop device `dev_id`, from a short-lived thread of
/// its own. For a queue thread whose ring died (see
/// `reactor::ParkOutcome::RingFailed`): it cannot serve the device any
/// more, and STOP_DEV is what aborts the other queue threads' FETCH
/// commands so that they, and `run_target`, can end.
///
/// A separate thread because the caller sits in an executor's park hook
/// and may own no control ring; a control command would also block it.
/// STOP_DEV itself may wait in the driver for requests the dead thread
/// still owns, which nothing but the daemon's exit can end -- on a
/// detached thread that wait costs nothing more than the device being
/// as stuck as it would be without this call.
pub(crate) fn stop_dev_detached(dev_id: u32) {
    let spawned = std::thread::Builder::new()
        .name(format!("ublk-stop-{}", dev_id))
        .spawn(move || {
            let res = UblkCtrl::new_simple(dev_id as i32).and_then(|ctrl| ctrl.kill_dev());
            match res {
                Ok(()) => log::warn!("dev {} stopped: a queue thread's ring failed", dev_id),
                Err(e) => log::error!("dev {}: stop after ring failure failed: {}", dev_id, e),
            }
        });
    if let Err(e) = spawned {
        log::error!("dev {}: cannot spawn the stop thread: {}", dev_id, e);
    }
}

/// Internal function to initialize the control ring with default parameters
///
/// This is called by UblkCtrlInner::new()/new_async() when the ring hasn't been
/// initialized yet. Uses default values similar to the original approach.
pub(crate) fn init_ctrl_task_ring_default(depth: u32) -> Result<(), UblkError> {
    ublk_init_ctrl_task_ring(|ring_opt| {
        if ring_opt.is_none() {
            let ring = IoUring::<squeue::Entry128>::builder()
                .build(depth)
                .map_err(UblkError::IOError)?;
            *ring_opt = Some(ring);
        }
        Ok(())
    })
}

/// Ublk per-queue CPU affinity
///
/// Responsible for setting ublk queue pthread's affinity.
///
#[derive(Debug, Default, Copy, Clone)]
pub struct UblkQueueAffinity {
    affinity: Bitmap<1024>,
}

impl UblkQueueAffinity {
    /// An empty affinity mask; fill it via [`UblkCtrl::get_queue_affinity`].
    pub fn new() -> UblkQueueAffinity {
        UblkQueueAffinity {
            affinity: Bitmap::new(),
        }
    }

    /// Size in bytes of the raw cpumask buffer.
    pub(crate) fn buf_len(&self) -> usize {
        1024 / 8
    }

    /// Pointer to the raw cpumask buffer, for the control command that
    /// fills it.
    pub(crate) fn addr(&self) -> *const u8 {
        self.affinity.as_bytes().as_ptr()
    }

    fn addr_mut(&mut self) -> *mut u8 {
        self.affinity.as_bytes().as_ptr() as *mut u8
    }

    /// The mask as a vector of CPU numbers.
    pub fn to_bits_vec(&self) -> Vec<usize> {
        self.affinity.into_iter().collect()
    }

    /// Get a random CPU from the affinity set
    fn get_random_cpu(&self) -> Option<usize> {
        let cpus: Vec<usize> = self.affinity.into_iter().collect();
        if cpus.is_empty() {
            return None;
        }

        // Simple pseudo-random selection using current time and thread ID
        let mut seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as usize;

        unsafe {
            seed = seed.wrapping_add(libc::gettid() as usize);
        }

        Some(cpus[seed % cpus.len()])
    }

    /// Create a new affinity with only the specified CPU
    pub fn from_single_cpu(cpu: usize) -> UblkQueueAffinity {
        let mut affinity = UblkQueueAffinity::new();
        affinity.affinity.set(cpu, true);
        affinity
    }

    /// Set a specific CPU in the affinity
    pub fn set_cpu(&mut self, cpu: usize) {
        self.affinity.set(cpu, true);
    }

    /// Clear all CPUs and set only the specified one
    pub fn set_only_cpu(&mut self, cpu: usize) {
        self.affinity = Bitmap::new();
        self.affinity.set(cpu, true);
    }

    /// Check if affinity contains any CPUs
    pub fn is_empty(&self) -> bool {
        self.to_bits_vec().is_empty()
    }

    /// Check if affinity contains only one CPU
    pub fn is_single_cpu(&self) -> bool {
        self.to_bits_vec().len() == 1
    }

    /// Get the first (or only) CPU from the affinity set
    pub fn get_first_cpu(&self) -> Option<usize> {
        self.to_bits_vec().first().copied()
    }
}

#[repr(C)]
union CtrlCmd {
    ctrl_cmd: sys::ublksrv_ctrl_cmd,
    buf: [u8; 80],
}

/// the max supported length of char device path, which
/// is one implementation limit, and can be increased
/// without breaking anything.
const CTRL_UBLKC_PATH_MAX: usize = 32;
const CTRL_CMD_HAS_DATA: u32 = 1;
const CTRL_CMD_HAS_BUF: u32 = 2;
/// this command need to read data back from device
const CTRL_CMD_BUF_READ: u32 = 8;
/// this command needn't to attach char device path for audit in
/// case of unprivileged ublk, such as get_features(), add_dev().
const CTRL_CMD_NO_NEED_DEV_PATH: u32 = 16;

#[derive(Debug, Default, Copy, Clone)]
struct UblkCtrlCmdData {
    cmd_op: u32,
    flags: u32,
    data: u64,
    dev_path_len: u16,
    _pad: u16,
    _reserved: u32,

    addr: u64,
    len: u32,
}

impl UblkCtrlCmdData {
    /// Create a simple command with no data or buffer
    fn new_simple_cmd(cmd_op: u32) -> Self {
        Self {
            cmd_op,
            ..Default::default()
        }
    }

    /// Create a command with data only
    fn new_data_cmd(cmd_op: u32, data: u64) -> Self {
        Self {
            cmd_op,
            flags: CTRL_CMD_HAS_DATA,
            data,
            ..Default::default()
        }
    }

    /// Create a command with buffer for reading
    fn new_read_buffer_cmd(cmd_op: u32, addr: u64, len: u32, no_dev_path: bool) -> Self {
        let mut flags = CTRL_CMD_HAS_BUF | CTRL_CMD_BUF_READ;
        if no_dev_path {
            flags |= CTRL_CMD_NO_NEED_DEV_PATH;
        }
        Self {
            cmd_op,
            flags,
            addr,
            len,
            ..Default::default()
        }
    }

    /// Create a command with buffer for writing
    fn new_write_buffer_cmd(cmd_op: u32, addr: u64, len: u32, no_dev_path: bool) -> Self {
        let mut flags = CTRL_CMD_HAS_BUF;
        if no_dev_path {
            flags |= CTRL_CMD_NO_NEED_DEV_PATH;
        }
        Self {
            cmd_op,
            flags,
            addr,
            len,
            ..Default::default()
        }
    }

    /// Create a command with both data and buffer
    fn new_data_buffer_cmd(cmd_op: u32, data: u64, addr: u64, len: u32, read_buffer: bool) -> Self {
        let mut flags = CTRL_CMD_HAS_BUF | CTRL_CMD_HAS_DATA;
        if read_buffer {
            flags |= CTRL_CMD_BUF_READ;
        }
        Self {
            cmd_op,
            flags,
            data,
            addr,
            len,
            ..Default::default()
        }
    }

    fn prep_un_privileged_dev_path(&mut self, dev: &UblkCtrlInner) -> (u64, Option<Box<[u8]>>) {
        // handle GET_DEV_INFO2 always with dev_path attached
        let cmd_op = self.cmd_op & 0xff;

        if cmd_op != sys::UBLK_CMD_GET_DEV_INFO2
            && (!dev.is_unprivileged() || (self.flags & CTRL_CMD_NO_NEED_DEV_PATH) != 0)
        {
            return (0, None);
        }

        let (buf, new_buf) = {
            let size = {
                if self.flags & CTRL_CMD_HAS_BUF != 0 {
                    self.len as usize + CTRL_UBLKC_PATH_MAX
                } else {
                    CTRL_UBLKC_PATH_MAX
                }
            };
            let mut v = vec![0_u8; size].into_boxed_slice();

            (v.as_mut_ptr(), v)
        };

        let path_str = dev.get_cdev_path().to_string();
        assert!(path_str.len() <= CTRL_UBLKC_PATH_MAX);

        unsafe {
            libc::memset(buf as *mut libc::c_void, 0, CTRL_UBLKC_PATH_MAX);
            libc::memcpy(
                buf as *mut libc::c_void,
                path_str.as_ptr() as *const libc::c_void,
                path_str.len(),
            );

            if self.flags & CTRL_CMD_HAS_BUF != 0 {
                libc::memcpy(
                    (buf as u64 + CTRL_UBLKC_PATH_MAX as u64) as *mut libc::c_void,
                    self.addr as *const libc::c_void,
                    self.len as usize,
                );
            }
        }

        self.flags |= CTRL_CMD_HAS_BUF | CTRL_CMD_HAS_DATA;
        self.len += CTRL_UBLKC_PATH_MAX as u32;
        self.dev_path_len = CTRL_UBLKC_PATH_MAX as u16;
        let addr = self.addr;
        self.addr = buf as u64;
        (addr, Some(new_buf))
    }

    /// Move a buffer command's payload into a box the op will own for as
    /// long as the command is in flight.
    ///
    /// Every control command except the GET_* queries is executed on
    /// io-wq (`ublk_ctrl_uring_cmd_may_sleep()`), so the driver reads
    /// `ctrl_cmd.addr` *after* `io_uring_enter()` has returned. A payload
    /// on an async caller's stack frame is gone as soon as that future is
    /// dropped mid-await; a box handed to the op is not. Returns the
    /// caller's address for [`Self::unown_payload`], or `None` when the
    /// command carries no buffer.
    fn own_payload(&mut self) -> Option<(u64, Box<[u8]>)> {
        if self.flags & CTRL_CMD_HAS_BUF == 0 || self.len == 0 {
            return None;
        }
        let len = self.len as usize;
        let mut buf = vec![0_u8; len].into_boxed_slice();
        // SAFETY: the command's addr/len describe the caller's live
        // payload, exactly what the kernel would read.
        unsafe { std::ptr::copy_nonoverlapping(self.addr as *const u8, buf.as_mut_ptr(), len) };
        let caller_addr = self.addr;
        self.addr = buf.as_ptr() as u64;
        Some((caller_addr, buf))
    }

    /// Undo [`Self::own_payload`]: copy a read command's result back to
    /// the caller and point the command at the caller's memory again.
    fn unown_payload(&mut self, caller_addr: u64, buf: &[u8]) {
        if self.flags & CTRL_CMD_BUF_READ != 0 {
            // SAFETY: `caller_addr` is the writable buffer a read command
            // was issued with.
            unsafe {
                std::ptr::copy_nonoverlapping(buf.as_ptr(), caller_addr as *mut u8, buf.len())
            };
        }
        self.addr = caller_addr;
    }

    fn unprep_un_privileged_dev_path(&mut self, dev: &UblkCtrlInner, buf: u64) {
        let cmd_op = self.cmd_op & 0xff;

        if cmd_op != sys::UBLK_CMD_GET_DEV_INFO2
            && (!dev.is_unprivileged() || (self.flags & CTRL_CMD_NO_NEED_DEV_PATH) != 0)
        {
            return;
        }

        let addr = self.addr + CTRL_UBLKC_PATH_MAX as u64;
        let len = self.len - CTRL_UBLKC_PATH_MAX as u32;
        if self.flags & CTRL_CMD_BUF_READ != 0 {
            unsafe {
                libc::memcpy(
                    buf as *mut libc::c_void,
                    addr as *const libc::c_void,
                    len as usize,
                );
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct QueueAffinityJson {
    affinity: Vec<u32>,
    qid: u32,
    tid: u32,
    /// Every io thread of the queue; absent in files written before
    /// 0.5.0, where `tid` is the only thread.
    #[serde(default)]
    tids: Vec<u32>,
}

impl QueueAffinityJson {
    /// The queue's io threads, also for a file without `tids`.
    fn all_tids(&self) -> Vec<i32> {
        if self.tids.is_empty() {
            vec![self.tid as i32]
        } else {
            self.tids.iter().map(|t| *t as i32).collect()
        }
    }
}

/// JSON management for ublk device persistence
///
/// Handles all JSON serialization/deserialization, file I/O, and persistence
/// operations for ublk devices. This includes device information, queue data,
/// target configuration, and runtime state management.
#[derive(Debug)]
pub(crate) struct UblkJsonManager {
    /// Device ID for JSON file naming
    dev_id: u32,
    /// Current JSON data
    json: serde_json::Value,
}

impl UblkJsonManager {
    /// Create a new JSON manager for the specified device
    pub fn new(dev_id: u32) -> Self {
        Self {
            dev_id,
            json: serde_json::json!({}),
        }
    }

    /// Get the JSON file path for this device
    pub fn get_json_path(&self) -> String {
        format!("{}/{:04}.json", UblkCtrl::run_dir(), self.dev_id)
    }

    /// Get reference to the JSON data
    pub fn get_json(&self) -> &serde_json::Value {
        &self.json
    }

    /// Get mutable reference to the JSON data
    pub fn get_json_mut(&mut self) -> &mut serde_json::Value {
        &mut self.json
    }

    /// Set file permissions for the JSON file
    fn set_path_permission(path: &Path, mode: u32) -> Result<(), std::io::Error> {
        use std::os::unix::fs::PermissionsExt;
        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(path, permissions)
    }

    /// Flush JSON data to file
    pub fn flush_json(&mut self) -> Result<(), UblkError> {
        if self.json == serde_json::json!({}) {
            return Ok(());
        }

        // Flushing json should only be done in case of adding new device
        let run_path = self.get_json_path();

        let json_path = Path::new(&run_path);

        if let Some(parent_dir) = json_path.parent() {
            if !parent_dir.exists() {
                std::fs::create_dir_all(parent_dir)?;
                // Set directory permissions to 777 for exported running json
                Self::set_path_permission(parent_dir, 0o777)?;
            }
        }

        let mut run_file = fs::File::create(json_path)?;

        // Each exported json file is only visible for the device owner
        Self::set_path_permission(json_path, 0o700)?;

        run_file.write_all(self.json.to_string().as_bytes())?;
        Ok(())
    }

    /// Reload JSON data from file
    pub fn reload_json(&mut self) -> Result<(), UblkError> {
        let mut file = fs::File::open(self.get_json_path())?;
        let mut json_str = String::new();
        file.read_to_string(&mut json_str)?;
        self.json = serde_json::from_str(&json_str).map_err(UblkError::JsonError)?;
        Ok(())
    }

    /// Set the JSON data (called from UblkCtrlInner::build_json)
    pub fn set_json(&mut self, json: serde_json::Value) {
        self.json = json;
    }

    /// Update the device ID (called after device is added and real ID is allocated)
    pub fn update_dev_id(&mut self, new_dev_id: u32) {
        self.dev_id = new_dev_id;
    }

    /// Dump JSON content to console
    pub fn dump_json(&self) {
        if !Path::new(&self.get_json_path()).exists() {
            return;
        }

        let Ok(mut file) = fs::File::open(self.get_json_path()) else {
            eprintln!("Warning: Failed to open JSON file for dumping");
            return;
        };

        let mut json_str = String::new();
        if file.read_to_string(&mut json_str).is_err() {
            eprintln!("Warning: Failed to read JSON file content");
            return;
        }

        let Ok(json_value): Result<serde_json::Value, _> = serde_json::from_str(&json_str) else {
            eprintln!("Warning: Failed to parse JSON content");
            return;
        };

        let queues = &json_value["queues"];

        for i in 0..16 {
            // Max queues for display
            if let Some(queue) = queues.get(i.to_string()) {
                let this_queue: Result<QueueAffinityJson, _> =
                    serde_json::from_value(queue.clone());

                if let Ok(p) = this_queue {
                    println!(
                        "\tqueue {} tid: {} affinity({})",
                        p.qid,
                        p.all_tids()
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<String>>()
                            .join(" "),
                        p.affinity
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<String>>()
                            .join(" ")
                    );
                }
            }
        }
        let tgt_val = &json_value["target"];
        let tgt: Result<UblkTgt, _> = serde_json::from_value(tgt_val.clone());
        if let Ok(p) = tgt {
            println!(
                "\ttarget {{\"dev_size\":{},\"name\":\"{}\",\"type\":0}}",
                p.dev_size, p.tgt_type
            );
        }
        println!("\ttarget_data {}", json_value["target_data"]);
    }

    /// Get queue pthread ID from JSON
    pub fn get_queue_tid_from_json(&self, qid: u16) -> Result<i32, UblkError> {
        let queues = &self.json["queues"];
        let queue = &queues[qid.to_string()];
        let this_queue: Result<QueueAffinityJson, _> = serde_json::from_value(queue.clone());

        if let Ok(p) = this_queue {
            Ok(p.tid as i32)
        } else {
            Err(UblkError::OtherError(-libc::EEXIST))
        }
    }

    /// Get the thread ids of all io threads of a queue from JSON
    pub fn get_queue_tids_from_json(&self, qid: u16) -> Result<Vec<i32>, UblkError> {
        let queue = &self.json["queues"][qid.to_string()];
        serde_json::from_value::<QueueAffinityJson>(queue.clone())
            .map(|p| p.all_tids())
            .map_err(|_| UblkError::OtherError(-libc::EEXIST))
    }

    /// Get target flags from JSON
    pub fn get_target_flags_from_json(&self) -> Result<u32, UblkError> {
        let __tgt_flags = &self.json["target_flags"];
        let tgt_flags: Result<u32, _> = serde_json::from_value(__tgt_flags.clone());
        if let Ok(t) = tgt_flags {
            Ok(t)
        } else {
            Err(UblkError::OtherError(-libc::EINVAL))
        }
    }

    /// Get target configuration from JSON
    pub fn get_target_from_json(&self) -> Result<super::io::UblkTgt, UblkError> {
        let tgt_val = &self.json["target"];
        let tgt: Result<super::io::UblkTgt, _> = serde_json::from_value(tgt_val.clone());
        if let Ok(t) = tgt {
            Ok(t)
        } else {
            Err(UblkError::OtherError(-libc::EINVAL))
        }
    }

    /// Get target data from JSON
    pub fn get_target_data_from_json(&self) -> Option<serde_json::Value> {
        let val = &self.json["target_data"];
        if !val.is_null() {
            Some(val.clone())
        } else {
            None
        }
    }

    /// Get target type from JSON
    pub fn get_target_type_from_json(&self) -> Result<String, UblkError> {
        if let Ok(tgt) = self.get_target_from_json() {
            Ok(tgt.tgt_type)
        } else {
            Err(UblkError::OtherError(-libc::EINVAL))
        }
    }
}

/// Configuration for creating UblkCtrlInner
#[derive(Debug, Clone)]
struct UblkCtrlConfig {
    name: Option<String>,
    id: i32,
    nr_queues: u16,
    depth: u16,
    io_buf_bytes: u32,
    flags: u64,
    tgt_flags: u64,
    dev_flags: UblkFlags,
}

impl UblkCtrlConfig {
    #[allow(clippy::too_many_arguments)]
    fn new(
        name: Option<String>,
        id: i32,
        nr_queues: u16,
        depth: u16,
        io_buf_bytes: u32,
        flags: u64,
        tgt_flags: u64,
        dev_flags: UblkFlags,
    ) -> Self {
        Self {
            name,
            id,
            nr_queues,
            depth,
            io_buf_bytes,
            flags,
            tgt_flags,
            dev_flags,
        }
    }
}

/// Builder for [`UblkCtrl`] (and, via [`build_async`](Self::build_async),
/// [`UblkCtrlAsync`](crate::ctrl_async::UblkCtrlAsync)): create one new
/// ublk control device or recover an existing one.
///
/// High level API.
#[derive(Setters, Debug, PartialEq, Eq)]
pub struct UblkCtrlBuilder<'a> {
    /// target type, such as null, loop, ramdisk, or nbd,...
    name: &'a str,

    /// device id: -1 can only be used for adding one new device,
    /// and ublk driver will allocate one new ID for the created device;
    /// otherwise, we are asking driver to create or recover or list
    /// one device with specified ID
    id: i32,

    /// how many queues
    nr_queues: u16,

    /// each queue's IO depth
    depth: u16,

    /// max size of each IO buffer size, which will be converted to
    /// block layer's queue limit of max hw sectors
    io_buf_bytes: u32,

    /// passed to ublk driver via `sys::ublksrv_ctrl_dev_info.flags`,
    /// usually for adding or recovering device
    ctrl_flags: u64,

    /// store target flags in `sys::ublksrv_ctrl_dev_info.ublksrv_flags`,
    /// which is immutable in the whole device lifetime
    ctrl_target_flags: u64,

    /// libublk feature flags: UBLK_DEV_F_*
    dev_flags: UblkFlags,

    /// io threads per queue, default 1 (one thread serves a whole queue).
    ///
    /// With `n > 1` each queue's tags are split into `n` partitions —
    /// interleaved by default, contiguous blocks with
    /// `UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION` — and
    /// [`UblkCtrl::run_target`] spawns `n` threads per queue, all bound
    /// to the queue's CPU affinity, each FETCHing and serving its own
    /// partition (the driver's `UBLK_F_PER_IO_DAEMON`).
    /// Use it when one hw queue is the bottleneck: a submitter whose
    /// queue depth fits in the ublk queue drives exactly one hw queue,
    /// so its IOPS is capped by one thread's per-IO CPU cost. Keeping the
    /// extra threads inside the queue's affinity mask matters: that mask
    /// contains the submitter's CPU, and on CPUs with several L3 domains
    /// a thread outside it pays cross-L3 traffic on every IO.
    ///
    /// Requires the driver to advertise `UBLK_F_PER_IO_DAEMON` (Linux
    /// 6.16+, not with `UBLK_F_BATCH_IO`); `build()` fails with
    /// `-ENOTSUP` otherwise. Must not exceed the queue depth, and cannot
    /// be combined with `UBLK_DEV_F_SINGLE_CPU_AFFINITY` (`-EINVAL`).
    ///
    /// Only worth it for workloads that keep many requests in flight per
    /// queue (batched submission, high queue depth); a QD-1 submitter
    /// gains nothing and pays for extra wakeups. Note that a sync-style
    /// target calling `UblkDev::alloc_queue_io_bufs()` allocates buffers
    /// for the whole depth in each of the `n` threads (so `n` times the
    /// memory, of which only each thread's own tags get mlocked under
    /// `UBLK_DEV_F_MLOCK_IO_BUFFER`); per-tag allocation in io tasks
    /// does not have that cost.
    ///
    /// [`UblkCtrl::run_target`] spawns and labels the threads. Code that
    /// spawns io threads itself (e.g. around `UblkCtrlAsync`) must call
    /// `libublk::io::set_io_thread_idx(k)` on thread `k` before creating
    /// its `UblkQueue`; a second `UblkQueue` for the same partition fails
    /// with `-EBUSY`.
    ///
    /// The count is exported in the device's json file. When recovering
    /// a device (`UBLK_DEV_F_RECOVER_DEV`) without calling this setter,
    /// the builder restores the tag layout of the dead server from that
    /// file: this count and `UBLK_DEV_F_SEQ_TAG_PARTITION`. Calling the
    /// setter makes the builder's own values win, the flag included.
    #[setters(strip_option)]
    io_threads_per_queue: Option<u16>,
}

impl Default for UblkCtrlBuilder<'_> {
    fn default() -> Self {
        UblkCtrlBuilder {
            name: "none",
            id: -1,
            nr_queues: 1,
            depth: 64,
            io_buf_bytes: 524288,
            ctrl_flags: 0,
            ctrl_target_flags: 0,
            dev_flags: UblkFlags::empty(),
            io_threads_per_queue: None,
        }
    }
}

impl UblkCtrlBuilder<'_> {
    /// create one pair of ublk devices, the 1st one is control device(`UblkCtrl`),
    /// and the 2nd one is data device(`UblkDev`)
    pub fn build(self) -> Result<UblkCtrl, UblkError> {
        let ctrl = UblkCtrl::new(
            Some(self.name.to_string()),
            self.id,
            self.nr_queues,
            self.depth,
            self.io_buf_bytes,
            self.ctrl_flags,
            self.ctrl_target_flags,
            self.dev_flags,
        )?;
        ctrl.get_inner_mut()
            .apply_tag_layout(self.io_threads_per_queue)?;
        Ok(ctrl)
    }
    /// Build the device as a [`UblkCtrlAsync`](super::ctrl_async::UblkCtrlAsync),
    /// the `.await`-driven control handle.
    pub async fn build_async(self) -> Result<super::ctrl_async::UblkCtrlAsync, UblkError> {
        let ctrl = super::ctrl_async::UblkCtrlAsync::new(
            Some(self.name.to_string()),
            self.id,
            self.nr_queues,
            self.depth,
            self.io_buf_bytes,
            self.ctrl_flags,
            self.ctrl_target_flags,
            self.dev_flags,
        )
        .await?;
        ctrl.apply_tag_layout(self.io_threads_per_queue)?;
        Ok(ctrl)
    }
}

/// ublk control device
///
/// Responsible for controlling ublk device:
///
/// 1) adding and removing ublk char device(/dev/ublkcN)
///
/// 2) send all kinds of control commands(recover, list, set/get parameter,
///    get queue affinity, ...)
///
/// 3) exporting device as json file
pub struct UblkCtrl {
    inner: RwLock<UblkCtrlInner>,
}

pub(crate) struct UblkCtrlInner {
    pub(crate) name: Option<String>,
    file: fs::File,
    pub(crate) dev_info: sys::ublksrv_ctrl_dev_info,
    pub(crate) json_manager: UblkJsonManager,
    pub(crate) features: Option<u64>,

    /// global flags, shared with UblkDev and UblkQueue
    pub(crate) dev_flags: UblkFlags,
    // only set when running start_dev_async() which is enabled before
    // adding UBLK_CTRL_ASYNC_AWAIT
    pub(crate) force_async: bool,

    //only used in Drop()
    force_sync: bool,
    /// Set while a blocking command runs that must not outlive the
    /// device's queue threads: a non-zero value (the errno of a dead
    /// queue ring, see `UblkDev::ring_failure`) cancels the command.
    cmd_abort: Option<Arc<std::sync::atomic::AtomicI32>>,
    /// The io threads' ids, `io_threads_per_queue` slots for each queue
    /// (see [`Self::queue_tids_of`]); 0 until the thread reported.
    queue_tids: Vec<i32>,
    queue_selected_cpus: Vec<usize>,
    pub(crate) nr_queues_configured: u32,
    /// io threads serving each queue, see
    /// [`UblkCtrlBuilder::io_threads_per_queue`].
    pub(crate) io_threads_per_queue: u16,
}

impl UblkCtrlInner {
    /// The json key of the io-thread-per-queue count.
    const JSON_IO_THREADS: &'static str = "io_threads_per_queue";

    /// Run `f` on the state behind `this`, holding the lock only while
    /// `f` runs.
    ///
    /// The async command paths take the state through this, never as a
    /// guard: a guard held across an `.await` blocks every other user of
    /// the handle until the command's CQE arrives, and on a thread that
    /// runs control and io together that CQE is reaped by the blocked
    /// thread itself, so a second access from the same thread (another
    /// task, or an io task serving START_DEV's partition scan) deadlocks
    /// it. `f` is a plain closure, so it cannot await. Control commands
    /// are kept from overlapping by the handle instead
    /// (`UblkCtrlAsync`'s command lock).
    pub(crate) fn with<R>(this: &RwLock<Self>, f: impl FnOnce(&mut Self) -> R) -> R {
        let mut inner = this.write().unwrap_or_else(|poisoned| {
            eprintln!("Warning: RwLock poisoned, recovering");
            poisoned.into_inner()
        });
        f(&mut inner)
    }

    /// `Debug` for a handle named `name` over `this`. It never waits for
    /// the lock: a handle may be formatted while a command holds it, on
    /// the same thread even, so it shows `<locked>` then.
    pub(crate) fn fmt_handle(
        this: &RwLock<Self>,
        name: &str,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        let mut d = f.debug_struct(name);
        let inner = match this.try_read() {
            Ok(inner) => Some(inner),
            Err(std::sync::TryLockError::Poisoned(e)) => Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        };
        match inner {
            Some(inner) => d
                .field("dev_id", &inner.dev_info.dev_id)
                .field("nr_hw_queues", &inner.dev_info.nr_hw_queues)
                .field("queue_depth", &inner.dev_info.queue_depth),
            None => d.field("inner", &format_args!("<locked>")),
        };
        d.finish_non_exhaustive()
    }

    /// Settle how each queue's tags are split among io threads.
    ///
    /// `explicit` is the builder's count, if the caller set one: it is
    /// used with `dev_flags` as they are. Without it a new device gets
    /// one thread per queue, and a recovered device gets the layout its
    /// json file recorded -- the count and
    /// `UBLK_DEV_F_SEQ_TAG_PARTITION` -- so that it performs as before
    /// the recovery. A file written before 0.5.0 has no count and
    /// changes nothing, and neither does a count the device cannot
    /// have. The saved flag is only ever added: a caller that asks for
    /// sequential partitions keeps them.
    pub(crate) fn apply_tag_layout(&mut self, explicit: Option<u16>) -> Result<(), UblkError> {
        let n = match explicit {
            Some(n) => n,
            None if self.for_recover_dev() => match self.saved_tag_layout() {
                Some((n, sequential)) => {
                    if sequential {
                        self.dev_flags
                            .insert(UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION);
                    }
                    n
                }
                None => 1,
            },
            None => 1,
        };
        self.set_io_threads_per_queue(n)
    }

    /// `(io threads per queue, sequential partitions)` from the json
    /// file, `None` if the file does not record a usable count. A count
    /// that is there but is no number from 1 to the queue depth is
    /// reported and ignored: a damaged file must not make the recovery
    /// itself fail.
    fn saved_tag_layout(&self) -> Option<(u16, bool)> {
        let json = self.json_manager.get_json();
        let saved = json.get(Self::JSON_IO_THREADS)?;
        let n = saved
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| (1..=self.dev_info.queue_depth).contains(n));
        let Some(n) = n else {
            log::warn!(
                "dev {}: ignoring saved {} {}: not in 1..={}",
                self.dev_info.dev_id,
                Self::JSON_IO_THREADS,
                saved,
                self.dev_info.queue_depth
            );
            return None;
        };
        let flags = json
            .get("target_flags")
            .and_then(|f| f.as_u64())
            .unwrap_or(0);
        let seq = UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION.bits() as u64;
        Some((n, flags & seq != 0))
    }

    /// Validate and record the io-thread-per-queue count from the builder.
    pub(crate) fn set_io_threads_per_queue(&mut self, n: u16) -> Result<(), UblkError> {
        if n == 0 || n > self.dev_info.queue_depth {
            return Err(UblkError::OtherError(-libc::EINVAL));
        }
        if n > 1
            && self
                .dev_flags
                .contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY)
        {
            // Each thread would pick its own random CPU from the mask; two
            // threads of one queue on the same CPU defeats the purpose.
            log::error!(
                "dev {}: {} io threads per queue cannot be combined with \
                 UBLK_DEV_F_SINGLE_CPU_AFFINITY",
                self.dev_info.dev_id,
                n
            );
            return Err(UblkError::OtherError(-libc::EINVAL));
        }
        if n > 1 && (self.dev_info.flags & sys::UBLK_F_PER_IO_DAEMON as u64) == 0 {
            log::error!(
                "dev {}: {} io threads per queue need UBLK_F_PER_IO_DAEMON \
                 (Linux 6.16+, not with UBLK_F_BATCH_IO)",
                self.dev_info.dev_id,
                n
            );
            return Err(UblkError::OtherError(-libc::ENOTSUP));
        }
        self.io_threads_per_queue = n;
        // One tid slot per io thread. Nothing has reported yet: this
        // runs from the builder, before any queue thread exists.
        self.queue_tids = vec![0; self.dev_info.nr_hw_queues as usize * n as usize];
        Ok(())
    }

    /// The tid slots of queue `qid`'s io threads, empty for a bad `qid`.
    fn queue_tids_of(&self, qid: u16) -> &[i32] {
        let n = self.io_threads_per_queue as usize;
        self.queue_tids
            .get(qid as usize * n..(qid as usize + 1) * n)
            .unwrap_or(&[])
    }

    /// Total io threads of the device: every queue times its io threads.
    pub(crate) fn nr_io_threads(&self) -> u32 {
        self.dev_info.nr_hw_queues as u32 * self.io_threads_per_queue as u32
    }
}

/// Affinity management helpers
impl UblkCtrlInner {
    /// enable async/await API enforcement: when set, only async/await control
    /// APIs can be used; when not set, only synchronous control APIs can be used
    pub(crate) const UBLK_CTRL_ASYNC_AWAIT: UblkFlags = UblkFlags::UBLK_DEV_F_INTERNAL_3;

    async fn get_queue_affinity_effective_async(
        this: &RwLock<Self>,
        qid: u16,
    ) -> Result<UblkQueueAffinity, UblkError> {
        let mut kernel_affinity = UblkQueueAffinity::new();
        Self::get_queue_affinity_async(this, qid, &mut kernel_affinity).await?;

        Self::with(this, |ctrl| {
            if ctrl
                .dev_flags
                .contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY)
            {
                // Select single CPU from available CPUs
                let selected_cpu = ctrl.queue_selected_cpus[qid as usize];
                Ok(UblkQueueAffinity::from_single_cpu(selected_cpu))
            } else {
                Ok(kernel_affinity)
            }
        })
    }
    /// Get queue affinity from kernel and optionally transform for single CPU mode
    fn get_queue_affinity_effective(&mut self, qid: u16) -> Result<UblkQueueAffinity, UblkError> {
        let mut kernel_affinity = UblkQueueAffinity::new();
        self.get_queue_affinity(qid, &mut kernel_affinity)?;

        if self
            .dev_flags
            .contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY)
        {
            // Select single CPU from available CPUs
            let selected_cpu = self.queue_selected_cpus[qid as usize];
            Ok(UblkQueueAffinity::from_single_cpu(selected_cpu))
        } else {
            Ok(kernel_affinity)
        }
    }

    /// Select and store single CPU for queue (used during device setup)
    async fn select_single_cpu_for_queue_async(
        this: &RwLock<Self>,
        qid: u16,
        cpu: Option<usize>,
    ) -> Result<usize, UblkError> {
        let mut kernel_affinity = UblkQueueAffinity::new();
        Self::get_queue_affinity_async(this, qid, &mut kernel_affinity).await?;

        let selected_cpu = if let Some(cpu) = cpu {
            // Validate that the specified CPU is in the affinity mask
            let available_cpus = kernel_affinity.to_bits_vec();
            if available_cpus.contains(&cpu) {
                cpu
            } else {
                return Err(UblkError::OtherError(-libc::EINVAL));
            }
        } else {
            // Select a random CPU from the affinity mask
            kernel_affinity.get_random_cpu().unwrap_or(0)
        };

        // Store the selected CPU
        Self::with(this, |ctrl| {
            if (qid as usize) < ctrl.queue_selected_cpus.len() {
                ctrl.queue_selected_cpus[qid as usize] = selected_cpu;
                Ok(selected_cpu)
            } else {
                Err(UblkError::OtherError(-libc::EINVAL))
            }
        })
    }
    /// Select and store single CPU for queue (used during device setup)
    fn select_single_cpu_for_queue(
        &mut self,
        qid: u16,
        cpu: Option<usize>,
    ) -> Result<usize, UblkError> {
        let mut kernel_affinity = UblkQueueAffinity::new();
        self.get_queue_affinity(qid, &mut kernel_affinity)?;

        let selected_cpu = if let Some(cpu) = cpu {
            // Validate that the specified CPU is in the affinity mask
            let available_cpus = kernel_affinity.to_bits_vec();
            if available_cpus.contains(&cpu) {
                cpu
            } else {
                return Err(UblkError::OtherError(-libc::EINVAL));
            }
        } else {
            // Select a random CPU from the affinity mask
            kernel_affinity.get_random_cpu().unwrap_or(0)
        };

        // Store the selected CPU
        if (qid as usize) < self.queue_selected_cpus.len() {
            self.queue_selected_cpus[qid as usize] = selected_cpu;
            Ok(selected_cpu)
        } else {
            Err(UblkError::OtherError(-libc::EINVAL))
        }
    }

    /// Create appropriate affinity for queue thread setup
    fn create_thread_affinity(&mut self, qid: u16) -> Result<UblkQueueAffinity, UblkError> {
        if self
            .dev_flags
            .contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY)
        {
            // For single CPU mode, select and store the CPU first
            let selected_cpu = self.select_single_cpu_for_queue(qid, None)?;
            Ok(UblkQueueAffinity::from_single_cpu(selected_cpu))
        } else {
            // For multi-CPU mode, use kernel's full affinity
            let mut kernel_affinity = UblkQueueAffinity::new();
            self.get_queue_affinity(qid, &mut kernel_affinity)?;
            Ok(kernel_affinity)
        }
    }

    /// Create appropriate affinity for queue thread setup
    pub(crate) async fn create_thread_affinity_async(
        this: &RwLock<Self>,
        qid: u16,
    ) -> Result<UblkQueueAffinity, UblkError> {
        let single_cpu = Self::with(this, |ctrl| {
            ctrl.dev_flags
                .contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY)
        });
        if single_cpu {
            // For single CPU mode, select and store the CPU first
            let selected_cpu = Self::select_single_cpu_for_queue_async(this, qid, None).await?;
            Ok(UblkQueueAffinity::from_single_cpu(selected_cpu))
        } else {
            // For multi-CPU mode, use kernel's full affinity
            let mut kernel_affinity = UblkQueueAffinity::new();
            Self::get_queue_affinity_async(this, qid, &mut kernel_affinity).await?;
            Ok(kernel_affinity)
        }
    }
}

impl Drop for UblkCtrlInner {
    fn drop(&mut self) {
        let id = self.dev_info.dev_id;
        trace!("ctrl: device {} dropped", id);
        if self.owns_dev() {
            self.force_sync = true;
            if let Err(r) = self.del() {
                //Maybe deleted from other utilities, so no warn or error:w
                trace!("Delete char device {} failed {}", self.dev_info.dev_id, r);
            }
        }
    }
}

impl UblkCtrlInner {
    /// char device and block device name may change according to system policy,
    /// such udev may rename it in its own namespaces.
    const CDEV_PATH: &'static str = "/dev/ublkc";
    pub(crate) const BDEV_PATH: &'static str = "/dev/ublkb";
    /// One `ublkcN` entry per device, until the device is deleted.
    const SYSFS_CDEV_CLASS: &'static str = "/sys/class/ublk-char";

    const UBLK_CTRL_DEV_DELETED: UblkFlags = UblkFlags::UBLK_DEV_F_INTERNAL_2;
    const UBLK_CTRL_DEV_DISOWNED: UblkFlags = UblkFlags::UBLK_DEV_F_INTERNAL_4;
    // UBLK_F_NEED_GET_DATA is deliberately absent: nothing in the crate
    // answers UBLK_IO_RES_NEED_GET_DATA with UBLK_U_IO_NEED_GET_DATA, so
    // a device created with it would hang every write in the kernel.
    // Rejecting the flag here surfaces that as InvalidVal at build time.
    const UBLK_DRV_F_ALL: u64 = (sys::UBLK_F_SUPPORT_ZERO_COPY
        | sys::UBLK_F_URING_CMD_COMP_IN_TASK
        | sys::UBLK_F_USER_RECOVERY
        | sys::UBLK_F_USER_RECOVERY_REISSUE
        | sys::UBLK_F_USER_RECOVERY_FAIL_IO
        | sys::UBLK_F_UNPRIVILEGED_DEV
        | sys::UBLK_F_CMD_IOCTL_ENCODE
        | sys::UBLK_F_USER_COPY
        | sys::UBLK_F_ZONED
        | sys::UBLK_F_UPDATE_SIZE
        | sys::UBLK_F_AUTO_BUF_REG
        | sys::UBLK_F_QUIESCE
        | sys::UBLK_F_BATCH_IO
        | sys::UBLK_F_SHMEM_ZC
        | sys::UBLK_F_NO_AUTO_PART_SCAN) as u64;

    /// Create device info structure from parameters
    fn create_device_info(
        id: i32,
        nr_queues: u16,
        depth: u16,
        io_buf_bytes: u32,
        flags: u64,
        tgt_flags: u64,
    ) -> sys::ublksrv_ctrl_dev_info {
        sys::ublksrv_ctrl_dev_info {
            nr_hw_queues: nr_queues,
            queue_depth: depth,
            max_io_buf_bytes: io_buf_bytes,
            dev_id: id as u32,
            ublksrv_pid: unsafe { libc::getpid() } as i32,
            flags,
            ublksrv_flags: tgt_flags,
            ..Default::default()
        }
    }

    /// Open control device file
    fn open_control_device() -> Result<fs::File, UblkError> {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(CTRL_PATH)
            .map_err(UblkError::from)
    }

    /// Initialize queue data structures
    fn init_queue_data(nr_queues: u16) -> (Vec<i32>, Vec<usize>) {
        let queue_tids = vec![0; nr_queues as usize];
        let queue_selected_cpus = vec![0; nr_queues as usize];
        (queue_tids, queue_selected_cpus)
    }

    /// Handle device lifecycle (add new device or recover existing)
    fn handle_device_lifecycle(&mut self, id: i32) -> Result<(), UblkError> {
        if self.for_add_dev() {
            self.add()?;
            // Update JSON manager with the actual allocated device ID
            self.json_manager.update_dev_id(self.dev_info.dev_id);
        } else if id >= 0 {
            if self.reload_json().is_err() {
                eprintln!("device reload json failed");
            }
            self.read_dev_info()?;
        }
        Ok(())
    }

    /// Handle device lifecycle asynchronously (add new device or recover existing)
    async fn handle_device_lifecycle_async(this: &RwLock<Self>, id: i32) -> Result<(), UblkError> {
        if Self::with(this, |ctrl| ctrl.for_add_dev()) {
            Self::add_async(this).await?;
            // Update JSON manager with the actual allocated device ID
            Self::with(this, |ctrl| {
                ctrl.json_manager.update_dev_id(ctrl.dev_info.dev_id)
            });
        } else if id >= 0 {
            if Self::with(this, |ctrl| ctrl.reload_json()).is_err() {
                eprintln!("device reload json failed");
            }
            Self::read_dev_info_async(this).await?;
        }
        Ok(())
    }

    fn is_deleted(&self) -> bool {
        self.dev_flags.intersects(Self::UBLK_CTRL_DEV_DELETED)
    }

    fn mark_deleted(&mut self) {
        self.dev_flags |= Self::UBLK_CTRL_DEV_DELETED;
    }

    fn is_disowned(&self) -> bool {
        self.dev_flags.intersects(Self::UBLK_CTRL_DEV_DISOWNED)
    }

    /// This control added the device and has not disowned it, so it is
    /// the one to delete it.
    fn owns_dev(&self) -> bool {
        self.for_add_dev() && !self.is_disowned()
    }

    /// The device has left sysfs, so it was deleted. `false` also when
    /// sysfs cannot tell: not mounted, or not readable.
    fn gone_from_sysfs(&self) -> bool {
        let class = Path::new(Self::SYSFS_CDEV_CLASS);
        let entry = class.join(format!("ublkc{}", self.dev_info.dev_id));
        class.is_dir() && matches!(entry.try_exists(), Ok(false))
    }

    pub(crate) fn disown(&mut self) {
        self.dev_flags |= Self::UBLK_CTRL_DEV_DISOWNED;
    }

    /// Detect and store driver features
    fn detect_features(&mut self) {
        self.features = self.__get_features().ok();
    }

    /// Detect and store driver features asynchronously
    async fn detect_features_async(this: &RwLock<Self>) {
        let features = Self::__get_features_async(this).await.ok();
        Self::with(this, |ctrl| ctrl.features = features);
    }

    fn new(config: UblkCtrlConfig) -> Result<UblkCtrlInner, UblkError> {
        let dev_info = Self::create_device_info(
            config.id,
            config.nr_queues,
            config.depth,
            config.io_buf_bytes,
            config.flags,
            config.tgt_flags,
        );
        let file = Self::open_control_device()?;
        let (queue_tids, queue_selected_cpus) = Self::init_queue_data(config.nr_queues);

        // Initialize control ring with default parameters
        init_ctrl_task_ring_default(16)?;

        let mut dev = UblkCtrlInner {
            name: config.name,
            file,
            dev_info,
            json_manager: UblkJsonManager::new(dev_info.dev_id),
            queue_tids,
            queue_selected_cpus,
            nr_queues_configured: 0,
            io_threads_per_queue: 1,
            dev_flags: config.dev_flags,
            force_async: false,
            force_sync: false,
            cmd_abort: None,
            features: None,
        };

        dev.detect_features();
        dev.handle_device_lifecycle(config.id)?;

        log::info!(
            "ctrl: device {} flags {:x} created",
            dev.dev_info.dev_id,
            dev.dev_flags
        );

        Ok(dev)
    }

    /// The async constructor hands back the state already behind the
    /// lock its handle keeps it in, since the commands it sends take it
    /// as one.
    async fn new_async(config: UblkCtrlConfig) -> Result<RwLock<UblkCtrlInner>, UblkError> {
        let dev_info = Self::create_device_info(
            config.id,
            config.nr_queues,
            config.depth,
            config.io_buf_bytes,
            config.flags,
            config.tgt_flags,
        );
        let file = Self::open_control_device()?;
        let (queue_tids, queue_selected_cpus) = Self::init_queue_data(config.nr_queues);

        // Initialize control ring with default parameters
        init_ctrl_task_ring_default(16)?;

        let dev = RwLock::new(UblkCtrlInner {
            name: config.name,
            file,
            dev_info,
            json_manager: UblkJsonManager::new(dev_info.dev_id),
            queue_tids,
            queue_selected_cpus,
            nr_queues_configured: 0,
            io_threads_per_queue: 1,
            dev_flags: config.dev_flags,
            force_async: false,
            force_sync: false,
            cmd_abort: None,
            features: None,
        });

        Self::detect_features_async(&dev).await;
        Self::handle_device_lifecycle_async(&dev, config.id).await?;

        Self::with(&dev, |ctrl| {
            log::info!(
                "ctrl/async: device {} flags {:x} created",
                ctrl.dev_info.dev_id,
                ctrl.dev_flags
            )
        });

        Ok(dev)
    }

    /// Legacy constructor wrapper for backward compatibility
    #[allow(clippy::too_many_arguments)]
    fn new_with_params(
        name: Option<String>,
        id: i32,
        nr_queues: u16,
        depth: u16,
        io_buf_bytes: u32,
        flags: u64,
        tgt_flags: u64,
        dev_flags: UblkFlags,
    ) -> Result<UblkCtrlInner, UblkError> {
        let config = UblkCtrlConfig::new(
            name,
            id,
            nr_queues,
            depth,
            io_buf_bytes,
            flags,
            tgt_flags,
            dev_flags,
        );
        Self::new(config)
    }

    /// Async legacy constructor wrapper for backward compatibility
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new_with_params_async(
        name: Option<String>,
        id: i32,
        nr_queues: u16,
        depth: u16,
        io_buf_bytes: u32,
        flags: u64,
        tgt_flags: u64,
        dev_flags: UblkFlags,
    ) -> Result<RwLock<UblkCtrlInner>, UblkError> {
        let config = UblkCtrlConfig::new(
            name,
            id,
            nr_queues,
            depth,
            io_buf_bytes,
            flags,
            tgt_flags,
            dev_flags,
        );
        Self::new_async(config).await
    }

    fn is_unprivileged(&self) -> bool {
        (self.dev_info.flags & (super::sys::UBLK_F_UNPRIVILEGED_DEV as u64)) != 0
    }

    pub(crate) fn get_cdev_path(&self) -> String {
        format!("{}{}", UblkCtrlInner::CDEV_PATH, self.dev_info.dev_id)
    }

    pub(crate) fn for_add_dev(&self) -> bool {
        self.dev_flags.intersects(UblkFlags::UBLK_DEV_F_ADD_DEV)
    }

    fn for_recover_dev(&self) -> bool {
        self.dev_flags.intersects(UblkFlags::UBLK_DEV_F_RECOVER_DEV)
    }

    fn dev_state_desc(&self) -> String {
        match self.dev_info.state as u32 {
            sys::UBLK_S_DEV_DEAD => "DEAD".to_string(),
            sys::UBLK_S_DEV_LIVE => "LIVE".to_string(),
            sys::UBLK_S_DEV_QUIESCED => "QUIESCED".to_string(),
            sys::UBLK_S_DEV_FAIL_IO => "FAIL_IO".to_string(),
            _ => "UNKNOWN".to_string(),
        }
    }

    /// Record the tid of one io thread of queue `qid`: thread `idx` of
    /// the queue, or with `None` the next thread that has not reported.
    pub(crate) fn store_queue_tid(&mut self, qid: u16, idx: Option<u16>, tid: i32) {
        let n = self.io_threads_per_queue as usize;
        let Some(slots) = self
            .queue_tids
            .get_mut(qid as usize * n..(qid as usize + 1) * n)
        else {
            return;
        };
        let slot = match idx {
            Some(idx) => slots.get_mut(idx as usize),
            None => slots.iter_mut().find(|t| **t == 0),
        };
        if let Some(slot) = slot {
            *slot = tid;
        }
    }

    /// Record one io thread and build the json once all have reported.
    fn configure_queue_thread(
        &mut self,
        dev: &UblkDev,
        qid: u16,
        idx: Option<u16>,
        tid: i32,
    ) -> Result<(), UblkError> {
        self.store_queue_tid(qid, idx, tid);

        self.nr_queues_configured += 1;

        // Every io thread of every queue reports once.
        if self.nr_queues_configured == self.nr_io_threads() {
            self.build_json(dev)?;
        }

        Ok(())
    }

    pub(crate) fn dump_from_json(&self) {
        self.json_manager.dump_json();
    }

    /// Returned path of this device's exported json file
    ///
    pub(crate) fn run_path(&self) -> String {
        self.json_manager.get_json_path()
    }

    /// Encode `data` as the 80-byte inline payload of a ublk control
    /// uring_cmd.
    fn ublk_ctrl_cmd_payload(dev_id: u32, data: &UblkCtrlCmdData) -> [u8; 80] {
        let cmd = sys::ublksrv_ctrl_cmd {
            addr: if (data.flags & CTRL_CMD_HAS_BUF) != 0 {
                data.addr
            } else {
                0
            },
            len: if (data.flags & CTRL_CMD_HAS_BUF) != 0 {
                data.len as u16
            } else {
                0
            },
            data: if (data.flags & CTRL_CMD_HAS_DATA) != 0 {
                [data.data]
            } else {
                [0]
            },
            dev_id,
            queue_id: u16::MAX,
            dev_path_len: data.dev_path_len,
            ..Default::default()
        };
        let c_cmd = CtrlCmd { ctrl_cmd: cmd };
        // SAFETY: reading a plain C union as its byte representation.
        unsafe { c_cmd.buf }
    }

    /// Submit one control command and block until its CQE arrives,
    /// driving the control ring through the op slab (the sync analog of
    /// the awaited ops path — the same keyspace, no raw tokens).
    ///
    /// With [`Self::cmd_abort`] set, the wait also ends when that cell
    /// reports a dead queue ring: the command is cancelled, and once
    /// its CQE is in, the ring's error is returned. START_DEV and
    /// END_USER_RECOVERY need this. They sleep in the driver until
    /// every queue thread has fetched all its io commands, which a
    /// thread without a ring never does, and nothing but a cancel (or
    /// a signal) ends that sleep.
    fn ublk_submit_cmd_sync(&mut self, data: &UblkCtrlCmdData) -> Result<i32, UblkError> {
        use std::sync::atomic::Ordering;

        /// How often an abortable command looks at its abort cell.
        const ABORT_POLL_MS: u32 = 200;

        let fd = self.file.as_raw_fd();
        let payload = Self::ublk_ctrl_cmd_payload(self.dev_info.dev_id, data);
        let mut op = Op::submit_ctrl(
            |token| crate::ops::uring_cmd80_sqe(fd, data.cmd_op, payload).user_data(token),
            Resources::None,
        )?;
        let abort = self.cmd_abort.clone();
        let mut aborted: Option<i32> = None;
        loop {
            if let Some(res) = op.try_take_result() {
                return match aborted {
                    Some(errno) => Err(UblkError::UringIOError(-errno)),
                    None => Ok(res),
                };
            }
            let poll_abort = abort.is_some() && aborted.is_none();
            if poll_abort {
                let errno = abort.as_ref().map_or(0, |a| a.load(Ordering::Acquire));
                if errno != 0 {
                    // The cancel is submitted by the wait below. The
                    // command is waited for all the same: it may still
                    // read its buffers until its CQE arrives.
                    op.cancel();
                    aborted = Some(errno);
                }
            }
            let wakers = with_ctrl_ring_mut_internal!(|r: &mut IoUring<squeue::Entry128>| {
                let res = if poll_abort && aborted.is_none() {
                    let ts = io_uring::types::Timespec::new().nsec(ABORT_POLL_MS * 1_000_000);
                    let args = io_uring::types::SubmitArgs::new().timespec(&ts);
                    r.submitter().submit_with_args(1, &args)
                } else {
                    r.submit_and_wait(1)
                };
                // A signal delivered to the daemon must not fail the
                // command: retry the wait, as reactor::wait_for_cqe does
                // for the same ring. ETIME is the abort poll period.
                match res {
                    Ok(_) => {}
                    Err(ref e)
                        if matches!(
                            e.raw_os_error(),
                            Some(libc::EINTR | libc::EBUSY | libc::ETIME)
                        ) => {}
                    Err(e) => return Err(UblkError::IOError(e)),
                }
                let (_, wakers) = crate::op::ublk_reap_and_wake(r, |_, _, _| {});
                Ok::<_, UblkError>(wakers)
            })?;
            // Async op futures drained alongside this sync command wake
            // outside the ring borrow (a waker may run inline).
            wakers.wake_all();
        }
    }

    fn ublk_ctrl_need_retry(
        new_data: &mut UblkCtrlCmdData,
        data: &UblkCtrlCmdData,
        res: i32,
    ) -> bool {
        let legacy_op = data.cmd_op & 0xff;

        // Needn't to retry:
        //
        // 1) command is completed successfully
        //
        // 2) this is new command which has been issued via ioctl encoding
        // already
        //
        // 3) the driver understood the command and found no such device:
        // the legacy opcode would answer the same, and the retry's
        // -EOPNOTSUPP on a kernel without legacy opcodes would hide the
        // real reason from the caller (e.g. DEL_DEV racing the device's
        // own removal)
        if res >= 0
            || res == -libc::EBUSY
            || res == -libc::ENODEV
            || (legacy_op > sys::UBLK_CMD_GET_DEV_INFO2)
        {
            false
        } else {
            *new_data = *data;
            new_data.cmd_op = legacy_op;
            true
        }
    }

    /// Map a control command's CQE result: a negative errno is an
    /// error, `-EBUSY` included (`start_user_recover` retries on it,
    /// `quiesce_dev` reports it as the timeout it is).
    fn ublk_err_to_result(res: i32) -> Result<i32, UblkError> {
        if res >= 0 {
            Ok(res)
        } else {
            Err(UblkError::UringIOError(res))
        }
    }

    /// Send one control command on this thread's control ring and await
    /// it. The state behind `this` is taken only for the steps between
    /// the awaits, see [`Self::with`]; the control fd it borrows lives as
    /// long as `this`, which outlives the command.
    async fn ublk_ctrl_cmd_result_async(
        this: &RwLock<Self>,
        data: &UblkCtrlCmdData,
    ) -> Result<i32, UblkError> {
        // Enforce async/await API usage: async methods can only be used when UBLK_CTRL_ASYNC_AWAIT is set
        let (allowed, fd) = Self::with(this, |ctrl| {
            let allowed = ctrl.force_async
                || ctrl
                    .dev_flags
                    .contains(UblkCtrlInner::UBLK_CTRL_ASYNC_AWAIT);
            (allowed, ctrl.file.as_raw_fd())
        });
        if !allowed {
            log::warn!("Warn: async cmd {:x} is run from sync context", data.cmd_op);
            return Err(UblkError::OtherError(-libc::EPERM));
        }

        let mut new_data = *data;
        let mut res: i32 = 0;

        for _ in 0..2 {
            let (old_buf, path_buf, dev_id) = Self::with(this, |ctrl| {
                let (old_buf, path_buf) = new_data.prep_un_privileged_dev_path(ctrl);
                (old_buf, path_buf, ctrl.dev_info.dev_id)
            });
            // The op owns the payload buffer while the command is in
            // flight -- dropping this future mid-await can no longer free
            // memory the kernel still reads from io-wq -- and hands it
            // back for the read-back copy below. The unprivileged prep
            // already produced such a box (path + payload); every other
            // buffer command gets one here.
            let owned = match path_buf {
                Some(buf) => Some((None, buf)),
                None => new_data
                    .own_payload()
                    .map(|(caller_addr, buf)| (Some(caller_addr), buf)),
            };
            let payload = Self::ublk_ctrl_cmd_payload(dev_id, &new_data);
            res = match owned {
                // SAFETY: the payload's addr points into `buf`, whose
                // liveness the op guarantees.
                Some((caller_addr, buf)) => {
                    let (res, buf) =
                        unsafe { crate::ops::uring_cmd80_buf(fd, new_data.cmd_op, payload, buf) }?
                            .await;
                    match caller_addr {
                        Some(addr) => new_data.unown_payload(addr, &buf),
                        None => Self::with(this, |ctrl| {
                            new_data.unprep_un_privileged_dev_path(ctrl, old_buf)
                        }),
                    }
                    drop(buf);
                    res
                }
                // SAFETY: the payload references no memory at all.
                None => unsafe { crate::ops::uring_cmd80(fd, new_data.cmd_op, payload) }?.await,
            };

            trace!("ublk_ctrl_cmd_async: cmd {:x} res {}", data.cmd_op, res);
            if !Self::ublk_ctrl_need_retry(&mut new_data, data, res) {
                break;
            }
        }

        Self::ublk_err_to_result(res)
    }

    fn ublk_ctrl_cmd_result(&mut self, data: &UblkCtrlCmdData) -> Result<i32, UblkError> {
        // Enforce non-async API usage: sync methods can only be used when UBLK_CTRL_ASYNC_AWAIT is NOT set
        if !self.force_sync
            && self
                .dev_flags
                .contains(UblkCtrlInner::UBLK_CTRL_ASYNC_AWAIT)
        {
            log::warn!("Warn: sync cmd {:x} is run from async context", data.cmd_op);
            return Err(UblkError::OtherError(-libc::EPERM));
        }

        let mut new_data = *data;
        let mut res: i32 = 0;

        for _ in 0..2 {
            // `path_buf` outlives the blocking submit below, and unprep's
            // read-back happens before it drops at the loop bottom.
            let (old_buf, path_buf) = new_data.prep_un_privileged_dev_path(self);
            res = self.ublk_submit_cmd_sync(&new_data)?;
            new_data.unprep_un_privileged_dev_path(self, old_buf);
            drop(path_buf);

            trace!("ublk_ctrl_cmd: cmd {:x} res {}", data.cmd_op, res);
            if !Self::ublk_ctrl_need_retry(&mut new_data, data, res) {
                break;
            }
        }

        Self::ublk_err_to_result(res)
    }

    /// Send a control command whose CQE result carries nothing but
    /// success: `Ok(())`, or the errno. The commands that answer with a
    /// value (REG_BUF's buffer index) use [`Self::ublk_ctrl_cmd_result`].
    fn ublk_ctrl_cmd(&mut self, data: &UblkCtrlCmdData) -> Result<(), UblkError> {
        self.ublk_ctrl_cmd_result(data).map(drop)
    }

    async fn ublk_ctrl_cmd_async(
        this: &RwLock<Self>,
        data: &UblkCtrlCmdData,
    ) -> Result<(), UblkError> {
        Self::ublk_ctrl_cmd_result_async(this, data).await.map(drop)
    }

    /// Send a command that reads the device info back (ADD_DEV,
    /// GET_DEV_INFO, GET_DEV_INFO2). The driver fills a copy, stored
    /// into `dev_info` once the command has succeeded, so the state is
    /// not borrowed while the command runs.
    async fn dev_info_cmd_async(
        this: &RwLock<Self>,
        cmd_op: u32,
        no_dev_path: bool,
    ) -> Result<(), UblkError> {
        let mut info = Self::with(this, |ctrl| ctrl.dev_info);
        let data = UblkCtrlCmdData::new_read_buffer_cmd(
            cmd_op,
            std::ptr::addr_of_mut!(info) as u64,
            core::mem::size_of::<sys::ublksrv_ctrl_dev_info>() as u32,
            no_dev_path,
        );
        Self::ublk_ctrl_cmd_async(this, &data).await?;
        Self::with(this, |ctrl| ctrl.dev_info = info);
        Ok(())
    }

    /// Prepare ADD_DEV command data
    /// ADD_DEV is a read-back command: the driver fills in the assigned
    /// dev_id and its own view of the info before completing.
    fn prepare_add_cmd(&self) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_read_buffer_cmd(
            sys::UBLK_U_CMD_ADD_DEV,
            std::ptr::addr_of!(self.dev_info) as u64,
            core::mem::size_of::<sys::ublksrv_ctrl_dev_info>() as u32,
            true, // no_dev_path
        )
    }

    fn add(&mut self) -> Result<(), UblkError> {
        let data = self.prepare_add_cmd();
        self.ublk_ctrl_cmd(&data)
    }

    /// Add this device asynchronously
    ///
    async fn add_async(this: &RwLock<Self>) -> Result<(), UblkError> {
        // As `prepare_add_cmd`: ADD_DEV reads the assigned info back.
        Self::dev_info_cmd_async(this, sys::UBLK_U_CMD_ADD_DEV, true).await
    }

    /// Prepare DEL_DEV command data  
    fn prepare_del_cmd(&self, force_async: bool) -> UblkCtrlCmdData {
        let cmd_op = if force_async
            || self
                .dev_flags
                .intersects(UblkFlags::UBLK_DEV_F_DEL_DEV_ASYNC)
        {
            sys::UBLK_U_CMD_DEL_DEV_ASYNC
        } else {
            sys::UBLK_U_CMD_DEL_DEV
        };
        UblkCtrlCmdData::new_simple_cmd(cmd_op)
    }

    /// Remove this device
    ///
    fn del(&mut self) -> Result<(), UblkError> {
        if self.is_deleted() {
            return Ok(());
        }

        let data = self.prepare_del_cmd(false);
        self.ublk_ctrl_cmd(&data)?;
        self.mark_deleted();
        Ok(())
    }

    /// Delete the device this control added, while the caller still holds
    /// its char device open.
    ///
    /// An open char device keeps the driver from freeing the device's id,
    /// so a command by id reaches this device and no other. Once it is
    /// closed, a device deleted from outside (`DEL_DEV` from another
    /// process) frees its id, the next `ADD_DEV` on the host may get it,
    /// and a `DEL_DEV` by id at drop would delete that new device and then
    /// wait until it is released.
    ///
    /// `DEL_DEV_ASYNC`, because `DEL_DEV` waits for the very close the
    /// caller is holding back. If it fails, nothing more is sent. The
    /// usual reasons are a driver without it (before Linux 6.9) and an
    /// unprivileged device whose char device node is gone. A device
    /// deleted from outside has already left sysfs and is marked deleted
    /// here; one that was only stopped keeps its id until it is deleted,
    /// which the drop does.
    fn del_while_open(&mut self) {
        if !self.owns_dev() {
            return;
        }
        if let Err(e) = self.del_async() {
            let id = self.dev_info.dev_id;
            trace!("ctrl: DEL_DEV_ASYNC of device {} failed: {}", id, e);
            if self.gone_from_sysfs() {
                self.mark_deleted();
            }
        }
    }

    /// Remove this device
    ///
    fn del_async(&mut self) -> Result<(), UblkError> {
        if self.is_deleted() {
            return Ok(());
        }

        let data = self.prepare_del_cmd(true);
        self.ublk_ctrl_cmd(&data)?;
        self.mark_deleted();
        Ok(())
    }

    /// Delete this device using proper async/await pattern
    ///
    /// This method provides the same functionality as del() but uses the
    /// async uring infrastructure. It follows the same command selection
    /// logic as the synchronous version, choosing between DEL_DEV_ASYNC
    /// and DEL_DEV commands based on device flags.
    ///
    pub(crate) async fn del_async_await(this: &RwLock<Self>) -> Result<(), UblkError> {
        if Self::with(this, |ctrl| ctrl.is_deleted()) {
            return Ok(());
        }

        let data = Self::with(this, |ctrl| ctrl.prepare_del_cmd(true));
        Self::ublk_ctrl_cmd_async(this, &data).await?;
        Self::with(this, |ctrl| ctrl.mark_deleted());
        Ok(())
    }

    /// Prepare GET_FEATURES command data
    fn prepare_get_features_cmd(features_ptr: u64) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_read_buffer_cmd(
            sys::UBLK_U_CMD_GET_FEATURES,
            features_ptr,
            core::mem::size_of::<u64>() as u32,
            true, // no_dev_path
        )
    }

    fn __get_features(&mut self) -> Result<u64, UblkError> {
        let features = 0_u64;
        let data = Self::prepare_get_features_cmd(std::ptr::addr_of!(features) as u64);
        self.ublk_ctrl_cmd(&data)?;
        Ok(features)
    }

    async fn __get_features_async(this: &RwLock<Self>) -> Result<u64, UblkError> {
        let features = 0_u64;
        let data = Self::prepare_get_features_cmd(std::ptr::addr_of!(features) as u64);
        Self::ublk_ctrl_cmd_async(this, &data).await?;
        Ok(features)
    }

    /// Prepare read device info command data
    fn prepare_read_dev_info_cmd(&self, cmd_op: u32) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_read_buffer_cmd(
            cmd_op,
            std::ptr::addr_of!(self.dev_info) as u64,
            core::mem::size_of::<sys::ublksrv_ctrl_dev_info>() as u32,
            false, // need dev_path
        )
    }

    fn __read_dev_info(&mut self) -> Result<(), UblkError> {
        let data = self.prepare_read_dev_info_cmd(sys::UBLK_U_CMD_GET_DEV_INFO);
        self.ublk_ctrl_cmd(&data)
    }

    fn __read_dev_info2(&mut self) -> Result<(), UblkError> {
        let data = self.prepare_read_dev_info_cmd(sys::UBLK_U_CMD_GET_DEV_INFO2);
        self.ublk_ctrl_cmd(&data)
    }

    fn read_dev_info(&mut self) -> Result<(), UblkError> {
        self.__read_dev_info2().or_else(|_| self.__read_dev_info())
    }

    /// Async version of read_dev_info() - retrieve device info from ublk driver
    ///
    pub(crate) async fn read_dev_info_async(this: &RwLock<Self>) -> Result<(), UblkError> {
        match Self::dev_info_cmd_async(this, sys::UBLK_U_CMD_GET_DEV_INFO2, false).await {
            Ok(()) => Ok(()),
            Err(_) => Self::dev_info_cmd_async(this, sys::UBLK_U_CMD_GET_DEV_INFO, false).await,
        }
    }

    /// Prepare START_DEV command data
    fn prepare_start_cmd(pid: i32) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_data_cmd(sys::UBLK_U_CMD_START_DEV, pid as u64)
    }

    /// Start this device by sending command to ublk driver
    ///
    fn start(&mut self, pid: i32) -> Result<(), UblkError> {
        let data = Self::prepare_start_cmd(pid);
        self.ublk_ctrl_cmd(&data)
    }

    /// Start this device by sending command to ublk driver
    ///
    async fn start_async(this: &RwLock<Self>, pid: i32) -> Result<(), UblkError> {
        let data = Self::prepare_start_cmd(pid);
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// Prepare STOP_DEV command data
    fn prepare_stop_cmd() -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_simple_cmd(sys::UBLK_U_CMD_STOP_DEV)
    }

    /// Prepare QUIESCE_DEV command data.
    fn prepare_quiesce_cmd(timeout_ms: u64) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_data_cmd(sys::UBLK_U_CMD_QUIESCE_DEV, timeout_ms)
    }

    /// Stop this device by sending command to ublk driver
    ///
    fn stop(&mut self) -> Result<(), UblkError> {
        let data = Self::prepare_stop_cmd();
        self.ublk_ctrl_cmd(&data)
    }

    /// Stop this device by sending command to ublk driver asynchronously
    ///
    pub(crate) async fn stop_async(this: &RwLock<Self>) -> Result<(), UblkError> {
        let data = Self::prepare_stop_cmd();
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// Quiesce this device by sending command to the ublk driver.
    fn quiesce(&mut self, timeout_ms: u64) -> Result<(), UblkError> {
        let data = Self::prepare_quiesce_cmd(timeout_ms);
        self.ublk_ctrl_cmd(&data)
    }

    /// Quiesce this device by sending command to the ublk driver asynchronously
    pub(crate) async fn quiesce_async(
        this: &RwLock<Self>,
        timeout_ms: u64,
    ) -> Result<(), UblkError> {
        let data = Self::prepare_quiesce_cmd(timeout_ms);
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// Prepare UPDATE_SIZE command data.
    ///
    /// The driver assigns `data[0]` straight into `params.basic.dev_sectors`,
    /// so the wire value is sectors while our callers speak bytes.
    ///
    /// Reject a size that is not a whole number of *logical blocks* rather
    /// than truncating it. The driver validates `dev_sectors` nowhere, and
    /// this resizes a *live* disk, so silently rounding down is never what the
    /// caller meant.
    ///
    /// Alignment is against the device's logical block size, not the 512-byte
    /// sector the command is expressed in. Those differ whenever
    /// `logical_bs_shift > 9`: on a 4096-byte device a capacity that is merely
    /// sector aligned leaves a partial final block, which the block layer
    /// cannot address.
    fn prepare_update_size_cmd(
        dev_size: u64,
        logical_bs_shift: u8,
    ) -> Result<UblkCtrlCmdData, UblkError> {
        let bs = 1_u64 << logical_bs_shift;

        if !dev_size.is_multiple_of(bs) {
            return Err(UblkError::InvalidVal);
        }
        Ok(UblkCtrlCmdData::new_data_cmd(
            sys::UBLK_U_CMD_UPDATE_SIZE,
            dev_size >> 9,
        ))
    }

    /// Refuse UPDATE_SIZE when the driver would dereference a NULL disk.
    ///
    /// The driver only started checking `ub_disk` in 25966fc09769 ("ublk: fix
    /// NULL pointer dereference in ublk_ctrl_set_size()", v7.0-rc4, Cc:
    /// stable), while the command dates from v6.16, so older kernels do not
    /// return -ENODEV here.  `ub_disk` is written in exactly two places: it is
    /// cleared in ublk_detach_disk(), which sets UBLK_S_DEV_DEAD two lines
    /// earlier, and set in start_dev before the state goes LIVE.  So DEAD
    /// covers every case where the disk is gone.
    ///
    /// Test DEAD rather than LIVE: a QUIESCED or FAIL_IO device keeps its
    /// disk, and the driver resizes it happily.
    fn reject_update_size_without_disk(&mut self) -> Result<(), UblkError> {
        self.read_dev_info()?;
        if self.dev_info.state as u32 == sys::UBLK_S_DEV_DEAD {
            return Err(UblkError::OtherError(-libc::ENODEV));
        }
        Ok(())
    }

    /// Resize this device by sending command to the ublk driver.
    ///
    /// The disk check comes first: the logical block size is only meaningful
    /// once the device is started, since that is when SET_PARAMS runs.
    fn update_size(&mut self, dev_size: u64) -> Result<(), UblkError> {
        self.reject_update_size_without_disk()?;

        let mut p = sys::ublk_params {
            ..Default::default()
        };
        self.get_params(&mut p)?;

        let data = Self::prepare_update_size_cmd(dev_size, p.basic.logical_bs_shift)?;
        self.ublk_ctrl_cmd(&data)
    }

    /// Resize this device by sending command to the ublk driver asynchronously
    pub(crate) async fn update_size_async(
        this: &RwLock<Self>,
        dev_size: u64,
    ) -> Result<(), UblkError> {
        Self::read_dev_info_async(this).await?;
        if Self::with(this, |ctrl| ctrl.dev_info.state) as u32 == sys::UBLK_S_DEV_DEAD {
            return Err(UblkError::OtherError(-libc::ENODEV));
        }

        let mut p = sys::ublk_params {
            ..Default::default()
        };
        Self::get_params_async(this, &mut p).await?;

        let data = Self::prepare_update_size_cmd(dev_size, p.basic.logical_bs_shift)?;
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// Describe `buf` for REG_BUF: the mapping's own address and length,
    /// read-only mappings pinned without FOLL_WRITE.
    fn shmem_buf_reg(buf: &ShmemBuf) -> sys::ublk_shmem_buf_reg {
        sys::ublk_shmem_buf_reg {
            addr: buf.as_ptr() as u64,
            len: buf.len() as u64,
            flags: if buf.is_read_only() {
                sys::UBLK_SHMEM_BUF_READ_ONLY
            } else {
                0
            },
            reserved: 0,
        }
    }

    /// Prepare REG_BUF command data.  `reg` is passed by address, so it has
    /// to outlive the submission.
    fn prepare_reg_buf_cmd(reg: &sys::ublk_shmem_buf_reg) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_write_buffer_cmd(
            sys::UBLK_U_CMD_REG_BUF,
            std::ptr::addr_of!(*reg) as u64,
            core::mem::size_of::<sys::ublk_shmem_buf_reg>() as u32,
            false, // need dev_path
        )
    }

    /// Prepare UNREG_BUF command data: the driver reads the index from data[0].
    fn prepare_unreg_buf_cmd(index: u16) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_data_cmd(sys::UBLK_U_CMD_UNREG_BUF, index as u64)
    }

    /// REG_BUF answers with the buffer index in the CQE result; a value
    /// the driver cannot have produced is an error too.
    fn shmem_index_from_result(res: i32) -> Result<u16, UblkError> {
        match u16::try_from(res) {
            Ok(index) => Ok(index),
            Err(_) if res < 0 => Err(UblkError::UringIOError(res)),
            // The driver allocates indexes below USHRT_MAX; anything larger
            // is not a shmem buffer this crate knows how to address.
            Err(_) => Err(UblkError::OtherError(-libc::ERANGE)),
        }
    }

    fn register_shmem_buf(&mut self, buf: &ShmemBuf) -> Result<u16, UblkError> {
        let reg = Self::shmem_buf_reg(buf);
        let data = Self::prepare_reg_buf_cmd(&reg);
        Self::shmem_index_from_result(self.ublk_ctrl_cmd_result(&data)?)
    }

    pub(crate) async fn register_shmem_buf_async(
        this: &RwLock<Self>,
        buf: &ShmemBuf,
    ) -> Result<u16, UblkError> {
        let reg = Self::shmem_buf_reg(buf);
        let data = Self::prepare_reg_buf_cmd(&reg);
        Self::shmem_index_from_result(Self::ublk_ctrl_cmd_result_async(this, &data).await?)
    }

    fn unregister_shmem_buf(&mut self, index: u16) -> Result<(), UblkError> {
        let data = Self::prepare_unreg_buf_cmd(index);
        match self.ublk_ctrl_cmd_result(&data)? {
            0 => Ok(()),
            res => Err(UblkError::UringIOError(res)),
        }
    }

    pub(crate) async fn unregister_shmem_buf_async(
        this: &RwLock<Self>,
        index: u16,
    ) -> Result<(), UblkError> {
        let data = Self::prepare_unreg_buf_cmd(index);
        match Self::ublk_ctrl_cmd_result_async(this, &data).await? {
            0 => Ok(()),
            res => Err(UblkError::UringIOError(res)),
        }
    }

    /// Prepare GET_PARAMS command data
    fn prepare_get_params_cmd(params: &mut sys::ublk_params) -> UblkCtrlCmdData {
        params.len = core::mem::size_of::<sys::ublk_params>() as u32;
        UblkCtrlCmdData::new_read_buffer_cmd(
            sys::UBLK_U_CMD_GET_PARAMS,
            params as *const sys::ublk_params as u64,
            params.len,
            false, // need dev_path
        )
    }

    /// Retrieve this device's parameter from ublk driver by
    /// sending command
    ///
    /// Can't pass params by reference(&mut), why?
    fn get_params(&mut self, params: &mut sys::ublk_params) -> Result<(), UblkError> {
        let data = Self::prepare_get_params_cmd(params);
        self.ublk_ctrl_cmd(&data)
    }

    /// Retrieve this device's parameter from ublk driver by
    /// sending command in async/.await
    pub(crate) async fn get_params_async(
        this: &RwLock<Self>,
        params: &mut sys::ublk_params,
    ) -> Result<(), UblkError> {
        let data = Self::prepare_get_params_cmd(params);
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// Send this device's parameter to ublk driver
    ///
    /// Note: device parameter has to send to driver before starting
    /// this device
    fn set_params(&mut self, params: &sys::ublk_params) -> Result<(), UblkError> {
        let mut p = *params;

        p.len = core::mem::size_of::<sys::ublk_params>() as u32;
        let data = UblkCtrlCmdData::new_write_buffer_cmd(
            sys::UBLK_U_CMD_SET_PARAMS,
            std::ptr::addr_of!(p) as u64,
            p.len,
            false, // need dev_path
        );

        self.ublk_ctrl_cmd(&data)
    }

    /// Send this device's parameter to ublk driver asynchronously
    ///
    /// Note: device parameter has to send to driver before starting
    /// this device
    pub(crate) async fn set_params_async(
        this: &RwLock<Self>,
        params: &sys::ublk_params,
    ) -> Result<(), UblkError> {
        let mut p = *params;

        p.len = core::mem::size_of::<sys::ublk_params>() as u32;
        let data = UblkCtrlCmdData::new_write_buffer_cmd(
            sys::UBLK_U_CMD_SET_PARAMS,
            std::ptr::addr_of!(p) as u64,
            p.len,
            false, // need dev_path
        );
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// Prepare GET_QUEUE_AFFINITY command data
    fn prepare_get_queue_affinity_cmd(q: u16, bm: &mut UblkQueueAffinity) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_data_buffer_cmd(
            sys::UBLK_U_CMD_GET_QUEUE_AFFINITY,
            q as u64,
            bm.addr() as u64,
            bm.buf_len() as u32,
            true, // read_buffer
        )
    }

    fn get_queue_affinity(&mut self, q: u16, bm: &mut UblkQueueAffinity) -> Result<(), UblkError> {
        let data = Self::prepare_get_queue_affinity_cmd(q, bm);
        self.ublk_ctrl_cmd(&data)
    }

    /// Retrieving the specified queue's affinity from ublk driver in async/.await
    ///
    pub(crate) async fn get_queue_affinity_async(
        this: &RwLock<Self>,
        q: u16,
        bm: &mut UblkQueueAffinity,
    ) -> Result<(), UblkError> {
        let data = Self::prepare_get_queue_affinity_cmd(q, bm);
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// Prepare START_USER_RECOVERY command data
    fn prepare_start_user_recover_cmd() -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_simple_cmd(sys::UBLK_U_CMD_START_USER_RECOVERY)
    }

    fn __start_user_recover(&mut self) -> Result<(), UblkError> {
        let data = Self::prepare_start_user_recover_cmd();
        self.ublk_ctrl_cmd(&data)
    }

    pub(crate) async fn __start_user_recover_async(this: &RwLock<Self>) -> Result<(), UblkError> {
        let data = Self::prepare_start_user_recover_cmd();
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// Prepare END_USER_RECOVERY command data
    fn prepare_end_user_recover_cmd(pid: i32) -> UblkCtrlCmdData {
        UblkCtrlCmdData::new_data_cmd(sys::UBLK_U_CMD_END_USER_RECOVERY, pid as u64)
    }

    /// End user recover for this device, do similar thing done in start_dev()
    ///
    fn end_user_recover(&mut self, pid: i32) -> Result<(), UblkError> {
        let data = Self::prepare_end_user_recover_cmd(pid);
        self.ublk_ctrl_cmd(&data)
    }

    /// End user recover for this device, do similar thing done in start_dev()
    ///
    async fn end_user_recover_async(this: &RwLock<Self>, pid: i32) -> Result<(), UblkError> {
        let data = Self::prepare_end_user_recover_cmd(pid);
        Self::ublk_ctrl_cmd_async(this, &data).await
    }

    /// States START/END_USER_RECOVERY accept, as `ublk_dev_in_recoverable_state()`.
    fn in_recoverable_state(state: u16) -> bool {
        state == sys::UBLK_S_DEV_QUIESCED as u16 || state == sys::UBLK_S_DEV_FAIL_IO as u16
    }

    fn prep_start_dev(&mut self, dev: &UblkDev) -> Result<(), UblkError> {
        self.read_dev_info()?;
        if self.dev_info.state == sys::UBLK_S_DEV_LIVE as u16 {
            return Ok(());
        }

        if !Self::in_recoverable_state(self.dev_info.state) {
            self.set_params(&dev.tgt.params)?;
            self.flush_json()?;
        } else if self.for_recover_dev() {
            self.flush_json()?;
        } else {
            return Err(UblkError::OtherError(-libc::EINVAL));
        };

        Ok(())
    }

    /// Prepare to start device asynchronously - async version of prep_start_dev
    async fn prep_start_dev_async(this: &RwLock<Self>, dev: &UblkDev) -> Result<(), UblkError> {
        Self::read_dev_info_async(this).await?;
        let state = Self::with(this, |ctrl| ctrl.dev_info.state);
        if state == sys::UBLK_S_DEV_LIVE as u16 {
            return Ok(());
        }

        if !Self::in_recoverable_state(state) {
            Self::set_params_async(this, &dev.tgt.params).await?;
            Self::with(this, |ctrl| ctrl.flush_json())?;
        } else if Self::with(this, |ctrl| ctrl.for_recover_dev()) {
            Self::with(this, |ctrl| ctrl.flush_json())?;
        } else {
            return Err(UblkError::OtherError(-libc::EINVAL));
        };

        Ok(())
    }

    pub(crate) async fn start_dev_async(
        this: &RwLock<Self>,
        dev: &UblkDev,
    ) -> Result<(), UblkError> {
        Self::prep_start_dev_async(this, dev).await?;

        let (state, recover) =
            Self::with(this, |ctrl| (ctrl.dev_info.state, ctrl.for_recover_dev()));
        if !Self::in_recoverable_state(state) {
            Self::start_async(this, unsafe { libc::getpid() as i32 }).await
        } else if recover {
            Self::end_user_recover_async(this, unsafe { libc::getpid() as i32 }).await
        } else {
            Err(crate::UblkError::OtherError(-libc::EINVAL))
        }
    }

    /// Flush this device's json info as file
    fn flush_json(&mut self) -> Result<(), UblkError> {
        // flushing json should only be done in case of adding new device
        // or recovering old device
        if !self.for_add_dev() && !self.for_recover_dev() {
            return Ok(());
        }

        self.json_manager.flush_json()
    }

    /// Build json info for this device
    ///
    /// # Arguments:
    ///
    /// * `dev`: this device's UblkDev instance
    /// * `affi`: queue affinity vector, in which each item stores the queue's affinity
    /// * `tids`: queue pthread tid vector, in which each item stores the queue's
    ///   pthread tid
    ///
    /// Build JSON data with provided queue affinities
    fn build_json_with_affinities(
        &self,
        dev: &UblkDev,
        queue_affinities: &[UblkQueueAffinity],
    ) -> serde_json::Value {
        let tgt_data = dev.get_target_json();
        let mut map: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();

        for qid in 0..dev.dev_info.nr_hw_queues {
            let affinity = &queue_affinities[qid as usize];

            // `tid` is the queue's first io thread, and the only key
            // readers older than 0.5.0 know; `tids` lists all of them.
            let tids = self.queue_tids_of(qid);
            map.insert(
                format!("{}", qid),
                serde_json::json!({
                    "qid": qid,
                    "tid": tids.first().copied().unwrap_or(0),
                    "tids": tids,
                    "affinity": affinity.to_bits_vec(),
                }),
            );
        }

        let mut json = serde_json::json!({
            "dev_info": dev.dev_info,
            "target": dev.tgt,
            "target_flags": dev.flags.bits(),
            // With UBLK_DEV_F_SEQ_TAG_PARTITION in `target_flags`, the
            // tag layout a recovery restores, see `apply_tag_layout`.
            Self::JSON_IO_THREADS: self.io_threads_per_queue,
        });

        if let Some(val) = tgt_data {
            json["target_data"] = val.clone()
        }

        json["queues"] = serde_json::Value::Object(map);
        json
    }

    /// Build JSON data for device
    fn build_json_internal(&mut self, dev: &UblkDev) -> Result<serde_json::Value, UblkError> {
        let mut queue_affinities = Vec::with_capacity(dev.dev_info.nr_hw_queues as usize);

        for qid in 0..dev.dev_info.nr_hw_queues {
            let affinity = self.get_queue_affinity_effective(qid)?;
            queue_affinities.push(affinity);
        }

        Ok(self.build_json_with_affinities(dev, &queue_affinities))
    }

    /// Build JSON data for device (async)
    async fn build_json_internal_async(
        this: &RwLock<Self>,
        dev: &UblkDev,
    ) -> Result<serde_json::Value, UblkError> {
        let mut queue_affinities = Vec::with_capacity(dev.dev_info.nr_hw_queues as usize);

        for qid in 0..dev.dev_info.nr_hw_queues {
            let affinity = Self::get_queue_affinity_effective_async(this, qid).await?;
            queue_affinities.push(affinity);
        }

        Ok(Self::with(this, |ctrl| {
            ctrl.build_json_with_affinities(dev, &queue_affinities)
        }))
    }

    /// Update existing JSON with queue thread IDs
    fn update_json_queue_tids(&mut self, dev: &UblkDev) -> bool {
        if !self.json_manager.get_json().is_null()
            && self.json_manager.get_json().is_object()
            && !self.json_manager.get_json().as_object().unwrap().is_empty()
        {
            for qid in 0..dev.dev_info.nr_hw_queues {
                let tids = self.queue_tids_of(qid).to_vec();
                let queue = self
                    .json_manager
                    .get_json_mut()
                    .get_mut("queues")
                    .and_then(|queues| queues.get_mut(qid.to_string()));
                if let Some(queue) = queue.filter(|q| q.is_object()) {
                    queue["tid"] = serde_json::json!(tids.first().copied().unwrap_or(0));
                    queue["tids"] = serde_json::json!(tids);
                }
            }
            // A recovery may have been given another tag layout than
            // the file records: keep the file describing this server.
            let n = self.io_threads_per_queue;
            let sequential = self
                .dev_flags
                .contains(UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION);
            let json = self.json_manager.get_json_mut();
            json[Self::JSON_IO_THREADS] = serde_json::json!(n);
            if let Some(flags) = json.get("target_flags").and_then(|f| f.as_u64()) {
                let seq = UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION.bits() as u64;
                json["target_flags"] = serde_json::json!(if sequential {
                    flags | seq
                } else {
                    flags & !seq
                });
            }
            true
        } else {
            false
        }
    }

    fn build_json(&mut self, dev: &UblkDev) -> Result<(), UblkError> {
        // Update queue thread IDs if JSON already exists
        if self.update_json_queue_tids(dev) {
            return Ok(());
        }

        let json = self.build_json_internal(dev)?;
        self.json_manager.set_json(json);
        Ok(())
    }

    pub(crate) async fn build_json_async(
        this: &RwLock<Self>,
        dev: &UblkDev,
    ) -> Result<(), UblkError> {
        // Update queue thread IDs if JSON already exists
        if Self::with(this, |ctrl| ctrl.update_json_queue_tids(dev)) {
            return Ok(());
        }

        let json = Self::build_json_internal_async(this, dev).await?;
        Self::with(this, |ctrl| ctrl.json_manager.set_json(json));
        Ok(())
    }

    /// Reload json info for this device
    ///
    fn reload_json(&mut self) -> Result<(), UblkError> {
        self.json_manager.reload_json()
    }

    /// Dump this device info
    ///
    /// The 1st part is from UblkCtrl.dev_info, and the 2nd part is
    /// retrieved from device's exported json file
    /// Print device info after data has been collected
    pub(crate) fn dump_device_info(&self, p: &sys::ublk_params) {
        let info = &self.dev_info;
        println!(
            "\ndev id {}: nr_hw_queues {} queue_depth {} block size {} dev_capacity {}",
            info.dev_id,
            info.nr_hw_queues,
            info.queue_depth,
            1 << p.basic.logical_bs_shift,
            p.basic.dev_sectors
        );
        println!(
            "\tmax rq size {} daemon pid {} flags 0x{:x} state {}",
            info.max_io_buf_bytes,
            info.ublksrv_pid,
            info.flags,
            self.dev_state_desc()
        );
        println!(
            "\tublkc: {}:{} ublkb: {}:{} owner: {}:{}",
            p.devt.char_major,
            p.devt.char_minor,
            p.devt.disk_major,
            p.devt.disk_minor,
            info.owner_uid,
            info.owner_gid
        );
    }

    /// Validate input parameter and return InvalidVal error if condition fails
    fn validate_param(condition: bool) -> Result<(), UblkError> {
        if condition {
            Ok(())
        } else {
            Err(UblkError::InvalidVal)
        }
    }

    /// New one ublk control device
    ///
    /// # Arguments:
    ///
    /// * `id`: device id, or let driver allocate one if -1 is passed
    /// * `nr_queues`: how many hw queues allocated for this device
    /// * `depth`: each hw queue's depth
    /// * `io_buf_bytes`: max buf size for each IO
    /// * `flags`: flags for setting ublk device
    /// * `for_add`: is for adding new device
    /// * `dev_flags`: global flags as userspace side feature, will be
    ///   shared with UblkDev and UblkQueue
    ///
    /// ublk control device is for sending command to driver, and maintain
    /// device exported json file, dump, or any misc management task.
    ///
    #[allow(clippy::too_many_arguments)]
    /// Validate parameters for new UblkCtrl creation
    pub(crate) fn validate_new_params(
        flags: u64,
        dev_flags: UblkFlags,
        id: i32,
        nr_queues: u16,
        depth: u16,
        io_buf_bytes: u32,
    ) -> Result<(), UblkError> {
        Self::validate_param((flags & !Self::UBLK_DRV_F_ALL) == 0)?;

        Self::validate_param(!dev_flags.intersects(crate::ublk_internal_flags_all!()))?;

        if !Path::new(CTRL_PATH).exists() {
            eprintln!("Please run `modprobe ublk_drv` first");
            return Err(UblkError::OtherError(-libc::ENOENT));
        }

        // Check mlock feature compatibility
        if dev_flags.intersects(UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER) {
            // mlock feature is incompatible with certain other features
            Self::validate_param(
                (flags & sys::UBLK_F_USER_COPY as u64) == 0
                    && (flags & sys::UBLK_F_AUTO_BUF_REG as u64) == 0
                    && (flags & sys::UBLK_F_SUPPORT_ZERO_COPY as u64) == 0,
            )?;
        }

        Self::validate_param(id >= -1)?;
        Self::validate_param(u32::from(nr_queues) <= sys::UBLK_MAX_NR_QUEUES)?;
        Self::validate_param(u32::from(depth) <= sys::UBLK_MAX_QUEUE_DEPTH)?;

        let page_sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u32;
        Self::validate_param(io_buf_bytes <= MAX_BUF_SZ && (io_buf_bytes & (page_sz - 1)) == 0)?;

        Ok(())
    }

    /// Validate queue ID bounds
    fn validate_queue_id(qid: u16, max_queues: u16) -> Result<(), UblkError> {
        if (qid as usize) < (max_queues as usize) {
            Ok(())
        } else {
            Err(UblkError::OtherError(-libc::EINVAL))
        }
    }

    /// Check if thread ID is valid (non-zero)
    fn validate_thread_id(tid: i32) -> Result<(), UblkError> {
        if tid != 0 {
            Ok(())
        } else {
            Err(UblkError::OtherError(-libc::ESRCH))
        }
    }
}

impl std::fmt::Debug for UblkCtrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        UblkCtrlInner::fmt_handle(&self.inner, "UblkCtrl", f)
    }
}

impl UblkCtrl {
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
    /// [`UblkCtrlBuilder::io_threads_per_queue`].
    pub fn io_threads_per_queue(&self) -> u16 {
        self.get_inner().io_threads_per_queue
    }

    /// Create a device control handle directly.
    ///
    /// [`UblkCtrlBuilder`] is the recommended way in: it names each
    /// setting instead of relying on the position of eight arguments,
    /// and fills in defaults. Use this when the values are already in
    /// hand, e.g. when re-opening an existing device by `id`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: Option<String>,
        id: i32,
        nr_queues: u16,
        depth: u16,
        io_buf_bytes: u32,
        flags: u64,
        tgt_flags: u64,
        dev_flags: UblkFlags,
    ) -> Result<UblkCtrl, UblkError> {
        if dev_flags.intersects(UblkCtrlInner::UBLK_CTRL_ASYNC_AWAIT) {
            return Err(UblkError::InvalidVal);
        }

        UblkCtrlInner::validate_new_params(flags, dev_flags, id, nr_queues, depth, io_buf_bytes)?;

        let inner = RwLock::new(UblkCtrlInner::new_with_params(
            name,
            id,
            nr_queues,
            depth,
            io_buf_bytes,
            flags,
            tgt_flags,
            dev_flags,
        )?);

        Ok(UblkCtrl { inner })
    }

    /// Allocate one simple UblkCtrl device for delelting, listing, recovering,..,
    /// and it can't be done for adding device
    ///
    /// # Errors
    ///
    /// [`UblkError::InvalidVal`] for a negative `id`, which names no
    /// device, and the errors of [`Self::new`].
    pub fn new_simple(id: i32) -> Result<UblkCtrl, UblkError> {
        if id < 0 {
            return Err(UblkError::InvalidVal);
        }
        Self::new(None, id, 0, 0, 0, 0, 0, UblkFlags::empty())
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
    /// With several io threads per queue this is the queue's first io
    /// thread; [`Self::get_queue_tids`] returns all of them.
    pub fn get_queue_tid(&self, qid: u16) -> Result<i32, UblkError> {
        let ctrl = self.get_inner();
        ctrl.json_manager.get_queue_tid_from_json(qid)
    }

    /// Get the thread ids of all io threads of a queue from the exported
    /// json file for this device, see
    /// [`UblkCtrlBuilder::io_threads_per_queue`].
    ///
    /// Threads spawned by [`Self::run_target`] are listed by io thread
    /// index, so entry `k` serves tag partition `k`; threads reported
    /// through [`Self::configure_queue`] are listed in the order they
    /// reported. A file written by a libublk before 0.5.0 gives one id.
    ///
    /// # Arguments:
    ///
    /// * `qid`: queue id
    ///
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

    /// Configure queue affinity and record queue tid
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
    pub fn configure_queue(&self, dev: &UblkDev, qid: u16, tid: i32) -> Result<(), UblkError> {
        self.get_inner_mut()
            .configure_queue_thread(dev, qid, None, tid)
    }

    /// Log this device's info and parameters, as `rublk list` prints them.
    pub fn dump(&self) {
        let mut ctrl = self.get_inner_mut();
        let mut p = sys::ublk_params {
            ..Default::default()
        };

        if ctrl.read_dev_info().is_err() {
            error!("Dump dev {} failed\n", ctrl.dev_info.dev_id);
            return;
        }

        if ctrl.get_params(&mut p).is_err() {
            error!("Dump dev {} failed\n", ctrl.dev_info.dev_id);
            return;
        }

        ctrl.dump_device_info(&p);
        ctrl.dump_from_json();
        println!("\tublksrv_flags: 0x{:x}", ctrl.dev_info.ublksrv_flags);
    }

    /// Directory holding the per-device JSON files.
    pub fn run_dir() -> String {
        String::from("/run/ublksrvd")
    }

    /// Returned path of this device's exported json file
    ///
    pub fn run_path(&self) -> String {
        self.get_inner().run_path()
    }

    /// Retrieving supported UBLK FEATURES from ublk driver
    ///
    /// Supported since linux kernel v6.5
    pub fn get_features() -> Option<u64> {
        match Self::new(None, -1, 0, 0, 0, 0, 0, UblkFlags::empty()) {
            Ok(ctrl) => ctrl.get_driver_features(),
            _ => None,
        }
    }

    /// Retrieving device info from ublk driver
    ///
    pub fn read_dev_info(&self) -> Result<(), UblkError> {
        self.get_inner_mut().read_dev_info()
    }

    /// Retrieve this device's parameter from ublk driver by
    /// sending command
    pub fn get_params(&self, params: &mut sys::ublk_params) -> Result<(), UblkError> {
        self.get_inner_mut().get_params(params)
    }

    /// Send this device's parameter to ublk driver
    ///
    /// Note: device parameter has to send to driver before starting
    /// this device
    pub fn set_params(&self, params: &sys::ublk_params) -> Result<(), UblkError> {
        self.get_inner_mut().set_params(params)
    }

    /// Retrieving the specified queue's affinity from ublk driver
    ///
    pub fn get_queue_affinity(&self, q: u16, bm: &mut UblkQueueAffinity) -> Result<(), UblkError> {
        self.get_inner_mut().get_queue_affinity(q, bm)
    }

    /// Set single CPU affinity for a specific queue
    ///
    /// This method selects a single CPU from the queue's affinity mask and stores it
    /// for later use in build_json. If no CPU is specified, it selects a random CPU
    /// from the queue's current affinity mask.
    ///
    /// # Arguments
    /// * `qid` - Queue ID (0-based)
    /// * `cpu` - Optional specific CPU to use. If None, selects randomly from affinity mask
    ///
    /// # Returns
    /// The selected CPU ID on success
    pub fn set_queue_single_affinity(
        &self,
        qid: u16,
        cpu: Option<usize>,
    ) -> Result<usize, UblkError> {
        self.get_inner_mut().select_single_cpu_for_queue(qid, cpu)
    }

    /// Get the effective affinity for a specific queue thread
    ///
    /// This method retrieves the actual CPU affinity of the running queue thread
    /// using sched_getaffinity syscall with the stored thread ID (TID).
    ///
    /// # Arguments
    /// * `qid` - Queue ID (0-based)
    /// * `affinity` - UblkQueueAffinity to store the result
    pub fn get_queue_effective_affinity(
        &self,
        qid: u16,
        affinity: &mut UblkQueueAffinity,
    ) -> Result<(), UblkError> {
        let inner = self.get_inner();

        // Validate queue ID
        UblkCtrlInner::validate_queue_id(
            qid,
            (inner.queue_tids.len() / inner.io_threads_per_queue as usize) as u16,
        )?;

        // All io threads of a queue get the same affinity; ask the first.
        let tid = inner.queue_tids_of(qid).first().copied().unwrap_or(0);

        // Check if the thread has been configured (tid != 0)
        UblkCtrlInner::validate_thread_id(tid)?;

        // Use sched_getaffinity to get the actual thread affinity
        let result = unsafe {
            libc::sched_getaffinity(
                tid,
                affinity.buf_len(),
                affinity.addr_mut() as *mut libc::cpu_set_t,
            )
        };

        if result == 0 {
            Ok(())
        } else {
            Err(UblkError::OtherError(-unsafe { *libc::__errno_location() }))
        }
    }

    /// Start user recover for this device
    ///
    /// The driver answers `-EBUSY` while the device is still winding
    /// down from its previous server; that is retried for up to 30 s
    /// before being returned, woken by inotify on the previous server's
    /// last close of `/dev/ublkcN`.
    pub fn start_user_recover(&self) -> Result<(), UblkError> {
        let cdev = self.get_cdev_path();
        crate::devwatch::retry_blocking(
            Path::new(&cdev),
            libc::IN_CLOSE,
            RECOVER_BUSY_CAP,
            RECOVER_BUSY_TICK,
            || {
                // Bind first: a guard in the match scrutinee would be held
                // across the wait.
                let res = self.get_inner_mut().__start_user_recover();
                match res {
                    Err(UblkError::UringIOError(e)) if e == -libc::EBUSY => {
                        crate::devwatch::Attempt::Again(res)
                    }
                    res => crate::devwatch::Attempt::Done(res),
                }
            },
        )
    }

    /// Start ublk device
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
    /// If a queue thread's ring fails for good while the driver waits
    /// for the queues ([`crate::reactor::ParkOutcome::RingFailed`]), the
    /// start is cancelled and this returns `UringIOError` with the
    /// ring's error. [`start_dev_async`](Self::start_dev_async) and
    /// `UblkCtrlAsync` do not watch for that.
    ///
    pub fn start_dev(&self, dev: &UblkDev) -> Result<(), UblkError> {
        let mut ctrl = self.get_inner_mut();
        ctrl.prep_start_dev(dev)?;

        // Wait for all queue buffer registrations to complete
        dev.wait_for_buffer_registration(ctrl.dev_info.nr_hw_queues as usize)?;

        // The driver holds the command until every queue thread has
        // fetched its io commands: give up if one of them loses its
        // ring first (see `ublk_submit_cmd_sync`).
        ctrl.cmd_abort = Some(dev.ring_failure_cell());
        let res = if !UblkCtrlInner::in_recoverable_state(ctrl.dev_info.state) {
            ctrl.start(unsafe { libc::getpid() as i32 })
        } else if ctrl.for_recover_dev() {
            ctrl.end_user_recover(unsafe { libc::getpid() as i32 })
        } else {
            Err(crate::UblkError::OtherError(-libc::EINVAL))
        };
        ctrl.cmd_abort = None;
        res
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
    /// If any queue fails mlock, this method will fail immediately. The
    /// wait does not block the thread, as for
    /// [`UblkCtrlAsync::start_dev`](super::ctrl_async::UblkCtrlAsync::start_dev).
    ///
    /// The one `async fn` on the sync handle, for a target that drives
    /// control and io from one thread; `UblkCtrlAsync` is the fully
    /// async form.
    ///
    pub async fn start_dev_async(&self, dev: &UblkDev) -> Result<(), UblkError> {
        // No guard is held across the awaits below, see
        // `UblkCtrlInner::with`: the io tasks serving START_DEV's
        // partition scan may run on this very thread and use the handle.
        let nr_hw_queues = UblkCtrlInner::with(&self.inner, |ctrl| {
            ctrl.force_async = true;
            ctrl.dev_info.nr_hw_queues
        });

        // Wait for all queue buffer registrations to complete, without
        // blocking: the io tasks that register may run on this thread.
        let res = match dev
            .wait_for_buffer_registration_async(nr_hw_queues as usize)
            .await
        {
            Ok(()) => UblkCtrlInner::start_dev_async(&self.inner, dev).await,
            Err(e) => Err(e),
        };
        UblkCtrlInner::with(&self.inner, |ctrl| ctrl.force_async = false);
        res
    }

    /// Stop ublk device
    ///
    /// Remove json export, and send stop command to control device
    ///
    pub fn stop_dev(&self) -> Result<(), UblkError> {
        let mut ctrl = self.get_inner_mut();
        let rp = ctrl.run_path();

        if ctrl.for_add_dev() && Path::new(&rp).exists() {
            fs::remove_file(rp)?;
        }
        ctrl.stop()
    }

    /// Quiesce a live ublk device without deleting it
    ///
    /// The typical use case is upgrading the ublk server application while
    /// keeping `/dev/ublkbN` persistent: quiesce the device, let the old
    /// server exit, then bring up a new one via `START_USER_RECOVERY`.
    ///
    /// # Arguments:
    ///
    /// * `timeout_ms`: how long the driver waits for in-flight IO commands to
    ///   become idle. Zero means wait forever. Note the driver truncates this
    ///   to 32 bits, so values above `u32::MAX` do not mean what they look
    ///   like.
    ///
    /// Requires the device to have been created with both `UBLK_F_QUIESCE`
    /// and `UBLK_F_USER_RECOVERY`; otherwise the driver returns `EOPNOTSUPP`.
    ///
    /// The queue handlers must cooperate by treating `UBLK_IO_RES_ABORT` as
    /// "stop fetching", because quiesce completes only once every queue has
    /// unwound and the last reference to `/dev/ublkcN` is dropped. The device
    /// then settles in `UBLK_S_DEV_QUIESCED` or `UBLK_S_DEV_FAIL_IO`.
    ///
    /// # Errors:
    ///
    /// Returns `EBUSY` if in-flight IO does not go idle within `timeout_ms`,
    /// or `EINTR` if a signal arrives while waiting. **Neither is a no-op:**
    /// the driver marks the device canceling before it starts waiting and does
    /// not undo that on failure, so a device that fails to quiesce is left
    /// refusing new IO. Retry the call, or stop the device.
    pub fn quiesce_dev(&self, timeout_ms: u64) -> Result<(), UblkError> {
        self.get_inner_mut().quiesce(timeout_ms)
    }

    /// Resize a live ublk device
    ///
    /// The driver updates the disk capacity in place and notifies the block
    /// layer, so `/dev/ublkbN` grows or shrinks without being recreated and
    /// without interrupting the ublk server.
    ///
    /// # Arguments:
    ///
    /// * `dev_size`: the new size **in bytes**, same unit as
    ///   [`UblkDev::set_default_params`]. It must be a whole number of the
    ///   device's *logical blocks* — not merely of the 512-byte sectors the
    ///   command travels in, which are the same thing only when
    ///   `logical_bs_shift` is 9. `0` is accepted and sets the device to zero
    ///   capacity; only *silent* truncation of a misaligned size is refused.
    ///   The block size is read from the device, so this costs a `GET_PARAMS`.
    ///
    /// `UBLK_F_UPDATE_SIZE` is advisory: the driver never checks it before
    /// handling `UBLK_U_CMD_UPDATE_SIZE`, so this works on any kernel that
    /// knows the command. Test the bit in [`Self::get_features`] to find out
    /// whether the loaded driver has it — that queries the driver, not any
    /// device, so passing the flag to `UblkCtrlBuilder::ctrl_flags()` only
    /// records the intent on the device and does not enable anything.
    ///
    /// # Errors:
    ///
    /// Returns [`UblkError::InvalidVal`] if `dev_size` is not aligned to the
    /// logical block size, rather than truncating it to a smaller device.
    ///
    /// Returns `ENODEV` if the device has no disk, which is the case before
    /// `START_DEV` and after the device has been stopped. This one is raised
    /// here rather than by the driver: the driver's own check on `ub->ub_disk`
    /// only arrived in 25966fc09769 ("ublk: fix NULL pointer dereference in
    /// ublk_ctrl_set_size()", v7.0-rc4, Cc: stable), while the command dates
    /// from v6.16, so the state is checked before sending. A device stopped
    /// concurrently with this call can still race through that window.
    ///
    /// Shrinking is not refused, so it is the caller's job not to truncate a
    /// device out from under a mounted filesystem.
    ///
    /// The driver writes the new value into its own `params.basic.dev_sectors`,
    /// so a later [`Self::get_params`] reflects it. Copies made before the
    /// resize do not follow: any `ublk_params` the caller holds, `UblkDev`'s
    /// `tgt.dev_size`, and the JSON at `run_path()` that [`Self::dump`] prints
    /// all keep the old size.
    ///
    /// [`UblkDev::set_default_params`]: crate::io::UblkDev::set_default_params
    pub fn update_size(&self, dev_size: u64) -> Result<(), UblkError> {
        self.get_inner_mut().update_size(dev_size)
    }

    /// Register a shared-memory mapping for `UBLK_F_SHMEM_ZC` and return
    /// the buffer index the driver assigned to it.
    ///
    /// From then on any block request whose pages all lie inside `buf` --
    /// typically because the application issuing it maps the same
    /// hugetlbfs file or memfd -- is delivered with `UBLK_IO_F_SHMEM_ZC`
    /// set and `(index, offset)` encoded in `ublksrv_io_desc.addr`; see
    /// [`ShmemZcAddr`](crate::shmem::ShmemZcAddr). The kernel copies nothing
    /// for such a request, so the queue handler must move the data through
    /// `buf` itself. Requests that do not match keep using whatever
    /// [`BufDesc`](crate::BufDesc) the handler passes in FETCH/COMMIT.
    ///
    /// The driver pins every page of the mapping for as long as it stays
    /// registered (`FOLL_LONGTERM`, and `FOLL_WRITE` unless `buf` is
    /// read-only). `buf` has to outlive the registration: unregister it or
    /// let the device go away before dropping the mapping.
    ///
    /// Registration is allowed before and after `START_DEV`, but not from
    /// just anywhere: on a live device the driver **freezes the request
    /// queue** while it edits its lookup tree, and a freeze only completes
    /// once every request in flight has been committed by the server. So
    /// this must not be called from a thread that is itself responsible
    /// for completing io -- the single-thread ctrl+io model deadlocks on it
    /// -- nor on a quiesced device awaiting recovery, whose requeued
    /// requests never drain; and every application using the device stalls
    /// for the duration. Registering before `START_DEV`, when there is no
    /// disk to freeze, has none of these problems.
    ///
    /// # Errors
    ///
    /// `EOPNOTSUPP` if the device was created without `UBLK_F_SHMEM_ZC` in
    /// its `ctrl_flags`, `EINVAL` for a mapping the driver will not take
    /// (not page aligned, or larger than 4 GiB), `EFAULT` if the pages could
    /// not all be pinned.
    pub fn register_shmem_buf(&self, buf: &ShmemBuf) -> Result<u16, UblkError> {
        self.get_inner_mut().register_shmem_buf(buf)
    }

    /// Unregister the shared-memory buffer `index`, obtained from
    /// [`Self::register_shmem_buf`].
    ///
    /// The same queue freeze as for registration applies (see
    /// [`Self::register_shmem_buf`]), which is also what makes this safe:
    /// by the time it returns no request matched to the buffer is in
    /// flight any more and new ones no longer match, so the mapping can be
    /// dropped right away.
    ///
    /// # Errors
    ///
    /// `ENOENT` if `index` is not registered, `EOPNOTSUPP` if the device
    /// lacks `UBLK_F_SHMEM_ZC`.
    pub fn unregister_shmem_buf(&self, index: u16) -> Result<(), UblkError> {
        self.get_inner_mut().unregister_shmem_buf(index)
    }

    /// Give up ownership of the device, so dropping this control leaves it
    /// in place
    ///
    /// A control created with `UBLK_DEV_F_ADD_DEV` normally removes its device
    /// when it drops. A ublk server that expects to be replaced rather than
    /// shut down — the `UBLK_F_USER_RECOVERY` handoff that
    /// [`quiesce_dev`](Self::quiesce_dev) exists for — must call this before
    /// unwinding, otherwise it destroys the very device its successor is
    /// meant to recover with `START_USER_RECOVERY`.
    ///
    /// This is one-way and purely local: it changes nothing in the driver,
    /// only whether this control cleans up after itself. The device then has
    /// to be removed explicitly with [`del_dev`](Self::del_dev), by whoever
    /// ends up owning it.
    pub fn disown(&self) {
        self.get_inner_mut().disown()
    }

    /// Kill this device
    ///
    /// Preferred method for target code to stop & delete device,
    /// which is safe and can avoid deadlock.
    ///
    /// But device may not be really removed yet, and the device ID
    /// can still be in-use after kill_dev() returns.
    ///
    pub fn kill_dev(&self) -> Result<(), UblkError> {
        self.get_inner_mut().stop()
    }

    /// Remove this device and its exported json file
    ///
    /// Called when the user wants to remove one device really
    ///
    /// Be careful, this interface may cause deadlock if the
    /// for-add control device is live, and it is always safe
    /// to kill device via .kill_dev().
    ///
    pub fn del_dev(&self) -> Result<(), UblkError> {
        let mut ctrl = self.get_inner_mut();

        ctrl.del()?;
        if Path::new(&ctrl.run_path()).exists() {
            fs::remove_file(ctrl.run_path())?;
        }
        Ok(())
    }

    /// Remove this device and its exported json file in async
    /// way
    pub fn del_dev_async(&self) -> Result<(), UblkError> {
        let mut ctrl = self.get_inner_mut();

        ctrl.del_async()?;
        if Path::new(&ctrl.run_path()).exists() {
            fs::remove_file(ctrl.run_path())?;
        }
        Ok(())
    }

    /// Calculate queue affinity based on device settings
    ///
    /// This function calculates the appropriate CPU affinity for a queue,
    /// considering single CPU affinity optimization if enabled.
    fn calculate_queue_affinity(&self, queue_id: u16) -> UblkQueueAffinity {
        self.get_inner_mut()
            .create_thread_affinity(queue_id)
            .unwrap_or_else(|_| {
                // Fallback to kernel affinity if thread affinity creation fails
                let mut affinity = UblkQueueAffinity::new();
                self.get_queue_affinity(queue_id, &mut affinity)
                    .unwrap_or_default();
                affinity
            })
    }

    /// Set queue thread affinity using thread ID
    ///
    /// This function sets CPU affinity for the specified thread ID.
    /// It should be called from the main thread context after receiving
    /// the thread ID from the queue thread.
    pub fn set_thread_affinity(&self, qid: u16, tid: libc::pid_t) {
        // Calculate and set affinity using the thread ID
        let affinity = self.calculate_queue_affinity(qid);

        unsafe {
            libc::sched_setaffinity(
                tid,
                affinity.buf_len(),
                affinity.addr() as *const libc::cpu_set_t,
            );
        }
    }

    /// Initialize queue thread and return tid
    ///
    /// This function sets up the basic thread properties and returns
    /// the thread ID for external affinity configuration.
    pub fn init_queue_thread() -> libc::pid_t {
        let tid = unsafe { libc::gettid() };

        // Set IO flusher property for the queue thread
        unsafe {
            const PR_SET_IO_FLUSHER: i32 = 57; // include/uapi/linux/prctl.h
            libc::prctl(PR_SET_IO_FLUSHER, 1, 0, 0, 0);
        }

        tid
    }

    fn create_queue_handlers<Q>(
        &self,
        dev: &Arc<UblkDev>,
        q_fn: Q,
    ) -> Vec<std::thread::JoinHandle<()>>
    where
        Q: FnOnce(u16, &Arc<UblkDev>) + Send + Sync + Clone + 'static,
    {
        use std::sync::mpsc;

        let mut q_threads = Vec::new();
        let nr_queues = dev.dev_info.nr_hw_queues;
        // `nr_threads` io threads per queue, each serving one tag
        // partition (see `UblkCtrlBuilder::io_threads_per_queue`); all of
        // a queue's threads get the queue's affinity below.
        let nr_threads = dev.io_threads_per_queue();

        let (tx, rx) = mpsc::channel();

        for q in 0..nr_queues {
            for t in 0..nr_threads {
                let _dev = Arc::clone(dev);
                let _tx = tx.clone();
                let mut _q_fn = q_fn.clone();

                q_threads.push(std::thread::spawn(move || {
                    let tid = Self::init_queue_thread();
                    // Read by UblkQueue::new() to pick this thread's tags.
                    crate::io::set_io_thread_idx(t);
                    if let Err(e) = _tx.send((q, t, tid)) {
                        eprintln!("Warning: Failed to send queue thread info: {}", e);
                        return;
                    }
                    _q_fn(q, &_dev);
                }));
            }
        }

        // Set affinity from main thread context using thread IDs
        for _i in 0..(nr_queues as u32 * nr_threads as u32) {
            let (qid, idx, tid) = match rx.recv() {
                Ok(data) => data,
                Err(e) => {
                    eprintln!("Warning: Failed to receive queue thread info: {}", e);
                    continue;
                }
            };

            self.set_thread_affinity(qid, tid);
            let res = self
                .get_inner_mut()
                .configure_queue_thread(dev, qid, Some(idx), tid);
            if let Err(e) = res {
                eprintln!(
                    "Warning: configure queue failed for {}-{}: {:?}",
                    dev.dev_info.dev_id, qid, e
                );
            }
        }

        q_threads
    }

    /// Run ublk daemon and kick off the ublk device, and `/dev/ublkbN` will be
    /// created and exposed to userspace.
    ///
    /// # Arguments:
    ///
    /// * `tgt_fn`: target initialization handler
    /// * `q_fn`: queue handler for setting up the queue and its handler,
    ///   all IO logical is implemented in queue handler
    /// * `device_fn`: called after device is started, run in current
    ///   context
    ///
    /// This one is the preferred interface for creating ublk daemon, and
    /// is friendly for user, such as, user can customize queue setup and
    /// io handler, such as setup async/await for handling io command.
    ///
    /// The device is deleted before this returns, unless this control
    /// did not add it or [`disown`](Self::disown) was called by then:
    /// commands on this control fail afterwards, and the device id may
    /// stay in use for a short while, also after the control drops.
    ///
    /// Returns once every queue thread has ended. If a queue thread
    /// lost its ring ([`crate::reactor::ParkOutcome::RingFailed`]),
    /// this returns `UringIOError` with the ring's error, also when
    /// that happened before the device started. The library stopped
    /// the device then, unless it has `UBLK_F_USER_RECOVERY`: such a
    /// device is left for the next daemon, and this returns only when
    /// the device is stopped by someone else, so watch
    /// [`crate::reactor::ring_error`] and end the process.
    pub fn run_target<T, Q, W>(&self, tgt_fn: T, q_fn: Q, device_fn: W) -> Result<(), UblkError>
    where
        T: FnOnce(&mut UblkDev) -> Result<(), UblkError>,
        Q: FnOnce(u16, &Arc<UblkDev>) + Send + Sync + Clone + 'static,
        W: FnOnce(&UblkCtrl) + Send + Sync + 'static,
    {
        let dev = &Arc::new(UblkDev::new(self.get_name(), tgt_fn, self)?);
        let handles = self.create_queue_handlers(dev, q_fn);

        if let Err(e) = self.start_dev(dev) {
            return Err(self.end_failed_start(dev, handles, e));
        }

        device_fn(self);

        for qh in handles {
            qh.join().unwrap_or_else(|_| {
                eprintln!("dev-{} join queue thread failed", dev.dev_info.dev_id)
            });
        }

        //device may be deleted from another context, so it is normal
        //to see -ENOENT failure here
        let _ = self.stop_dev();

        // `dev` still holds the char device open, so the id still names
        // this device: delete it now, not by id at drop, when the id may
        // belong to another device (see `del_while_open`).
        self.get_inner_mut().del_while_open();

        // No queue thread is left to use the char device. If one of
        // them leaked its io tasks (a dead ring), `dev` never drops:
        // close the char device here, or DEL_DEV waits on it for good.
        // The device did not end the way the caller asked: report the
        // ring's error.
        let leaked = dev.abandon_cdev();
        if let Some(errno) = dev.ring_failure().or(leaked) {
            return Err(UblkError::UringIOError(-errno));
        }

        Ok(())
    }

    /// `start_dev` failed with `err` in `run_target`: pick the error to
    /// return, and clean up if a dead queue ring is behind the failure.
    ///
    /// Any other failure is returned as it is, with the queue threads
    /// left to end when the device is deleted. After a ring failure
    /// that is not enough: the dead thread leaked its io tasks, they
    /// keep the char device open, and DEL_DEV would wait on it for
    /// good. So end the other queue threads -- a stop aborts their
    /// FETCH commands, and the device was never live, so nothing is
    /// lost -- and close the char device once they are gone.
    ///
    /// A device under recovery is left alone: stopping it would remove
    /// the disk, and its control does not delete it on drop.
    fn end_failed_start(
        &self,
        dev: &Arc<UblkDev>,
        handles: Vec<std::thread::JoinHandle<()>>,
        err: UblkError,
    ) -> UblkError {
        let Some(errno) = dev.ring_failure() else {
            return err;
        };
        if self.get_inner().for_add_dev() {
            // One stop is not enough: it only aborts the FETCH commands
            // the driver holds at that moment, and a queue thread that
            // is still starting up arms its own afterwards.
            while !handles.iter().all(|qh| qh.is_finished()) {
                let _ = self.kill_dev();
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            for qh in handles {
                let _ = qh.join();
            }
            dev.abandon_cdev();
        }
        UblkError::UringIOError(-errno)
    }

    /// Iterator over each ublk device ID
    pub fn for_each_dev_id<T>(ops: T)
    where
        T: Fn(u32) + Clone + 'static,
    {
        if let Ok(entries) = std::fs::read_dir(UblkCtrlInner::SYSFS_CDEV_CLASS) {
            for entry in entries.flatten() {
                let f = entry.path();
                if let Some(file_name) = f.file_name() {
                    if let Some(name) = file_name.to_str() {
                        // Extract device ID from ublkcN format
                        if let Some(id) = name.strip_prefix("ublkc") {
                            if let Ok(dev_id) = id.parse::<u32>() {
                                ops(dev_id);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::ctrl::{
        UblkCtrlBuilder, UblkCtrlCmdData, UblkCtrlInner, UblkQueueAffinity, CTRL_CMD_HAS_BUF,
        CTRL_CMD_HAS_DATA,
    };
    use crate::io::{UblkDev, UblkIOCtx, UblkQueue};
    use crate::UblkError;
    use crate::{ctrl::UblkCtrl, UblkFlags};
    use std::cell::Cell;
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::Arc;

    /// A negative id names no device: `new_simple` refuses it instead of
    /// panicking. The check comes before the control device is opened,
    /// so this needs no ublk driver.
    /// A control handle shows its device, and formatting it never waits
    /// for its lock: under a held lock, on the thread holding it, it
    /// shows `<locked>` instead of deadlocking.
    #[test]
    fn test_ctrl_debug_shows_the_device_without_locking() {
        let ctrl = UblkCtrlBuilder::default()
            .name("ctrl_debug")
            .nr_queues(1_u16)
            .depth(8_u16)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();
        let id = ctrl.dev_info().dev_id;

        let shown = format!("{ctrl:?}");
        assert!(shown.starts_with("UblkCtrl {"), "{shown}");
        assert!(shown.contains(&format!("dev_id: {id},")), "{shown}");
        assert!(shown.ends_with(".. }"), "{shown}");

        let shown = UblkCtrlInner::with(&ctrl.inner, |_| format!("{ctrl:?}"));
        assert_eq!(shown, "UblkCtrl { inner: <locked>, .. }");

        let dev = UblkDev::new(ctrl.get_name(), |_: &mut UblkDev| Ok(()), &ctrl).unwrap();
        let shown = format!("{dev:?}");
        assert!(shown.contains(&format!("dev_id: {id},")), "{shown}");

        // DEL_DEV waits for the char device the UblkDev holds open.
        drop(dev);
        ctrl.del_dev().unwrap();
    }

    #[test]
    fn test_new_simple_rejects_a_negative_id() {
        for id in [-1, i32::MIN] {
            let res = UblkCtrl::new_simple(id);
            assert!(matches!(res, Err(UblkError::InvalidVal)), "id {id}");
            let res = futures::executor::block_on(crate::ctrl_async::UblkCtrlAsync::new_simple(id));
            assert!(matches!(res, Err(UblkError::InvalidVal)), "async, id {id}");
        }
    }

    #[test]
    fn test_init_queue_thread_io_flusher() {
        const PR_GET_IO_FLUSHER: i32 = 58; // include/uapi/linux/prctl.h

        UblkCtrl::init_queue_thread();
        assert_eq!(unsafe { libc::prctl(PR_GET_IO_FLUSHER, 0, 0, 0, 0) }, 1);
    }

    #[test]
    fn test_ublk_get_features() {
        match UblkCtrl::get_features() {
            Some(f) => eprintln!("features is {:04x}", f),
            None => eprintln!("not support GET_FEATURES, require linux v6.5"),
        }
    }

    /// `quiesce_dev()` is unreachable unless the flag can be passed to
    /// `UblkCtrlBuilder::ctrl_flags()`, since the driver rejects
    /// `UBLK_U_CMD_QUIESCE_DEV` with EOPNOTSUPP when the device lacks it.
    #[test]
    fn test_quiesce_in_driver_flags() {
        assert_ne!(
            UblkCtrlInner::UBLK_DRV_F_ALL & crate::sys::UBLK_F_QUIESCE as u64,
            0
        );
    }

    /// With FAIL_IO the driver keeps the disk when the server dies and
    /// fails its IO instead of stopping the device through del_gendisk().
    #[test]
    fn test_recovery_fail_io_in_driver_flags() {
        assert_ne!(
            UblkCtrlInner::UBLK_DRV_F_ALL & crate::sys::UBLK_F_USER_RECOVERY_FAIL_IO as u64,
            0
        );
    }

    #[test]
    fn test_batch_io_in_driver_flags() {
        assert_ne!(
            UblkCtrlInner::UBLK_DRV_F_ALL & crate::sys::UBLK_F_BATCH_IO as u64,
            0
        );
    }

    /// NEED_GET_DATA's response command is unimplemented; the flag must
    /// stay rejected until it is, or writes hang in the kernel.
    #[test]
    fn test_need_get_data_rejected() {
        assert_eq!(
            UblkCtrlInner::UBLK_DRV_F_ALL & crate::sys::UBLK_F_NEED_GET_DATA as u64,
            0
        );
    }

    /// The flag is advisory -- the driver does not check it before handling
    /// UPDATE_SIZE -- but it still has to survive `validate_new_params()`,
    /// which rejects any flag outside `UBLK_DRV_F_ALL`. Without this a caller
    /// passing `UBLK_F_UPDATE_SIZE` to `ctrl_flags()` cannot build a device.
    #[test]
    fn test_update_size_in_driver_flags() {
        assert_ne!(
            UblkCtrlInner::UBLK_DRV_F_ALL & crate::sys::UBLK_F_UPDATE_SIZE as u64,
            0
        );
    }

    /// The driver skips the partition scan of `add_disk()` for a device added
    /// with this flag (a server whose reads are slow right after start, or that
    /// must not expose a partition table to the host). It has to survive
    /// `validate_new_params()` to reach ADD_DEV at all.
    #[test]
    fn test_no_auto_part_scan_in_driver_flags() {
        assert_ne!(
            UblkCtrlInner::UBLK_DRV_F_ALL & crate::sys::UBLK_F_NO_AUTO_PART_SCAN as u64,
            0
        );
    }

    /// The async path hands the op a copy of every buffer payload, so a
    /// dropped future cannot free memory io-wq still reads; read commands
    /// get the result copied back and the caller's address restored.
    #[test]
    fn test_own_payload_round_trip() {
        let mut src = [1_u8, 2, 3, 4];
        let mut data = UblkCtrlCmdData::new_write_buffer_cmd(
            crate::sys::UBLK_U_CMD_SET_PARAMS,
            src.as_ptr() as u64,
            4,
            false,
        );
        let (caller, mut buf) = data.own_payload().unwrap();
        assert_eq!(caller, src.as_ptr() as u64);
        assert_eq!(data.addr, buf.as_ptr() as u64);
        assert_eq!(&buf[..], &[1, 2, 3, 4]);
        // a write command's caller memory is left alone
        buf[0] = 9;
        data.unown_payload(caller, &buf);
        assert_eq!(data.addr, caller);
        assert_eq!(src, [1, 2, 3, 4]);

        // a read command's result lands in the caller's buffer
        let mut data = UblkCtrlCmdData::new_read_buffer_cmd(
            crate::sys::UBLK_U_CMD_GET_PARAMS,
            src.as_mut_ptr() as u64,
            4,
            false,
        );
        let (caller, mut buf) = data.own_payload().unwrap();
        buf.copy_from_slice(&[5, 6, 7, 8]);
        data.unown_payload(caller, &buf);
        assert_eq!(src, [5, 6, 7, 8]);

        // no buffer, nothing to own
        assert!(
            UblkCtrlCmdData::new_data_cmd(crate::sys::UBLK_U_CMD_UPDATE_SIZE, 1)
                .own_payload()
                .is_none()
        );
    }

    /// `register_shmem_buf()` is unreachable unless the flag can be passed to
    /// `UblkCtrlBuilder::ctrl_flags()`: the driver answers REG_BUF with
    /// EOPNOTSUPP on a device created without it.
    #[test]
    fn test_shmem_zc_in_driver_flags() {
        assert_ne!(
            UblkCtrlInner::UBLK_DRV_F_ALL & crate::sys::UBLK_F_SHMEM_ZC as u64,
            0
        );
    }

    /// REG_BUF takes its payload through ctrl_cmd.addr/len (so the
    /// unprivileged path can be prepended without clobbering the VA), and the
    /// payload describes the mapping itself, with READ_ONLY following the
    /// mapping's protection.
    #[test]
    fn test_prepare_reg_buf_cmd() {
        use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
        let fd = unsafe { libc::memfd_create(c"libublk-ctrl-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), (2 * page) as libc::off_t) },
            0
        );

        for read_only in [false, true] {
            let buf = crate::shmem::ShmemBuf::from_fd(fd.as_fd(), 0, read_only).unwrap();
            let reg = UblkCtrlInner::shmem_buf_reg(&buf);
            assert_eq!(reg.addr, buf.as_ptr() as u64);
            assert_eq!(reg.len, (2 * page) as u64);
            assert_eq!(
                reg.flags,
                if read_only {
                    crate::sys::UBLK_SHMEM_BUF_READ_ONLY
                } else {
                    0
                }
            );
            assert_eq!(reg.reserved, 0);

            let data = UblkCtrlInner::prepare_reg_buf_cmd(&reg);
            assert_eq!(data.cmd_op, crate::sys::UBLK_U_CMD_REG_BUF);
            assert_eq!(data.flags, CTRL_CMD_HAS_BUF);
            assert_eq!(data.addr, std::ptr::addr_of!(reg) as u64);
            assert_eq!(data.len, 24);
            assert_eq!(data.data, 0);
        }
    }

    /// UNREG_BUF carries the index in data[0].
    #[test]
    fn test_prepare_unreg_buf_cmd() {
        let data = UblkCtrlInner::prepare_unreg_buf_cmd(7);
        assert_eq!(data.cmd_op, crate::sys::UBLK_U_CMD_UNREG_BUF);
        assert_eq!(data.flags, CTRL_CMD_HAS_DATA);
        assert_eq!(data.data, 7);
        assert_eq!(data.addr, 0);
    }

    /// A legacy-range command is retried with the legacy opcode only
    /// when the kernel may not have understood the ioctl encoding: not
    /// on success, not on -EBUSY, and not on -ENODEV, which the driver
    /// can only return after decoding the command.
    #[test]
    fn test_ublk_ctrl_need_retry() {
        let data = UblkCtrlCmdData::new_simple_cmd(crate::sys::UBLK_U_CMD_DEL_DEV);
        let mut new_data = UblkCtrlCmdData::new_simple_cmd(crate::sys::UBLK_U_CMD_DEL_DEV);

        for res in [0, 1, -libc::EBUSY, -libc::ENODEV] {
            assert!(!UblkCtrlInner::ublk_ctrl_need_retry(
                &mut new_data,
                &data,
                res
            ));
        }
        assert!(UblkCtrlInner::ublk_ctrl_need_retry(
            &mut new_data,
            &data,
            -libc::EOPNOTSUPP
        ));
        assert_eq!(new_data.cmd_op, crate::sys::UBLK_CMD_DEL_DEV);

        // ioctl-only commands are never retried
        let data = UblkCtrlCmdData::new_simple_cmd(crate::sys::UBLK_U_CMD_DEL_DEV_ASYNC);
        assert!(!UblkCtrlInner::ublk_ctrl_need_retry(
            &mut new_data,
            &data,
            -libc::EOPNOTSUPP
        ));
    }

    /// The CQE result of REG_BUF is the index; a negative result is an
    /// error, and so is an index the driver cannot hand out.
    #[test]
    fn test_shmem_index_from_result() {
        assert_eq!(UblkCtrlInner::shmem_index_from_result(0).unwrap(), 0);
        assert_eq!(
            UblkCtrlInner::shmem_index_from_result(65535).unwrap(),
            65535
        );
        assert!(matches!(
            UblkCtrlInner::shmem_index_from_result(-libc::EBUSY),
            Err(UblkError::UringIOError(e)) if e == -libc::EBUSY
        ));
        assert!(matches!(
            UblkCtrlInner::shmem_index_from_result(0x10000),
            Err(UblkError::OtherError(e)) if e == -libc::ERANGE
        ));
    }

    /// The driver stores `data[0]` directly as `dev_sectors`, so the byte size
    /// callers pass has to reach the wire divided by 512.  Getting this wrong
    /// silently resizes the device by a factor of 512.
    #[test]
    fn test_prepare_update_size_cmd() {
        let data: UblkCtrlCmdData = UblkCtrlInner::prepare_update_size_cmd(1_u64 << 30, 9).unwrap();

        assert_eq!(data.cmd_op, crate::sys::UBLK_U_CMD_UPDATE_SIZE);
        assert_eq!(data.flags, CTRL_CMD_HAS_DATA);
        assert_eq!(data.data, (1_u64 << 30) / 512);
        assert_eq!(data.addr, 0);
        assert_eq!(data.len, 0);

        // A misaligned size is refused instead of being truncated: rounding
        // 400 down would hand the block layer a zero-capacity live disk.
        assert!(matches!(
            UblkCtrlInner::prepare_update_size_cmd(400, 9),
            Err(UblkError::InvalidVal)
        ));
        assert!(UblkCtrlInner::prepare_update_size_cmd(0, 9).is_ok());

        // Alignment follows the logical block size, not the 512-byte sector
        // the command is expressed in. 2560 is 5 sectors: fine on a 512-byte
        // device, a partial block on a 4096-byte one.
        assert!(UblkCtrlInner::prepare_update_size_cmd(2560, 9).is_ok());
        assert!(matches!(
            UblkCtrlInner::prepare_update_size_cmd(2560, 12),
            Err(UblkError::InvalidVal)
        ));

        // ...and a 4096-aligned size still goes out in sectors.
        let data = UblkCtrlInner::prepare_update_size_cmd(8192, 12).unwrap();
        assert_eq!(data.data, 16);
    }

    #[test]
    fn test_prepare_quiesce_cmd() {
        let data: UblkCtrlCmdData = UblkCtrlInner::prepare_quiesce_cmd(1_234);

        assert_eq!(data.cmd_op, crate::sys::UBLK_U_CMD_QUIESCE_DEV);
        assert_eq!(data.flags, CTRL_CMD_HAS_DATA);
        assert_eq!(data.data, 1_234);
        assert_eq!(data.addr, 0);
        assert_eq!(data.len, 0);
    }

    fn __test_add_ctrl_dev(del_async: bool) {
        let ctrl = UblkCtrl::new(
            None,
            -1,
            1,
            64,
            512_u32 * 1024,
            0,
            0,
            if del_async {
                UblkFlags::UBLK_DEV_F_DEL_DEV_ASYNC
            } else {
                UblkFlags::empty()
            } | UblkFlags::UBLK_DEV_F_ADD_DEV,
        )
        .unwrap();
        wait_cdev(&ctrl.get_cdev_path());
    }
    /// Wait until the char device exists, woken by its IN_CREATE.
    fn wait_cdev(dev_path: &str) {
        let path = Path::new(dev_path);
        let found = crate::devwatch::retry_blocking(
            path,
            libc::IN_CREATE,
            std::time::Duration::from_secs(3),
            std::time::Duration::from_millis(10),
            || match path.exists() {
                true => crate::devwatch::Attempt::Done(true),
                false => crate::devwatch::Attempt::Again(false),
            },
        );
        assert!(found, "{} did not appear", dev_path);
    }

    #[test]
    fn test_add_ctrl_dev_del_sync() {
        __test_add_ctrl_dev(false);
    }

    #[test]
    fn test_add_ctrl_dev_del_async() {
        __test_add_ctrl_dev(true);
    }

    #[test]
    fn test_add_ctrl_dev_del_async2() {
        let ctrl = UblkCtrl::new(
            None,
            -1,
            1,
            64,
            512_u32 * 1024,
            0,
            0,
            UblkFlags::UBLK_DEV_F_ADD_DEV,
        )
        .unwrap();

        match ctrl.del_dev_async() {
            Ok(_res) => {}
            Err(UblkError::UringIOError(res)) => {
                /* -ENOSUPP */
                assert!(res == -524 || res == -libc::EOPNOTSUPP);
            }
            Err(e) => panic!("unexpected del_dev_async error: {:?}", e),
        }
    }

    /// minimized unprivileged ublk test, may just run in root privilege
    #[test]
    fn test_add_un_privileted_ublk() {
        let ctrl = UblkCtrl::new(
            None,
            -1,
            1,
            64,
            512_u32 * 1024,
            0,
            crate::sys::UBLK_F_UNPRIVILEGED_DEV as u64,
            UblkFlags::UBLK_DEV_F_ADD_DEV,
        )
        .unwrap();
        wait_cdev(&ctrl.get_cdev_path());
    }

    #[test]
    fn test_set_queue_single_affinity() {
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(2_u16)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();

        // Test invalid queue ID (should fail regardless of device state)
        let invalid_queue = ctrl.set_queue_single_affinity(100, None);
        assert!(invalid_queue.is_err());

        // Test that the method exists and has correct signature by checking queue_selected_cpus initialization
        let inner = ctrl.get_inner();
        assert_eq!(inner.queue_selected_cpus.len(), 2);
        assert_eq!(inner.queue_selected_cpus[0], 0); // Should be initialized to 0
        assert_eq!(inner.queue_selected_cpus[1], 0); // Should be initialized to 0
    }

    /// A json file written before 0.5.0 has no `tids` key: its one
    /// `tid` is the queue's only io thread.
    #[test]
    fn queue_tids_are_read_from_old_and_new_json() {
        let mut mgr = super::UblkJsonManager::new(0);
        mgr.set_json(serde_json::json!({"queues": {
            "0": {"qid": 0, "tid": 11, "affinity": [0]},
            "1": {"qid": 1, "tid": 21, "tids": [21, 22, 23], "affinity": [1]},
        }}));
        assert_eq!(mgr.get_queue_tids_from_json(0).unwrap(), vec![11]);
        assert_eq!(mgr.get_queue_tid_from_json(0).unwrap(), 11);
        assert_eq!(mgr.get_queue_tids_from_json(1).unwrap(), vec![21, 22, 23]);
        assert_eq!(mgr.get_queue_tid_from_json(1).unwrap(), 21);
        assert!(mgr.get_queue_tids_from_json(2).is_err());
    }

    /// A recovery must serve the device with the tag layout of the
    /// server it replaces: the builder restores the io thread count and
    /// `UBLK_DEV_F_SEQ_TAG_PARTITION` from the json file, unless the
    /// caller sets a count. Requires a real ublk device.
    #[cfg(feature = "tokio")]
    #[test]
    fn recovery_restores_the_tag_layout() {
        use std::sync::{Arc, Mutex};

        if UblkCtrl::get_features().unwrap_or_default() & crate::sys::UBLK_F_PER_IO_DAEMON as u64
            == 0
        {
            println!("skipping: kernel does not advertise UBLK_F_PER_IO_DAEMON");
            return;
        }
        const SEQ: UblkFlags = UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION;

        let ctrl = UblkCtrlBuilder::default()
            .name("tag_layout")
            .depth(8)
            .io_threads_per_queue(2)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV | SEQ)
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(1_u64 << 30);
            Ok(())
        };
        let q_fn = |qid: u16, dev: &Arc<UblkDev>| {
            let _ = crate::UblkRuntime::run_io_tasks(dev, qid, |q, tag| async move {
                crate::test_helpers::io_async_fn(tag, &q).await
            });
        };
        // (exported count, restored layout, layout with an explicit count)
        let seen = Arc::new(Mutex::new(None));
        let seen_fn = seen.clone();
        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            let layout = |explicit: Option<u16>| {
                let mut builder = UblkCtrlBuilder::default()
                    .id(ctrl.dev_info().dev_id as i32)
                    .dev_flags(UblkFlags::UBLK_DEV_F_RECOVER_DEV);
                if let Some(n) = explicit {
                    builder = builder.io_threads_per_queue(n);
                }
                let rctrl = builder.build().unwrap();
                (
                    rctrl.io_threads_per_queue(),
                    rctrl.get_dev_flags().contains(SEQ),
                )
            };
            let exported =
                ctrl.get_inner().json_manager.get_json()[UblkCtrlInner::JSON_IO_THREADS].as_u64();
            let good = (exported, layout(None), layout(Some(1)));

            // A count the device cannot have is ignored, whatever its
            // json type: the recovery must still build.
            let path = ctrl.get_inner().run_path();
            let saved = std::fs::read_to_string(&path).unwrap();
            let mut bad = Vec::new();
            for count in [
                serde_json::json!(0),
                serde_json::json!(9),
                serde_json::json!("2"),
            ] {
                let mut json: serde_json::Value = serde_json::from_str(&saved).unwrap();
                json[UblkCtrlInner::JSON_IO_THREADS] = count;
                std::fs::write(&path, json.to_string()).unwrap();
                bad.push(layout(None));
            }
            std::fs::write(&path, saved).unwrap();

            *seen_fn.lock().unwrap() = Some((good, bad));
            ctrl.kill_dev().unwrap();
        })
        .unwrap();
        let seen = seen.lock().unwrap().take();
        let good = (Some(2), (2, true), (1, false));
        assert_eq!(seen, Some((good, vec![(1, false); 3])));
    }

    #[test]
    fn test_get_queue_effective_affinity() {
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(2_u16)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();

        let mut affinity = UblkQueueAffinity::new();

        // Test invalid queue ID
        let invalid_queue_result = ctrl.get_queue_effective_affinity(100, &mut affinity);
        assert!(invalid_queue_result.is_err());

        // Test unconfigured queue (tid == 0)
        let unconfigured_result = ctrl.get_queue_effective_affinity(0, &mut affinity);
        assert!(unconfigured_result.is_err());
        // Should return ESRCH error for unconfigured thread
        if let Err(UblkError::OtherError(err)) = unconfigured_result {
            assert_eq!(err, -libc::ESRCH);
        }

        // Actual functionality testing would require a running queue thread
    }

    #[test]
    fn test_ublk_target_json() {
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .ctrl_target_flags(0xbeef_u64)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            dev.set_target_json(serde_json::json!({"null": "test_data" }));
            Ok(())
        };
        let dev = UblkDev::new(ctrl.get_name(), tgt_init, &ctrl).unwrap();

        //not built & flushed out yet
        assert!(ctrl.get_target_data_from_json().is_none());
        assert!(dev.get_target_json().is_some());
        assert!(dev.dev_info.ublksrv_flags == 0xbeef_u64);
        assert!(ctrl.dev_info().ublksrv_flags == 0xbeef_u64);
    }

    /// Poll until `path` reaches the expected existence state, up to
    /// `timeout_ms`.
    ///
    /// Node teardown is asynchronous: DEL_DEV emits a `remove` uevent and
    /// 86-ublk.rules forks a helper per node, which under a parallel run can
    /// take a few hundred ms.  Sampling `exists()` once races it.
    fn wait_for_path(path: &str, want: bool, timeout_ms: u64) -> bool {
        let p = Path::new(path);
        crate::devwatch::retry_blocking(
            p,
            libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO,
            std::time::Duration::from_millis(timeout_ms),
            std::time::Duration::from_millis(20),
            || match p.exists() == want {
                true => crate::devwatch::Attempt::Done(true),
                false => crate::devwatch::Attempt::Again(false),
            },
        )
    }

    fn __test_ublk_session<T>(mut w_fn: T) -> String
    where
        T: FnMut(&UblkCtrl) + Send + Sync + Clone + 'static,
    {
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .depth(16_u16)
            .nr_queues(2_u16)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            dev.set_target_json(serde_json::json!({"null": "test_data" }));
            Ok(())
        };
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            use crate::{BufDesc, BufDescList};
            let bufs_rc = Rc::new(dev.alloc_queue_io_bufs());
            let bufs = bufs_rc.clone();

            let io_handler = move |q: &UblkQueue, tag: u16, _io: &UblkIOCtx| {
                let iod = q.get_iod(tag);
                let bytes = (iod.nr_sectors << 9) as i32;
                let bufs = bufs_rc.clone();

                q.complete_io_cmd_unified(
                    tag,
                    BufDesc::Slice(bufs[tag as usize].as_slice()),
                    bytes,
                )
                .unwrap();
            };

            let queue = match UblkQueue::new(qid, dev)
                .unwrap()
                .submit_fetch_commands_unified(BufDescList::Slices(Some(&bufs)))
            {
                Ok(q) => q,
                Err(e) => {
                    log::error!("submit_fetch_commands_unified failed: {}", e);
                    return;
                }
            };

            queue.wait_and_handle_io(io_handler);
        };

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            w_fn(ctrl);
        })
        .unwrap();

        let bdev = ctrl.get_bdev_path();
        assert!(wait_for_path(&bdev, false, 2000));

        ctrl.get_cdev_path()
    }

    /// Covers basic ublk device creation and destroying by UblkSession
    /// APIs
    #[test]
    fn test_ublk_session() {
        let cdev = __test_ublk_session(|ctrl: &UblkCtrl| {
            assert!(ctrl.get_target_data_from_json().is_some());
            ctrl.kill_dev().unwrap();
        });

        assert!(wait_for_path(&cdev, false, 2000));
    }
    /// test for_each_dev_id
    #[test]
    fn test_ublk_for_each_dev_id() {
        use std::sync::{atomic::AtomicI32, atomic::Ordering, Arc};

        // Create one ublk device and capture its device ID
        let created_dev_id = Arc::new(AtomicI32::new(-1));
        let created_dev_id_clone = created_dev_id.clone();

        let handle = std::thread::spawn(move || {
            let cdev = __test_ublk_session(move |ctrl: &UblkCtrl| {
                // Capture the device ID of the device we created
                created_dev_id_clone.store(ctrl.dev_info().dev_id as i32, Ordering::Relaxed);
                std::thread::sleep(std::time::Duration::from_millis(1000));
                ctrl.kill_dev().unwrap();
            });
            assert!(wait_for_path(&cdev, false, 2000));
        });

        std::thread::sleep(std::time::Duration::from_millis(400));
        let cnt_arc = Rc::new(Cell::new(0));
        let cnt = cnt_arc.clone();

        // Only count the device we created in this test
        UblkCtrl::for_each_dev_id(move |dev_id| {
            let target_dev_id = created_dev_id.load(Ordering::Relaxed);
            if target_dev_id >= 0 && dev_id == target_dev_id as u32 {
                let ctrl = UblkCtrl::new_simple(dev_id as i32).unwrap();
                cnt.set(cnt.get() + 1);

                let dev_path = ctrl.get_cdev_path();
                assert!(Path::new(&dev_path).exists());
            }
        });

        // we should have found exactly one device (the one we created)
        assert_eq!(cnt_arc.get(), 1);

        handle.join().unwrap();
    }

    /// Test UBLK_DEV_F_SINGLE_CPU_AFFINITY feature
    #[test]
    fn test_single_cpu_affinity() {
        // Test 1: Verify the flag is properly defined and can be used
        let single_cpu_flags =
            UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY;
        let normal_flags = UblkFlags::UBLK_DEV_F_ADD_DEV;

        assert!(single_cpu_flags.contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY));
        assert!(!normal_flags.contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY));

        // Test 2: Create control devices with and without the flag
        let ctrl_with_flag = UblkCtrlBuilder::default()
            .name("test_single_cpu")
            .depth(16_u16)
            .nr_queues(2_u16)
            .dev_flags(single_cpu_flags)
            .build()
            .unwrap();

        let ctrl_without_flag = UblkCtrlBuilder::default()
            .name("test_normal")
            .depth(16_u16)
            .nr_queues(2_u16)
            .dev_flags(normal_flags)
            .build()
            .unwrap();

        // Test 3: Verify flag is stored correctly in the control device
        assert!(ctrl_with_flag
            .get_dev_flags()
            .contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY));
        assert!(!ctrl_without_flag
            .get_dev_flags()
            .contains(UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY));

        // Test 4: Test UblkQueueAffinity helper methods
        let test_affinity = UblkQueueAffinity::from_single_cpu(3);
        let bits = test_affinity.to_bits_vec();
        assert_eq!(
            bits.len(),
            1,
            "Single CPU affinity should contain exactly one CPU"
        );
        assert_eq!(bits[0], 3, "Single CPU affinity should contain CPU 3");

        // Test 5: Test random CPU selection (create an affinity with multiple CPUs and verify selection)
        let mut multi_cpu_affinity = UblkQueueAffinity::new();
        multi_cpu_affinity.set_cpu(1);
        multi_cpu_affinity.set_cpu(3);
        multi_cpu_affinity.set_cpu(5);

        let selected_cpu = multi_cpu_affinity.get_random_cpu();
        assert!(
            selected_cpu.is_some(),
            "Should be able to select a CPU from multi-CPU affinity"
        );

        let cpu = selected_cpu.unwrap();
        assert!(
            cpu == 1 || cpu == 3 || cpu == 5,
            "Selected CPU should be one of the available CPUs (1, 3, or 5), got {}",
            cpu
        );

        println!("✓ Single CPU affinity feature tests passed");
        println!("  - Flag definition and usage: PASS");
        println!("  - Control device flag storage: PASS");
        println!("  - Single CPU affinity creation: PASS");
        println!("  - Random CPU selection: PASS (selected CPU {})", cpu);
    }
}
