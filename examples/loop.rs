use anyhow::Result;
use bitflags::bitflags;
use clap::{Arg, ArgAction, Command};
use ilog::IntLog;
use io_uring::{opcode, squeue, types};
use libublk::helpers::IoBuf;
use libublk::io::{BufDescList, UblkDev, UblkIOCtx, UblkQueue};
use libublk::ops::{self, TgtFd};
use libublk::{ctrl::UblkCtrl, BufDesc, UblkError, UblkFlags};
use serde::Serialize;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::AsRawFd;
use std::rc::Rc;
use std::sync::Arc;

#[derive(Debug, Serialize)]
struct LoJson {
    back_file_path: String,
    direct_io: i32,
}

struct LoopTgt {
    back_file_path: String,
    back_file: std::fs::File,
    direct_io: i32,
}

bitflags! {
    #[derive(Default)]
    struct LoFlags: u32 {
        const ASYNC = 0b00000001;
        const FOREGROUND = 0b00000010;
        const ONESHOT = 0b00001000;
        const MLOCK = 0b00010000;
        const SEQ_TAGS = 0b00100000;
        const ZERO_COPY = 0b01000000;
    }
}

// Generate ioctl function
const BLK_IOCTL_TYPE: u8 = 0x12; // Defined in linux/fs.h
const BLKGETSIZE64_NR: u8 = 114;
const BLKSSZGET_NR: u8 = 104;
const BLKPBSZGET_NR: u8 = 123;

nix::ioctl_read!(ioctl_blkgetsize64, BLK_IOCTL_TYPE, BLKGETSIZE64_NR, u64);
nix::ioctl_read_bad!(
    ioctl_blksszget,
    nix::request_code_none!(BLK_IOCTL_TYPE, BLKSSZGET_NR),
    i32
);
nix::ioctl_read_bad!(
    ioctl_blkpbszget,
    nix::request_code_none!(BLK_IOCTL_TYPE, BLKPBSZGET_NR),
    u32
);
fn lo_file_size(f: &std::fs::File) -> Result<(u64, u8, u8)> {
    if let Ok(meta) = f.metadata() {
        if meta.file_type().is_block_device() {
            let fd = f.as_raw_fd();
            let mut cap = 0_u64;
            let mut ssz = 0_i32;
            let mut pbsz = 0_u32;

            unsafe {
                let cap_ptr = &mut cap as *mut u64;
                let ssz_ptr = &mut ssz as *mut i32;
                let pbsz_ptr = &mut pbsz as *mut u32;

                ioctl_blkgetsize64(fd, cap_ptr).unwrap();
                ioctl_blksszget(fd, ssz_ptr).unwrap();
                ioctl_blkpbszget(fd, pbsz_ptr).unwrap();
            }

            Ok((cap, ssz.log2() as u8, pbsz.log2() as u8))
        } else if meta.file_type().is_file() {
            Ok((f.metadata().unwrap().len(), 9, 12))
        } else {
            Err(anyhow::anyhow!("unsupported file"))
        }
    } else {
        Err(anyhow::anyhow!("no file meta got"))
    }
}

// setup loop target
fn lo_init_tgt(dev: &mut UblkDev, lo: &LoopTgt) -> Result<(), UblkError> {
    log::info!("loop: init_tgt {}", dev.dev_info().dev_id);
    if lo.direct_io != 0 {
        unsafe {
            libc::fcntl(lo.back_file.as_raw_fd(), libc::F_SETFL, libc::O_DIRECT);
        }
    }

    let max_io_buf_bytes = dev.dev_info().max_io_buf_bytes;
    let tgt = &mut dev.tgt;
    // Index 1, the TgtFd::Fixed(1) the io handlers use
    tgt.add_fd(lo.back_file.as_raw_fd())?;

    let sz = { lo_file_size(&lo.back_file).unwrap() };
    tgt.dev_size = sz.0;
    //todo: figure out correct block size
    tgt.params = libublk::sys::ublk_params {
        types: libublk::sys::UBLK_PARAM_TYPE_BASIC,
        basic: libublk::sys::ublk_param_basic {
            logical_bs_shift: sz.1,
            physical_bs_shift: sz.2,
            io_opt_shift: 12,
            io_min_shift: 9,
            max_sectors: max_io_buf_bytes >> 9,
            dev_sectors: tgt.dev_size >> 9,
            ..Default::default()
        },
        ..Default::default()
    };
    let val = serde_json::json!({"loop": LoJson { back_file_path: lo.back_file_path.clone(), direct_io: 1 } });
    dev.set_target_json(val);

    Ok(())
}

#[inline]
fn __lo_prep_submit_io_cmd(iod: &libublk::sys::ublksrv_io_desc) -> i32 {
    let op = iod.op_flags & 0xff;

    match op {
        libublk::sys::UBLK_IO_OP_FLUSH
        | libublk::sys::UBLK_IO_OP_READ
        | libublk::sys::UBLK_IO_OP_WRITE => return 0,
        _ => return -libc::EINVAL,
    };
}

/// Per-tag `ublk_auto_buf_reg` for `UBLK_F_AUTO_BUF_REG` zero copy: the
/// request's pages are registered as fixed buffer `index` of the io thread's
/// ring while the io is in flight, so the backing-file op addresses them
/// through `ReadFixed`/`WriteFixed` with a null pointer and never touches
/// a copy. No `UBLK_AUTO_BUF_REG_FALLBACK`: this target has no way to serve
/// an io without a buffer, so let the kernel fail the request itself when
/// registration fails instead of delivering it with `UBLK_IO_F_NEED_REG_BUF`.
///
/// `index` is the tag on a thread serving one queue. The async tasks take
/// it from `UblkQueue::buf_index(tag)`, which is also right on a thread
/// shared by several devices (`add-group`).
#[inline]
fn lo_auto_buf_reg(index: u16) -> libublk::sys::ublk_auto_buf_reg {
    libublk::sys::ublk_auto_buf_reg {
        index,
        flags: 0,
        ..Default::default()
    }
}

#[inline]
fn __lo_make_io_sqe(op: u32, off: u64, bytes: u32, buf_addr: *mut u8) -> io_uring::squeue::Entry {
    match op {
        libublk::sys::UBLK_IO_OP_FLUSH => opcode::SyncFileRange::new(types::Fixed(1), bytes)
            .offset(off)
            .build()
            .flags(squeue::Flags::FIXED_FILE),
        libublk::sys::UBLK_IO_OP_READ => opcode::Read::new(types::Fixed(1), buf_addr, bytes)
            .offset(off)
            .build()
            .flags(squeue::Flags::FIXED_FILE),
        libublk::sys::UBLK_IO_OP_WRITE => opcode::Write::new(types::Fixed(1), buf_addr, bytes)
            .offset(off)
            .build()
            .flags(squeue::Flags::FIXED_FILE),
        _ => panic!(),
    }
}

/// Zero-copy variant of [`__lo_make_io_sqe`]: data ops go through the
/// auto-registered fixed buffer `buf_index` (== tag) instead of a user
/// buffer.
#[inline]
fn __lo_make_io_sqe_zc(op: u32, off: u64, bytes: u32, buf_index: u16) -> io_uring::squeue::Entry {
    match op {
        libublk::sys::UBLK_IO_OP_FLUSH => opcode::SyncFileRange::new(types::Fixed(1), bytes)
            .offset(off)
            .build()
            .flags(squeue::Flags::FIXED_FILE),
        libublk::sys::UBLK_IO_OP_READ => {
            opcode::ReadFixed::new(types::Fixed(1), std::ptr::null_mut(), bytes, buf_index)
                .offset(off)
                .build()
                .flags(squeue::Flags::FIXED_FILE)
        }
        libublk::sys::UBLK_IO_OP_WRITE => {
            opcode::WriteFixed::new(types::Fixed(1), std::ptr::null(), bytes, buf_index)
                .offset(off)
                .build()
                .flags(squeue::Flags::FIXED_FILE)
        }
        _ => panic!(),
    }
}

/// Handle I/O operations asynchronously.
///
/// `io_buf` is this tag's `IoBuf` slice in the copy modes, or `None` under
/// `UBLK_F_AUTO_BUF_REG` zero copy, where the request pages are already
/// registered as fixed buffer `tag` and the op addresses them by index.
///
/// This function demonstrates slice-based async I/O patterns for educational purposes:
/// - Uses safe slice access instead of raw pointer manipulation
/// - Leverages IoBuf's slice methods for memory safety
/// - Shows when slice-to-pointer conversion is necessary for libublk API calls
/// - Maintains async/await patterns for high-performance I/O
async fn lo_handle_io_cmd_async(q: &UblkQueue, tag: u16, io_buf: Option<&mut [u8]>) -> i32 {
    let iod = q.get_iod(tag);
    let res = __lo_prep_submit_io_cmd(iod);
    if res < 0 {
        return res;
    }

    // Convert to a raw pointer once, only because the raw ops need one.
    let (zc, buf_addr) = match io_buf {
        Some(slice) => (false, slice.as_mut_ptr()),
        None => (true, std::ptr::null_mut()),
    };

    // The backing file is the target's file 1 and the request's pages are
    // buffer `tag`, but ask the queue for their indexes in the thread's
    // ring: they are 1 and `tag` only while the thread serves one queue.
    let fd: TgtFd = q.fixed_fd(1);
    let buf_index = q.buf_index(tag);

    for _ in 0..4 {
        let op = iod.op_flags & 0xff;
        // either start to handle or retry
        let off = (iod.start_sector << 9) as u64;
        let bytes = (iod.nr_sectors << 9) as u32;

        // Backing-file IO through the typed op catalog.
        // SAFETY: the raw ops reference this tag's queue-slot buffer,
        // which outlives the queue; the fixed ops reference the
        // auto-registered slot of this tag, which the kernel keeps
        // registered until this io is committed.
        let f = match op {
            libublk::sys::UBLK_IO_OP_FLUSH => ops::sync_file_range(fd, off, bytes, 0),
            libublk::sys::UBLK_IO_OP_READ if zc => unsafe {
                ops::read_at_fixed(fd, buf_index, 0, bytes, off)
            },
            libublk::sys::UBLK_IO_OP_WRITE if zc => unsafe {
                ops::write_at_fixed(fd, buf_index, 0, bytes, off)
            },
            libublk::sys::UBLK_IO_OP_READ => unsafe { ops::read_at_raw(fd, buf_addr, bytes, off) },
            libublk::sys::UBLK_IO_OP_WRITE => unsafe {
                ops::write_at_raw(fd, buf_addr, bytes, off)
            },
            _ => return -libc::EINVAL,
        };
        let res = match f {
            Ok(f) => f.await,
            Err(_) => -libc::EIO,
        };
        if res != -(libc::EAGAIN) {
            return res;
        }
    }

    return -libc::EAGAIN;
}

/// Handle I/O operations synchronously (for comparison with async slice patterns).
///
/// `buf_desc` is what FETCH/COMMIT carry for this tag (`Slice` in copy
/// mode, `AutoReg` under zero copy); `io_slice` is the tag's buffer in
/// copy mode and `None` under zero copy, where the SQE addresses fixed
/// buffer `tag` instead.
///
/// Note: This sync handler still uses raw pointers as it follows the traditional
/// synchronous I/O pattern. The async handler above demonstrates the preferred
/// slice-based approach for new implementations.
fn lo_handle_io_cmd_sync(
    q: &UblkQueue,
    tag: u16,
    i: &UblkIOCtx,
    buf_desc: BufDesc,
    io_slice: Option<&[u8]>,
) {
    let iod = q.get_iod(tag);
    let op = iod.op_flags & 0xff;
    let data = UblkIOCtx::build_user_data(tag as u16, op, 0, true);
    if i.is_tgt_io() {
        let user_data = i.user_data();
        let res = i.result();
        let cqe_tag = UblkIOCtx::user_data_to_tag(user_data);

        assert!(cqe_tag == tag);

        if res != -(libc::EAGAIN) {
            q.complete_io_cmd_unified(tag, buf_desc, res).unwrap();
            return;
        }
    }

    let res = __lo_prep_submit_io_cmd(iod);
    if res < 0 {
        q.complete_io_cmd_unified(tag, buf_desc, res).unwrap();
    } else {
        let op = iod.op_flags & 0xff;
        // either start to handle or retry
        let off = (iod.start_sector << 9) as u64;
        let bytes = (iod.nr_sectors << 9) as u32;
        let sqe = match io_slice {
            Some(slice) => __lo_make_io_sqe(op, off, bytes, slice.as_ptr() as *mut u8),
            None => __lo_make_io_sqe_zc(op, off, bytes, tag),
        };
        // SAFETY: the SQE references this tag's queue-slot buffer (or
        // the auto-registered slot `tag`), which outlives the queue.
        unsafe { q.ublk_submit_sqe_sync(sqe, data) }.unwrap();
    }
}

/// Sync queue handler, copy mode: one `IoBuf` per tag, registered with
/// FETCH so the kernel copies request data in and out of it.
fn q_fn_buf(qid: u16, dev: &Arc<UblkDev>) {
    let bufs_rc = Rc::new(dev.alloc_queue_io_bufs());
    let bufs = bufs_rc.clone();

    // Synchronous I/O handler demonstrating slice access patterns
    let lo_io_handler = move |q: &UblkQueue, tag: u16, io: &UblkIOCtx| {
        let bufs = bufs_rc.clone();

        // Note: For educational purposes, this shows how slice access can be used
        // even in sync handlers. The slice provides safe bounds-checked access.
        let io_slice = bufs[tag as usize].as_slice();

        // Convert to raw pointer only when required by legacy sync handler API
        // This demonstrates the pattern: use slices for safety, convert to pointers
        // only when absolutely necessary for API compatibility
        lo_handle_io_cmd_sync(q, tag, io, BufDesc::Slice(io_slice), Some(io_slice));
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

    queue.wait_and_handle_io(lo_io_handler);
}

/// Sync queue handler, `UBLK_F_AUTO_BUF_REG` zero copy: no io buffers
/// at all; FETCH carries a per-tag `ublk_auto_buf_reg` and each request's
/// pages show up as fixed buffer `tag` of this thread's ring.
fn q_fn_zc(qid: u16, dev: &Arc<UblkDev>) {
    let auto_buf_reg_list_rc = Rc::new(
        (0..dev.dev_info().queue_depth)
            .map(lo_auto_buf_reg)
            .collect::<Vec<_>>(),
    );

    let auto_buf_reg_list = auto_buf_reg_list_rc.clone();
    let lo_io_handler = move |q: &UblkQueue, tag: u16, io: &UblkIOCtx| {
        let buf_desc = BufDesc::AutoReg(auto_buf_reg_list[tag as usize]);
        lo_handle_io_cmd_sync(q, tag, io, buf_desc, None);
    };

    let queue = match UblkQueue::new(qid, dev)
        .unwrap()
        .submit_fetch_commands_unified(BufDescList::AutoRegs(&auto_buf_reg_list_rc))
    {
        Ok(q) => q,
        Err(e) => {
            log::error!("submit_fetch_commands_unified failed: {}", e);
            return;
        }
    };

    queue.wait_and_handle_io(lo_io_handler);
}

fn q_fn(qid: u16, dev: &Arc<UblkDev>) {
    if (dev.dev_info().flags & libublk::sys::UBLK_F_AUTO_BUF_REG as u64) != 0 {
        q_fn_zc(qid, dev)
    } else {
        q_fn_buf(qid, dev)
    }
}

/// Async per-tag task, copy mode: one `IoBuf` per tag, registered by the
/// prep command, with the handler working on its slice.
async fn lo_io_task_buf(q: &UblkQueue, tag: u16) -> Result<(), UblkError> {
    // Use IoBuf for safe I/O buffer management with automatic memory alignment
    let mut buf = IoBuf::<u8>::new(q.dev().dev_info().max_io_buf_bytes as usize);

    // Submit initial prep command - any error will exit the function
    // The IoBuf is registered by the prep command
    q.submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()))
        .await?;

    loop {
        // Use safe slice access for I/O operations
        // IoBuf's as_mut_slice() provides bounds-checked access eliminating
        // the need for unsafe pointer operations in the I/O handler
        let io_slice = buf.as_mut_slice();
        let res = lo_handle_io_cmd_async(&q, tag, Some(io_slice)).await;

        // Any error (including QueueIsDown) will break the loop by exiting the function
        q.submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), res)
            .await?;
    }
}

/// Async per-tag task, `UBLK_F_AUTO_BUF_REG` zero copy: no buffer is
/// allocated; prep/commit carry the tag's `ublk_auto_buf_reg` and the
/// handler reads/writes the backing file through the tag's fixed buffer.
async fn lo_io_task_zc(q: &UblkQueue, tag: u16) -> Result<(), UblkError> {
    let buf_desc = BufDesc::AutoReg(lo_auto_buf_reg(q.buf_index(tag)));

    q.submit_io_prep_cmd(tag, buf_desc.clone()).await?;

    loop {
        let res = lo_handle_io_cmd_async(&q, tag, None).await;
        q.submit_io_commit_cmd(tag, buf_desc.clone(), res).await?;
    }
}

async fn lo_io_task(q: &UblkQueue, tag: u16) -> Result<(), UblkError> {
    if q.support_auto_buf_zc() {
        lo_io_task_zc(q, tag).await
    } else {
        lo_io_task_buf(q, tag).await
    }
}

fn q_a_fn(qid: u16, dev: &Arc<UblkDev>) {
    libublk::UblkRuntime::run_io_tasks(dev, qid, |q, tag| async move { lo_io_task(&q, tag).await })
        .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn __loop_add(
    id: i32,
    nr_queues: u32,
    depth: u16,
    threads_per_queue: u16,
    buf_sz: u32,
    backing_file: &String,
    ctrl_flags: u64,
    lo_flags: LoFlags,
) {
    let aio = lo_flags.intersects(LoFlags::ASYNC);
    let oneshot = lo_flags.intersects(LoFlags::ONESHOT);
    // Zero copy registers each request's pages as a fixed buffer of the
    // io ring; there is no io buffer to lock, so the two are exclusive.
    if lo_flags.contains(LoFlags::ZERO_COPY | LoFlags::MLOCK) {
        eprintln!("--zero-copy and --mlock-io-buffer are mutually exclusive");
        std::process::exit(1);
    }
    let ctrl_flags = ctrl_flags
        | if lo_flags.intersects(LoFlags::ZERO_COPY) {
            libublk::sys::UBLK_F_AUTO_BUF_REG as u64
        } else {
            0
        };
    // LooTgt has to live in the whole device lifetime
    let lo = LoopTgt {
        back_file: std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_file)
            .unwrap(),
        direct_io: 1,
        back_file_path: backing_file.clone(),
    };
    let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV
        | if lo_flags.intersects(LoFlags::MLOCK) {
            UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER
        } else {
            UblkFlags::empty()
        }
        | if lo_flags.intersects(LoFlags::SEQ_TAGS) {
            UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION
        } else {
            UblkFlags::empty()
        };
    let ctrl = libublk::ctrl::UblkCtrlBuilder::default()
        .name("example_loop")
        .id(id)
        .ctrl_flags(ctrl_flags)
        .nr_queues(nr_queues.try_into().unwrap())
        .depth(depth)
        .io_threads_per_queue(threads_per_queue)
        .io_buf_bytes(buf_sz)
        .dev_flags(dev_flags)
        .build()
        .unwrap();
    let tgt_init = |dev: &mut UblkDev| lo_init_tgt(dev, &lo);
    let wh = move |d_ctrl: &UblkCtrl| {
        d_ctrl.dump();
        if oneshot {
            d_ctrl.kill_dev().unwrap();
        }
    };

    if aio {
        ctrl.run_target(tgt_init, move |qid, dev: &_| q_a_fn(qid, dev), wh)
            .unwrap();
    } else {
        ctrl.run_target(tgt_init, move |qid, dev: &_| q_fn(qid, dev), wh)
            .unwrap();
    }
}

/// Add one group of loop devices, one per backing file, served by
/// `nr_queues` threads in all: thread `q` handles queue `q` of every
/// device of the group.
///
/// `UblkCtrl::run_target()` is built for one device and spawns that
/// device's queue threads, so a group drives the same steps by hand:
///
/// 1. create every device and its target;
/// 2. spawn one thread per queue index, which runs the io tasks of its
///    queue of every device with `run_io_tasks_shared()`;
/// 3. tell each device which thread serves each of its queues, then
///    start the devices;
/// 4. wait for the threads. A thread ends when its last queue did, so
///    this returns once every device of the group is stopped or deleted.
fn __loop_add_group(
    first_id: i32,
    nr_queues: u16,
    depth: u16,
    buf_sz: u32,
    backing_files: &[String],
    lo_flags: LoFlags,
) {
    let ctrl_flags = if lo_flags.intersects(LoFlags::ZERO_COPY) {
        libublk::sys::UBLK_F_AUTO_BUF_REG as u64
    } else {
        0
    };

    // Step 1. The backing files stay open in `tgts` for the group's life.
    let tgts: Vec<LoopTgt> = backing_files
        .iter()
        .map(|path| LoopTgt {
            back_file: std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap(),
            direct_io: 1,
            back_file_path: path.clone(),
        })
        .collect();
    let ctrls: Vec<UblkCtrl> = (0..tgts.len() as i32)
        .map(|i| {
            libublk::ctrl::UblkCtrlBuilder::default()
                .name("example_loop")
                // Consecutive ids from `first_id`, or whatever is free.
                .id(if first_id < 0 { -1 } else { first_id + i })
                .ctrl_flags(ctrl_flags)
                .nr_queues(nr_queues)
                .depth(depth)
                .io_buf_bytes(buf_sz)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build()
                .unwrap()
        })
        .collect();
    let devs: Vec<Arc<UblkDev>> = ctrls
        .iter()
        .zip(&tgts)
        .map(|(ctrl, lo)| {
            Arc::new(UblkDev::new(ctrl.get_name(), |dev| lo_init_tgt(dev, lo), ctrl).unwrap())
        })
        .collect();

    // Step 2. The same io task as `add -a`: it takes its file and buffer
    // indexes from the queue, so it does not care that the thread's ring
    // is shared.
    let (tx, rx) = std::sync::mpsc::channel();
    let threads: Vec<_> = (0..nr_queues)
        .map(|qid| {
            let queues: Vec<(Arc<UblkDev>, u16)> =
                devs.iter().map(|dev| (Arc::clone(dev), qid)).collect();
            let tx = tx.clone();
            std::thread::spawn(move || {
                tx.send((qid, UblkCtrl::init_queue_thread())).unwrap();
                let res = libublk::UblkRuntime::run_io_tasks_shared(queues, |q, tag| async move {
                    lo_io_task(&q, tag).await
                });
                if let Err(e) = res {
                    eprintln!("loop group: queue {} thread failed: {:?}", qid, e);
                }
            })
        })
        .collect();

    // Step 3. All the devices have the same number of queues, so queue
    // `q` is mapped to the same CPUs in each of them: take the affinity
    // of the first.
    for _ in 0..nr_queues {
        let (qid, tid) = rx.recv().unwrap();
        ctrls[0].set_thread_affinity(qid, tid);
        for (ctrl, dev) in ctrls.iter().zip(&devs) {
            ctrl.configure_queue(dev, qid, tid).unwrap();
        }
    }
    for (ctrl, dev) in ctrls.iter().zip(&devs) {
        ctrl.start_dev(dev).unwrap();
    }
    // The queue threads own the devices now and let go of each one when
    // its queue ends. Keeping a handle here would keep the char device
    // open, and `del` of one device would wait for the whole group.
    drop(devs);

    for ctrl in &ctrls {
        ctrl.dump();
    }
    if lo_flags.intersects(LoFlags::ONESHOT) {
        for ctrl in &ctrls {
            ctrl.kill_dev().unwrap();
        }
    }

    // Step 4.
    for t in threads {
        t.join().unwrap();
    }
    // Dropping `ctrls` removes what is left of the devices.
}

fn loop_add_group(
    first_id: i32,
    nr_queues: u16,
    depth: u16,
    buf_sz: u32,
    backing_files: &[String],
    lo_flags: LoFlags,
) {
    if lo_flags.intersects(LoFlags::FOREGROUND) {
        __loop_add_group(first_id, nr_queues, depth, buf_sz, backing_files, lo_flags);
    } else {
        let daemonize = daemonize::Daemonize::new()
            .stdout(daemonize::Stdio::keep())
            .stderr(daemonize::Stdio::keep());

        match daemonize.start() {
            Ok(_) => __loop_add_group(first_id, nr_queues, depth, buf_sz, backing_files, lo_flags),
            Err(_) => panic!(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn loop_add(
    id: i32,
    nr_queues: u32,
    depth: u16,
    threads_per_queue: u16,
    buf_sz: u32,
    backing_file: &String,
    ctrl_flags: u64,
    lo_flags: LoFlags,
) {
    if lo_flags.intersects(LoFlags::FOREGROUND) {
        __loop_add(
            id,
            nr_queues,
            depth,
            threads_per_queue,
            buf_sz,
            backing_file,
            ctrl_flags,
            lo_flags,
        );
    } else {
        let daemonize = daemonize::Daemonize::new()
            .stdout(daemonize::Stdio::keep())
            .stderr(daemonize::Stdio::keep());

        match daemonize.start() {
            Ok(_) => __loop_add(
                id,
                nr_queues,
                depth,
                threads_per_queue,
                buf_sz,
                backing_file,
                ctrl_flags,
                lo_flags,
            ),
            Err(_) => panic!(),
        }
    }
}

fn main() {
    env_logger::builder()
        .format_target(false)
        .format_timestamp(None)
        .init();
    let matches = Command::new("ublk-loop-example")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("add")
                .about("Add ublk device")
                .arg(
                    Arg::new("number")
                        .short('n')
                        .long("number")
                        .default_value("-1")
                        .allow_hyphen_values(true)
                        .help("device id, -1: auto-allocation")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("queues")
                        .long("queues")
                        .short('q')
                        .default_value("1")
                        .help("nr_hw_queues")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("depth")
                        .long("depth")
                        .short('d')
                        .default_value("64")
                        .help("queue depth: max in-flight io commands")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("threads_per_queue")
                        .long("threads-per-queue")
                        .short('T')
                        .default_value("1")
                        .help(
                            "io threads per queue (UBLK_F_PER_IO_DAEMON): split each \
                             queue's tags across N threads bound to the queue's CPUs, \
                             so one saturated hw queue is served by N CPUs",
                        )
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("seq_tags")
                        .long("seq-tags")
                        .short('S')
                        .action(ArgAction::SetTrue)
                        .help(
                            "with -T N, give each io thread one contiguous block of \
                             tags instead of the default interleaved set (tags k, k+N, \
                             ...); only pays off when the queue runs saturated",
                        ),
                )
                .arg(
                    Arg::new("buf_size")
                        .long("buf_size")
                        .short('b')
                        .default_value("524288")
                        .help("io buffer size")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("unprivileged")
                        .long("unprivileged")
                        .short('p')
                        .action(ArgAction::SetTrue)
                        .help("enable UBLK_F_UN_PRIVILEGED_DEV"),
                )
                .arg(
                    Arg::new("foreground")
                        .long("foreground")
                        .action(ArgAction::SetTrue)
                        .help("run in foreground mode"),
                )
                .arg(
                    Arg::new("backing_file")
                        .long("backing_file")
                        .short('f')
                        .required(true)
                        .help("backing file")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("async")
                        .long("async")
                        .short('a')
                        .action(ArgAction::SetTrue)
                        .help("use async/await to handle IO command"),
                )
                .arg(
                    Arg::new("oneshot")
                        .long("oneshot")
                        .action(ArgAction::SetTrue)
                        .help("create, dump and remove device automatically"),
                )
                .arg(
                    Arg::new("mlock_io_buffer")
                        .long("mlock-io-buffer")
                        .short('m')
                        .action(ArgAction::SetTrue)
                        .help("enable UBLK_DEV_F_MLOCK_IO_BUFFER to lock IO buffers in memory"),
                )
                .arg(
                    Arg::new("zero_copy")
                        .long("zero-copy")
                        .short('z')
                        .action(ArgAction::SetTrue)
                        .help(
                            "enable zero copy via UBLK_F_AUTO_BUF_REG: backing-file IO \
                             goes straight to the request pages through fixed buffers, \
                             no per-tag io buffer (incompatible with -m)",
                        ),
                ),
        )
        .subcommand(
            Command::new("add-group")
                .about(
                    "Add one group of ublk devices, one per backing file: \
                     thread N handles queue N of every device",
                )
                .arg(
                    Arg::new("backing_file")
                        .long("backing_file")
                        .short('f')
                        .required(true)
                        .num_args(1)
                        .help("backing file, given once per device (two at least)")
                        .action(ArgAction::Append),
                )
                .arg(
                    Arg::new("number")
                        .short('n')
                        .long("number")
                        .default_value("-1")
                        .allow_hyphen_values(true)
                        .help("id of the first device, the others follow it; -1: auto-allocation")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("queues")
                        .long("queues")
                        .short('q')
                        .default_value("1")
                        .help("nr_hw_queues of each device, and the number of threads")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("depth")
                        .long("depth")
                        .short('d')
                        .default_value("64")
                        .help("queue depth of each device")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("buf_size")
                        .long("buf_size")
                        .short('b')
                        .default_value("524288")
                        .help("io buffer size")
                        .action(ArgAction::Set),
                )
                .arg(
                    Arg::new("zero_copy")
                        .long("zero-copy")
                        .short('z')
                        .action(ArgAction::SetTrue)
                        .help("enable UBLK_F_AUTO_BUF_REG zero copy"),
                )
                .arg(
                    Arg::new("foreground")
                        .long("foreground")
                        .action(ArgAction::SetTrue)
                        .help("run in foreground mode"),
                )
                .arg(
                    Arg::new("oneshot")
                        .long("oneshot")
                        .action(ArgAction::SetTrue)
                        .help("create, dump and remove the devices automatically"),
                ),
        )
        .subcommand(
            Command::new("del").about("Delete ublk device").arg(
                Arg::new("number")
                    .short('n')
                    .long("number")
                    .required(true)
                    .help("device id")
                    .action(ArgAction::Set),
            ),
        )
        .subcommand(Command::new("list").about("List ublk device"))
        .get_matches();

    match matches.subcommand() {
        Some(("add", add_matches)) => {
            let id = add_matches
                .get_one::<String>("number")
                .unwrap()
                .parse::<i32>()
                .unwrap_or(-1);
            let nr_queues = add_matches
                .get_one::<String>("queues")
                .unwrap()
                .parse::<u32>()
                .unwrap_or(1);
            let depth = add_matches
                .get_one::<String>("depth")
                .unwrap()
                .parse::<u32>()
                .unwrap_or(64);
            let threads_per_queue = add_matches
                .get_one::<String>("threads_per_queue")
                .unwrap()
                .parse::<u16>()
                .unwrap_or(1);
            let buf_size = add_matches
                .get_one::<String>("buf_size")
                .unwrap()
                .parse::<u32>()
                .unwrap_or(524288);
            let backing_file = add_matches.get_one::<String>("backing_file").unwrap();
            let mut lo_flags: LoFlags = Default::default();

            if add_matches.get_flag("async") {
                lo_flags |= LoFlags::ASYNC;
            };
            if add_matches.get_flag("foreground") {
                lo_flags |= LoFlags::FOREGROUND;
            };
            if add_matches.get_flag("oneshot") {
                lo_flags |= LoFlags::ONESHOT;
            };
            if add_matches.get_flag("mlock_io_buffer") {
                lo_flags |= LoFlags::MLOCK;
            }
            if add_matches.get_flag("seq_tags") {
                lo_flags |= LoFlags::SEQ_TAGS;
            }
            if add_matches.get_flag("zero_copy") {
                lo_flags |= LoFlags::ZERO_COPY;
            }
            let ctrl_flags: u64 = if add_matches.get_flag("unprivileged") {
                libublk::sys::UBLK_F_UNPRIVILEGED_DEV as u64
            } else {
                0
            };
            loop_add(
                id,
                nr_queues,
                depth.try_into().unwrap(),
                threads_per_queue,
                buf_size,
                backing_file,
                ctrl_flags,
                lo_flags,
            );
        }
        Some(("add-group", m)) => {
            let files: Vec<String> = m
                .get_many::<String>("backing_file")
                .unwrap()
                .cloned()
                .collect();
            if files.len() < 2 {
                eprintln!("add-group needs two backing files at least");
                std::process::exit(1);
            }
            let first_id = m.get_one::<String>("number").unwrap().parse().unwrap_or(-1);
            let nr_queues = m.get_one::<String>("queues").unwrap().parse().unwrap_or(1);
            let depth = m.get_one::<String>("depth").unwrap().parse().unwrap_or(64);
            let buf_size = m
                .get_one::<String>("buf_size")
                .unwrap()
                .parse()
                .unwrap_or(524288);
            let mut lo_flags: LoFlags = Default::default();
            if m.get_flag("foreground") {
                lo_flags |= LoFlags::FOREGROUND;
            };
            if m.get_flag("oneshot") {
                lo_flags |= LoFlags::ONESHOT;
            };
            if m.get_flag("zero_copy") {
                lo_flags |= LoFlags::ZERO_COPY;
            }
            loop_add_group(first_id, nr_queues, depth, buf_size, &files, lo_flags);
        }
        Some(("del", add_matches)) => {
            let id = add_matches
                .get_one::<String>("number")
                .unwrap()
                .parse::<i32>()
                .unwrap_or(-1);
            UblkCtrl::new_simple(id).unwrap().del_dev().unwrap();
        }
        Some(("list", _add_matches)) => UblkCtrl::for_each_dev_id(|dev_id| {
            UblkCtrl::new_simple(dev_id as i32).unwrap().dump();
        }),
        _ => {
            println!("unsupported command");
        }
    };
}
