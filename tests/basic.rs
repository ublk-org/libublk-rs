mod common;

#[cfg(test)]
mod integration {
    use io_uring::opcode;
    use libublk::helpers::IoBuf;
    use libublk::io::{
        BufDescList, UblkBatchBuffers, UblkBatchCompletion, UblkBatchConfig, UblkBatchQueue,
        UblkDev, UblkIOCtx, UblkQueue,
    };
    use libublk::override_sqe;
    use libublk::{ctrl::UblkCtrl, ctrl::UblkCtrlBuilder, sys, BufDesc, UblkError, UblkFlags};
    use std::env;
    use std::io::{BufRead, BufReader};
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};

    #[ctor::ctor]
    fn init_logger() {
        let _ = env_logger::builder()
            .format_target(false)
            .format_timestamp(None)
            .is_test(true)
            .try_init();
    }
    fn run_ublk_disk_sanity_test(ctrl: &UblkCtrl, dev_flags: UblkFlags) {
        use std::os::unix::fs::PermissionsExt;
        let dev_path = ctrl.get_cdev_path();

        let tgt_flags = ctrl.get_target_flags_from_json().unwrap();
        assert!(UblkFlags::from_bits(tgt_flags).unwrap() == dev_flags);

        //ublk char device should be observed now
        assert!(
            crate::common::wait_for_path(Path::new(&dev_path), true, 3000),
            "{} did not appear",
            dev_path
        );

        //ublk exported json file should be observed
        let run_path = ctrl.run_path();
        let json_path = Path::new(&run_path);
        assert!(
            crate::common::wait_for_path(json_path, true, 3000),
            "{} did not appear",
            run_path
        );

        let metadata = std::fs::metadata(json_path).unwrap();
        let permissions = metadata.permissions();
        assert!((permissions.mode() & 0o777) == 0o700);
    }

    fn read_ublk_disk(ctrl: &UblkCtrl, success: bool) {
        let dev_path = ctrl.get_bdev_path();
        let mut arg_list: Vec<String> = Vec::new();
        let if_dev = format!("if={}", dev_path);

        arg_list.push(if_dev);
        arg_list.push("of=/dev/null".to_string());
        arg_list.push("bs=4096".to_string());
        arg_list.push("count=10k".to_string());
        let out = Command::new("dd")
            .args(arg_list)
            .output()
            .expect("fail to run dd");

        assert!(out.status.success() == success);
    }

    fn __test_ublk_null(dev_flags: UblkFlags, threads: u16, q_handler: fn(u16, &Arc<UblkDev>)) {
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(2)
            .io_threads_per_queue(threads)
            .dev_flags(dev_flags)
            .ctrl_flags(libublk::sys::UBLK_F_USER_COPY.into())
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };

        let q_fn = move |qid: u16, _dev: &Arc<UblkDev>| {
            q_handler(qid, _dev);
        };

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            run_ublk_disk_sanity_test(ctrl, dev_flags);
            read_ublk_disk(ctrl, true);

            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// called from queue_handler closure(), which supports Clone(),
    fn null_handle_queue(qid: u16, dev: &Arc<UblkDev>) {
        let bufs_rc = Rc::new(dev.alloc_queue_io_bufs());
        let user_copy = (dev.dev_info().flags & libublk::sys::UBLK_F_USER_COPY as u64) != 0;
        let bufs = bufs_rc.clone();

        let io_handler = move |q: &UblkQueue, tag: u16, _io: &UblkIOCtx| {
            let iod = q.get_iod(tag);
            let bytes = (iod.nr_sectors << 9) as i32;

            let buf_desc = if user_copy {
                BufDesc::Slice(&[]) // Empty slice for user_copy mode
            } else {
                BufDesc::Slice(bufs[tag as usize].as_slice())
            };
            q.complete_io_cmd_unified(tag, buf_desc, bytes).unwrap();
        };

        let queue = match UblkQueue::new(qid, dev)
            .unwrap()
            .submit_fetch_commands_unified(BufDescList::Slices(if user_copy {
                None
            } else {
                Some(&bufs_rc)
            })) {
            Ok(q) => q,
            Err(e) => {
                log::error!("submit_fetch_commands_unified failed: {}", e);
                return;
            }
        };

        queue.wait_and_handle_io(io_handler);
    }

    /// make one ublk-null and test if /dev/ublkbN can be created successfully
    #[test]
    fn test_ublk_null() {
        __test_ublk_null(UblkFlags::UBLK_DEV_F_ADD_DEV, 1, null_handle_queue);
    }

    // Sample the initial wait, before the 20-second idle timeout enables
    // NO_IOWAIT by default. Host-wide iowait depends on
    // what else runs on the CPU. Ignore nonblocking submissions.
    fn queue_wait_flags(tid: i32) -> Option<io_uring::EnterFlags> {
        let path = format!("/proc/self/task/{tid}/syscall");
        let hex = |s: &str| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok();
        for _ in 0..100 {
            let line = std::fs::read_to_string(&path)
                .inspect_err(|e| eprintln!("reading {path}: {e}"))
                .ok()?;
            let mut fields = line.split_whitespace();
            if fields.next().and_then(|s| s.parse().ok()) == Some(libc::SYS_io_uring_enter) {
                // io_uring_enter(fd, to_submit, min_complete, flags, ...)
                let min_complete = hex(fields.nth(2)?)?;
                let flags = io_uring::EnterFlags::from_bits_retain(hex(fields.next()?)?);
                if min_complete > 0 && flags.contains(io_uring::EnterFlags::GETEVENTS) {
                    return Some(flags);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        None
    }

    #[test]
    fn test_ublk_null_no_iowait() {
        for no_iowait in [false, true] {
            let mut flags = UblkFlags::UBLK_DEV_F_ADD_DEV;
            flags.set(UblkFlags::UBLK_DEV_F_NO_IOWAIT, no_iowait);
            let builder = || {
                UblkCtrlBuilder::default()
                    .name("null")
                    .nr_queues(1)
                    .dev_flags(flags)
            };
            let ctrl = builder().build();
            if no_iowait && !libublk::with_ctrl_ring(|ring| ring.params().is_feature_no_iowait()) {
                assert!(matches!(ctrl, Err(UblkError::OtherError(e)) if e == -libc::EOPNOTSUPP));
                let ctrl = futures::FutureExt::now_or_never(builder().build_async())
                    .expect("unsupported flag must be rejected before async control IO");
                assert!(matches!(ctrl, Err(UblkError::OtherError(e)) if e == -libc::EOPNOTSUPP));
                println!("skipping opt-in wait: kernel lacks IORING_FEAT_NO_IOWAIT");
                return;
            }

            let tgt_init = |dev: &mut UblkDev| {
                dev.set_default_params(250_u64 << 30);
                Ok(())
            };
            ctrl.unwrap()
                .run_target(tgt_init, null_handle_queue, move |ctrl| {
                    let wait = ctrl.get_queue_tid(0).map(queue_wait_flags);
                    ctrl.kill_dev().unwrap();
                    let wait = wait
                        .unwrap()
                        .expect("did not observe a blocking io_uring_enter");
                    assert_eq!(wait.contains(io_uring::EnterFlags::NO_IOWAIT), no_iowait);
                })
                .unwrap();
        }
    }

    /// A device added with UBLK_F_NO_AUTO_PART_SCAN starts and serves IO: the
    /// flag gets through validate_new_params() and reaches the driver.
    #[test]
    fn test_ublk_null_no_auto_part_scan() {
        let flag = sys::UBLK_F_NO_AUTO_PART_SCAN as u64;
        if UblkCtrl::get_features().unwrap_or_default() & flag == 0 {
            println!("skipping: kernel does not advertise UBLK_F_NO_AUTO_PART_SCAN");
            return;
        }
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(1)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .ctrl_flags(sys::UBLK_F_USER_COPY as u64 | flag)
            .build()
            .unwrap();
        assert_ne!(ctrl.dev_info().flags & flag, 0);
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| null_handle_queue(qid, dev);
        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            read_ublk_disk(ctrl, true);
            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// The sync user-copy handler with three io threads per queue: FETCH,
    /// the no-buffer permit path of `submit_fetch_commands_unified` and
    /// `wait_and_handle_io` all run per partition.
    #[test]
    fn test_ublk_null_user_copy_io_threads() {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_PER_IO_DAEMON as u64 == 0 {
            println!("skipping: kernel does not advertise UBLK_F_PER_IO_DAEMON");
            return;
        }
        __test_ublk_null(UblkFlags::UBLK_DEV_F_ADD_DEV, 3, null_handle_queue);
    }

    /// Make one batch-IO ublk-null device and exercise the high-level batch transport.
    #[test]
    fn test_ublk_null_batch_io() {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_BATCH_IO as u64 == 0 {
            println!(
                "skipping batch IO integration test: kernel does not advertise UBLK_F_BATCH_IO"
            );
            return;
        }

        let ctrl = UblkCtrlBuilder::default()
            .name("batch_null")
            .nr_queues(2)
            .depth(64)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .ctrl_flags(sys::UBLK_F_BATCH_IO as u64)
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };

        let q_fn = |qid: u16, dev: &Arc<UblkDev>| {
            let queue = UblkQueue::new(qid, dev).unwrap();
            let buffers = dev.alloc_queue_io_bufs();
            let config = UblkBatchConfig::new()
                .with_fetch_buffer_count(2)
                .with_fetch_command_count(2)
                .with_max_inflight_commits(1)
                .with_tags_per_fetch_buffer(8);
            let mut batch =
                UblkBatchQueue::new(&queue, UblkBatchBuffers::IoBufs(buffers), config).unwrap();
            assert!(batch.try_submit_completions(&[]).unwrap());
            let mut pending = Vec::new();

            loop {
                let mut batch_error = None;
                queue
                    .flush_and_wake_io_tasks(
                        |_user_data, cqe, _is_last| match batch.handle_cqe(cqe, |batch, tags| {
                            for &tag in tags {
                                let iod = queue.get_iod(tag);
                                let bytes = (iod.nr_sectors << 9) as i32;
                                let result = match iod.op_flags & 0xff {
                                    sys::UBLK_IO_OP_READ => {
                                        batch.io_buf_mut(tag).unwrap().zero_buf();
                                        bytes
                                    }
                                    sys::UBLK_IO_OP_WRITE => bytes,
                                    sys::UBLK_IO_OP_FLUSH => 0,
                                    _ => -libc::EOPNOTSUPP,
                                };
                                pending.push(UblkBatchCompletion::new(tag, result));
                            }
                            Ok(())
                        }) {
                            Ok(true) | Ok(false) => {}
                            Err(error) => batch_error = Some(error),
                        },
                        1,
                    )
                    .unwrap();
                if let Some(error) = batch_error {
                    panic!("batch queue failed: {error}");
                }
                if !pending.is_empty() {
                    match batch.try_submit_completions(&pending) {
                        Ok(true) => pending.clear(),
                        Ok(false) => {}
                        Err(error) => panic!("batch commit failed: {error}"),
                    }
                }
                if batch.try_begin_shutdown().unwrap() && batch.is_shutdown_complete() {
                    break;
                }
            }
        };

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            run_ublk_disk_sanity_test(ctrl, UblkFlags::UBLK_DEV_F_ADD_DEV);
            read_ublk_disk(ctrl, true);
            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// Drive UBLK_F_BATCH_IO with a target that actually carries data.
    ///
    /// [`test_ublk_null_batch_io`] proves the transport starts, fetches and
    /// completes commands, but its null target discards writes and returns
    /// zeroes -- a batch that handed a tag the wrong buffer, or mixed up two
    /// tags in one fetch, would still pass. Back the device with RAM and put a
    /// filesystem on it instead: mkfs and mount only survive if every write
    /// landed where it was addressed and every read came back from the same
    /// place.
    #[test]
    fn test_ublk_ramdisk_batch_io() {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_BATCH_IO as u64 == 0 {
            println!("skipping batch ramdisk test: kernel does not advertise UBLK_F_BATCH_IO");
            return;
        }

        let size = 32_u64 << 20;
        // Kept alive until run_target() returns; the queue only sees its address.
        let ramdisk_buf = IoBuf::<u8>::new(size as usize);
        let ramdisk_addr = ramdisk_buf.as_mut_ptr() as usize;

        // One queue, so the backing store has a single writer.
        let ctrl = UblkCtrlBuilder::default()
            .name("batch_rd")
            .nr_queues(1)
            .depth(64)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .ctrl_flags(sys::UBLK_F_BATCH_IO as u64)
            .build()
            .unwrap();

        let tgt_init = move |dev: &mut UblkDev| {
            dev.set_default_params(size);
            Ok(())
        };

        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            let queue = UblkQueue::new(qid, dev).unwrap();
            let buffers = dev.alloc_queue_io_bufs();
            let config = UblkBatchConfig::new()
                .with_fetch_buffer_count(2)
                .with_fetch_command_count(2)
                .with_max_inflight_commits(1)
                .with_tags_per_fetch_buffer(8);
            let mut batch =
                UblkBatchQueue::new(&queue, UblkBatchBuffers::IoBufs(buffers), config).unwrap();
            assert!(batch.try_submit_completions(&[]).unwrap());
            let mut pending = Vec::new();

            loop {
                let mut batch_error = None;
                queue
                    .flush_and_wake_io_tasks(
                        |_user_data, cqe, _is_last| match batch.handle_cqe(cqe, |batch, tags| {
                            for &tag in tags {
                                let iod = queue.get_iod(tag);
                                let off = (iod.start_sector << 9) as usize;
                                let bytes = (iod.nr_sectors << 9) as usize;
                                let oob = off + bytes > size as usize;

                                let result = match iod.op_flags & 0xff {
                                    sys::UBLK_IO_OP_READ => {
                                        let buf = batch.io_buf_mut(tag).unwrap();
                                        if oob || bytes > buf.len() {
                                            -libc::EINVAL
                                        } else {
                                            // SAFETY: single queue, and the
                                            // range is bounds-checked above.
                                            unsafe {
                                                let rd = std::slice::from_raw_parts(
                                                    (ramdisk_addr + off) as *const u8,
                                                    bytes,
                                                );
                                                buf.as_mut_slice()[..bytes].copy_from_slice(rd);
                                            }
                                            bytes as i32
                                        }
                                    }
                                    sys::UBLK_IO_OP_WRITE => {
                                        let buf = batch.io_buf(tag).unwrap();
                                        if oob || bytes > buf.len() {
                                            -libc::EINVAL
                                        } else {
                                            // SAFETY: as above.
                                            unsafe {
                                                let rd = std::slice::from_raw_parts_mut(
                                                    (ramdisk_addr + off) as *mut u8,
                                                    bytes,
                                                );
                                                rd.copy_from_slice(&buf.as_slice()[..bytes]);
                                            }
                                            bytes as i32
                                        }
                                    }
                                    sys::UBLK_IO_OP_FLUSH => 0,
                                    _ => -libc::EOPNOTSUPP,
                                };
                                pending.push(UblkBatchCompletion::new(tag, result));
                            }
                            Ok(())
                        }) {
                            Ok(true) | Ok(false) => {}
                            Err(error) => batch_error = Some(error),
                        },
                        1,
                    )
                    .unwrap();
                if let Some(error) = batch_error {
                    panic!("batch queue failed: {error}");
                }
                if !pending.is_empty() {
                    match batch.try_submit_completions(&pending) {
                        Ok(true) => pending.clear(),
                        Ok(false) => {}
                        Err(error) => panic!("batch commit failed: {error}"),
                    }
                }
                if batch.try_begin_shutdown().unwrap() && batch.is_shutdown_complete() {
                    break;
                }
            }
        };

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            ublk_ramdisk_tester(ctrl, UblkFlags::UBLK_DEV_F_ADD_DEV);
        })
        .unwrap();

        drop(ramdisk_buf);
    }

    #[test]
    fn test_ublk_null_async() {
        // submit one ring no-op as an instant "target IO" through the
        // typed op catalog
        async fn handle_io_cmd(q: &UblkQueue, tag: u16) -> i32 {
            let iod = q.get_iod(tag);
            let bytes = (iod.nr_sectors << 9) as i32;

            let res = match libublk::ops::nop() {
                Ok(f) => f.await,
                Err(_) => 0,
            };
            bytes + res
        }

        async fn test_io_task(
            q: &UblkQueue,
            tag: u16,
            dev_data: &Arc<Mutex<DevData>>,
        ) -> Result<(), UblkError> {
            let buf = IoBuf::<u8>::new(q.dev().dev_info().max_io_buf_bytes as usize);

            // Submit initial prep command - any error will exit the function
            q.submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()))
                .await?;

            loop {
                let res = handle_io_cmd(q, tag).await;
                {
                    let mut guard = dev_data.lock().unwrap();
                    guard.done += 1;
                }
                // Any error (including QueueIsDown) will break the loop by exiting the function
                q.submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), res)
                    .await?;
            }
        }

        //Device wide data shared among all queue context
        struct DevData {
            done: u64,
        }

        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV;
        let depth = 64_u16;
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(2)
            .depth(depth)
            .id(-1)
            .dev_flags(dev_flags)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };
        // device data is shared among all queue contexts
        let dev_data = Arc::new(Mutex::new(DevData { done: 0 }));
        let wh_dev_data = dev_data.clone();

        // queue handler supports Clone(), so will be cloned in each
        // queue pthread context
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            // `q_fn` closure implements Clone() Trait, so the captured
            // `dev_data` is cloned to `q_fn` context.
            let dev_data = dev_data.clone();
            libublk::UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                let dev_data = dev_data.clone();
                async move { test_io_task(&q, tag, &dev_data).await }
            })
            .unwrap();
        };

        // kick off our targets
        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            // run sanity and disk IO test after ublk disk is ready
            run_ublk_disk_sanity_test(ctrl, dev_flags);
            read_ublk_disk(ctrl, true);

            {
                let guard = wh_dev_data.lock().unwrap();
                assert!(guard.done > 0);
            }

            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// A panicking io task aborts its process, and the driver then
    /// fails the request the task held instead of leaving it stuck.
    /// The device runs in a child: this test binary, run again.
    #[test]
    fn test_ublk_null_async_io_task_panic_aborts() {
        use std::os::unix::process::ExitStatusExt;
        const PANIC_SECTOR: u64 = 1 << 20;
        const CHILD_ENV: &str = "UBLK_TEST_IO_TASK_PANIC_CHILD";

        async fn io_task(q: &UblkQueue, tag: u16) -> Result<(), UblkError> {
            let buf = IoBuf::<u8>::new(q.dev().dev_info().max_io_buf_bytes as usize);
            q.submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()))
                .await?;
            loop {
                let iod = q.get_iod(tag);
                if iod.start_sector == PANIC_SECTOR {
                    panic!("test panic in an io task");
                }
                let res = (iod.nr_sectors << 9) as i32;
                q.submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), res)
                    .await?;
            }
        }

        if env::var_os(CHILD_ENV).is_some() {
            // The abort must not leave a core file.
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) };
            let ctrl = UblkCtrlBuilder::default()
                .name("null")
                .nr_queues(1)
                .depth(2)
                .id(-1)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build()
                .unwrap();
            let tgt_init = |dev: &mut UblkDev| {
                dev.set_default_params(250_u64 << 30);
                Ok(())
            };
            let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
                let _ = libublk::UblkRuntime::run_io_tasks(dev, qid, |q, tag| async move {
                    io_task(&q, tag).await
                });
            };
            ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
                println!("DEV {}", ctrl.dev_info().dev_id);
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                }
            })
            .unwrap();
            return;
        }

        // Ends the child and deletes its device, also when an assert
        // fails. Dropping the sender stops the watchdog.
        struct Server {
            child: std::process::Child,
            id: Option<i32>,
            _done: std::sync::mpsc::Sender<()>,
        }
        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                if let Some(ctrl) = self.id.and_then(|id| UblkCtrl::new_simple(id).ok()) {
                    let _ = ctrl.del_dev();
                }
            }
        }

        let child = Command::new(env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg("integration::test_ublk_null_async_io_task_panic_aborts")
            .env(CHILD_ENV, "1")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        // Without the abort the panicking read never returns: killing
        // the child closes the char device, which fails the read.
        let (done, timer) = std::sync::mpsc::channel::<()>();
        let pid = child.id() as libc::pid_t;
        std::thread::spawn(move || {
            let wait = timer.recv_timeout(std::time::Duration::from_secs(30));
            if wait == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        });
        let mut server = Server {
            child,
            id: None,
            _done: done,
        };
        let id: i32 = BufReader::new(server.child.stdout.take().unwrap())
            .lines()
            .find_map(|l| {
                l.unwrap()
                    .strip_prefix("DEV ")
                    .map(|id| id.parse().unwrap())
            })
            .expect("the child started its device");
        server.id = Some(id);
        // One direct 4k read at `sector`.
        let read = |sector: u64| {
            Command::new("dd")
                .arg(format!("if=/dev/ublkb{}", id))
                .args(["of=/dev/null", "bs=4096", "count=1", "iflag=direct"])
                .arg(format!("skip={}", sector / 8))
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        assert!(read(0));
        assert!(!read(PANIC_SECTOR));
        let status = server.child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGABRT));
    }

    /// A copy-mode device whose io buffers the target owns: one pool
    /// per queue thread, each tag's buffer a sub-slice of it, passed to
    /// the prep command as a non-empty `BufDesc::Slice`. The prep must
    /// register the address so device start sees every tag, and the
    /// kernel must copy READ data out of the target's memory.
    #[test]
    fn test_ublk_null_async_target_buf() {
        __test_ublk_null_async_target_buf(UblkFlags::UBLK_DEV_F_ADD_DEV, false);
    }

    /// Whether every mapping that overlaps `[addr, addr + len)` is
    /// mlocked (`lo` in its `VmFlags` line of /proc/self/smaps). mlock
    /// splits mappings at the range's page boundaries, so this is exact
    /// for a page-aligned range whatever else the process has locked.
    fn range_is_mlocked(addr: usize, len: usize) -> bool {
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let (mut overlaps, mut seen, mut locked) = (false, false, true);
        for line in smaps.lines() {
            let first = line.split_whitespace().next().unwrap_or("");
            if let Some((start, end)) = first.split_once('-') {
                if let (Ok(start), Ok(end)) = (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                ) {
                    overlaps = start < addr + len && addr < end;
                    seen |= overlaps;
                    continue;
                }
            }
            if overlaps && first == "VmFlags:" {
                locked &= line.split_whitespace().any(|flag| flag == "lo");
            }
        }
        seen && locked
    }

    fn __test_ublk_null_async_target_buf(dev_flags: UblkFlags, wrong_buf_commit: bool) {
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// Tags whose commit with a foreign buffer was refused, and how
        /// many of them still had their range locked afterwards.
        #[derive(Default)]
        struct WrongBufStats {
            refused: AtomicUsize,
            left_locked: AtomicUsize,
        }

        async fn test_io_task(
            q: &UblkQueue,
            tag: u16,
            buf: &[u8],
            wrong_buf: Option<&WrongBufStats>,
        ) -> Result<(), UblkError> {
            q.submit_io_prep_cmd(tag, BufDesc::Slice(buf)).await?;
            if let Some(stats) = wrong_buf {
                // Not the registered buffer: refused before anything
                // is submitted, so the tag's io command is still ours
                // and the loop below serves it from the right buffer.
                let other = [0_u8; 512];
                let res = q.submit_io_commit_cmd(tag, BufDesc::Slice(&other), 0).await;
                assert!(matches!(res, Err(UblkError::OtherError(e)) if e == -libc::EINVAL));
                stats.refused.fetch_add(1, Ordering::Relaxed);
                // a failed commit command must have dropped the lock
                if range_is_mlocked(buf.as_ptr() as usize, buf.len()) {
                    stats.left_locked.fetch_add(1, Ordering::Relaxed);
                }
            }
            loop {
                let iod = q.get_iod(tag);
                let res = (iod.nr_sectors << 9) as i32;
                q.submit_io_commit_cmd(tag, BufDesc::Slice(buf), res)
                    .await?;
            }
        }

        let depth = 16_u16;
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(2)
            .depth(depth)
            .id(-1)
            .dev_flags(dev_flags)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };

        let mlock = dev_flags.intersects(UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER);
        // (address, length) of each queue thread's pool
        let pools = Arc::new(Mutex::new(Vec::<(usize, usize)>::new()));
        // pools still locked after their io tasks ended
        let left_locked = Arc::new(AtomicUsize::new(0));
        let wrong_buf = Arc::new(WrongBufStats::default());

        let q_fn = {
            let (pools, left_locked) = (pools.clone(), left_locked.clone());
            let wrong_buf = wrong_buf.clone();
            move |qid: u16, dev: &Arc<UblkDev>| {
                let io_size = dev.dev_info().max_io_buf_bytes as usize;
                let pool = Rc::new(IoBuf::<u8>::new(io_size * depth as usize));
                let range = (pool.as_ptr() as usize, pool.len());
                pools.lock().unwrap().push(range);
                let task_pool = pool.clone();
                let wrong_buf = wrong_buf.clone();
                libublk::UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                    let pool = task_pool.clone();
                    let wrong_buf = wrong_buf.clone();
                    async move {
                        let off = tag as usize * io_size;
                        let buf = &pool.as_slice()[off..off + io_size];
                        let stats = wrong_buf_commit.then_some(&*wrong_buf);
                        test_io_task(&q, tag, buf, stats).await
                    }
                })
                .unwrap();
                // every tag's command failed with QueueIsDown, which
                // must have dropped the queue's lock on its range
                if range_is_mlocked(range.0, range.1) {
                    left_locked.fetch_add(1, Ordering::Relaxed);
                }
            }
        };

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            // the device started, so every tag of every queue is
            // registered: the whole of each pool is locked, or none
            let pools = pools.lock().unwrap();
            assert_eq!(pools.len(), 2);
            // (a refused commit unlocks its tag as soon as io arrives)
            if !wrong_buf_commit {
                for &(addr, len) in pools.iter() {
                    assert_eq!(range_is_mlocked(addr, len), mlock);
                }
            }
            run_ublk_disk_sanity_test(ctrl, dev_flags);
            read_ublk_disk(ctrl, true);
            ctrl.kill_dev().unwrap();
        })
        .unwrap();
        assert_eq!(left_locked.load(Ordering::Relaxed), 0);
        if wrong_buf_commit {
            // the sanity io reached at least one tag
            assert_ne!(wrong_buf.refused.load(Ordering::Relaxed), 0);
            assert_eq!(wrong_buf.left_locked.load(Ordering::Relaxed), 0);
        }
    }

    /// The same target-owned pool on a `UBLK_DEV_F_MLOCK_IO_BUFFER`
    /// device: the prep command locks each tag's range itself, since
    /// the queue cannot rely on the slice being an `IoBuf`.
    #[test]
    fn test_ublk_null_async_target_buf_mlock() {
        __test_ublk_null_async_target_buf(
            UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER,
            false,
        );
    }

    /// A commit command refused with `-EINVAL` because its slice is not
    /// the tag's registered buffer is a failed commit command like any
    /// other: it drops the lock the prep command took on the tag's
    /// range, so a task that returns on the error leaves nothing locked.
    #[test]
    fn test_ublk_null_async_mlock_wrong_buf_commit() {
        __test_ublk_null_async_target_buf(
            UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER,
            true,
        );
    }

    /// Several io threads per queue (`UBLK_F_PER_IO_DAEMON`): each
    /// thread FETCHes and serves its own tag partition, every partition
    /// must be counted for device start, and IO must flow through all
    /// of them. Depth 65 with 4 threads gives unequal partitions
    /// (17/16/16/16), exercising the balancing math end to end.
    /// `check_partition` gets each thread's ascending tag list and
    /// asserts the layout selected by `extra_flags`.
    fn __test_ublk_null_io_threads_per_queue(
        extra_flags: UblkFlags,
        check_partition: fn(threads: u16, tags: &[u16]),
    ) {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_PER_IO_DAEMON as u64 == 0 {
            println!("skipping: kernel does not advertise UBLK_F_PER_IO_DAEMON");
            return;
        }

        /// (qid, tid of the serving thread, tag) per armed io task
        type TagLog = Arc<Mutex<Vec<(u16, libc::pid_t, u16)>>>;

        async fn io_task(q: &UblkQueue, tag: u16, tags_seen: &TagLog) -> Result<(), UblkError> {
            let tid = unsafe { libc::gettid() };
            tags_seen.lock().unwrap().push((q.get_qid(), tid, tag));
            let buf = IoBuf::<u8>::new(q.dev().dev_info().max_io_buf_bytes as usize);
            q.submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()))
                .await?;
            loop {
                let iod = q.get_iod(tag);
                let res = (iod.nr_sectors << 9) as i32;
                q.submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), res)
                    .await?;
            }
        }

        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV | extra_flags;
        // 65 / 4 -> 17/16/16/16; the sequential variant hardcodes the
        // block starts 0/17/33/49 that follow from these two numbers.
        let (depth, nr_queues, threads) = (65_u16, 2_u16, 4_u16);
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(nr_queues)
            .depth(depth)
            .io_threads_per_queue(threads)
            .dev_flags(dev_flags)
            .build()
            .unwrap();
        assert_eq!(ctrl.io_threads_per_queue(), threads);

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };
        let tags_seen: TagLog = Arc::new(Mutex::new(Vec::new()));
        let wh_tags = tags_seen.clone();
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            let tags_seen = tags_seen.clone();
            libublk::UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                let tags_seen = tags_seen.clone();
                async move { io_task(&q, tag, &tags_seen).await }
            })
            .unwrap();
        };
        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            run_ublk_disk_sanity_test(ctrl, dev_flags);
            read_ublk_disk(ctrl, true);
            let seen = wh_tags.lock().unwrap().clone();
            for qid in 0..nr_queues {
                // every tag of the queue armed exactly once ...
                let mut tags: Vec<u16> = seen
                    .iter()
                    .filter(|(q, _, _)| *q == qid)
                    .map(|(_, _, t)| *t)
                    .collect();
                tags.sort_unstable();
                assert_eq!(tags, (0..depth).collect::<Vec<u16>>(), "queue {qid}");
                // ... by `threads` distinct threads owning partitions of
                // 17/16/16/16 tags in the layout `check_partition` expects
                let mut per_tid: std::collections::BTreeMap<libc::pid_t, Vec<u16>> =
                    Default::default();
                for (q, tid, t) in &seen {
                    if *q == qid {
                        per_tid.entry(*tid).or_default().push(*t);
                    }
                }
                assert_eq!(per_tid.len(), threads as usize, "queue {qid}: {per_tid:?}");
                let mut sizes: Vec<usize> = per_tid.values().map(|v| v.len()).collect();
                sizes.sort_unstable();
                assert_eq!(sizes, vec![16, 16, 16, 17], "queue {qid}");
                for tags in per_tid.values_mut() {
                    tags.sort_unstable();
                    check_partition(threads, tags);
                }
                // The exported json lists all of the queue's io threads
                // by thread index. In both layouts thread k's lowest tag
                // grows with k, so that is the order of the lowest tags.
                let mut by_first_tag: Vec<(u16, libc::pid_t)> =
                    per_tid.iter().map(|(tid, tags)| (tags[0], *tid)).collect();
                by_first_tag.sort_unstable();
                let expected: Vec<libc::pid_t> = by_first_tag.iter().map(|(_, tid)| *tid).collect();
                assert_eq!(ctrl.get_queue_tids(qid).unwrap(), expected, "queue {qid}");
                assert_eq!(ctrl.get_queue_tid(qid).unwrap(), expected[0], "queue {qid}");
            }
            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// Default layout: thread k owns the interleaved tags k, k+n, k+2n, ...
    #[test]
    fn test_ublk_null_io_threads_per_queue() {
        __test_ublk_null_io_threads_per_queue(UblkFlags::empty(), |threads, tags| {
            let k = tags[0] % threads;
            assert!(
                tags.iter().all(|t| t % threads == k),
                "not an interleaved partition: {tags:?}"
            );
        });
    }

    /// `UBLK_DEV_F_SEQ_TAG_PARTITION`: thread k owns one contiguous block
    /// of tags, `[k * 16 + min(k, 1), ...)` for depth 65 and 4 threads.
    #[test]
    fn test_ublk_null_io_threads_per_queue_sequential() {
        __test_ublk_null_io_threads_per_queue(
            UblkFlags::UBLK_DEV_F_SEQ_TAG_PARTITION,
            |_threads, tags| {
                let (first, last) = (*tags.first().unwrap(), *tags.last().unwrap());
                assert_eq!(
                    (last - first + 1) as usize,
                    tags.len(),
                    "not a contiguous partition: {tags:?}"
                );
                // block boundaries of a 17/16/16/16 split of 65 tags
                assert!(
                    [0, 17, 33, 49].contains(&first),
                    "block does not start on a partition boundary: {tags:?}"
                );
            },
        );
    }

    /// Asking for more io threads than the driver supports must fail at
    /// build time instead of hanging device start.
    #[test]
    fn test_io_threads_per_queue_rejects_bad_count() {
        // more threads than tags
        let r = UblkCtrlBuilder::default()
            .name("null")
            .depth(2)
            .io_threads_per_queue(3)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build();
        assert!(matches!(r, Err(UblkError::OtherError(e)) if e == -libc::EINVAL));
        // zero threads
        let r = UblkCtrlBuilder::default()
            .name("null")
            .io_threads_per_queue(0)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build();
        assert!(matches!(r, Err(UblkError::OtherError(e)) if e == -libc::EINVAL));
        // single-CPU affinity would put a queue's threads on one CPU
        let r = UblkCtrlBuilder::default()
            .name("null")
            .io_threads_per_queue(2)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY)
            .build();
        assert!(matches!(r, Err(UblkError::OtherError(e)) if e == -libc::EINVAL));
    }

    /// Two `UblkQueue`s for the same (queue, partition) must fail fast
    /// with -EBUSY instead of leaving the device waiting for a partition
    /// nobody serves; dropping the first one frees the slot again.
    #[test]
    fn test_io_thread_partition_claimed_once() {
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .depth(16)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };
        let dev = Arc::new(UblkDev::new(ctrl.get_name(), tgt_init, &ctrl).unwrap());
        let q = UblkQueue::new_for_thread(0, &dev, 0).unwrap();
        assert!(matches!(
            UblkQueue::new_for_thread(0, &dev, 0),
            Err(UblkError::OtherError(e)) if e == -libc::EBUSY
        ));
        // out-of-range partition index
        assert!(matches!(
            UblkQueue::new_for_thread(0, &dev, 1),
            Err(UblkError::OtherError(e)) if e == -libc::EINVAL
        ));
        drop(q);
        let _q = UblkQueue::new_for_thread(0, &dev, 0).unwrap();
    }

    /// A queue deeper than Tokio's per-tick task quota must still start.
    ///
    /// With one spawned task per tag, only a slice of the tasks get their
    /// first poll before the scheduler hits a tick boundary and invokes
    /// the park hook. If the reactor then blocks in io_uring_enter --
    /// waiting on FETCH completions that cannot arrive until the
    /// remaining tasks run and the device starts -- startup deadlocks.
    /// Queue depth 128 with ctrl driven on another thread reproduces it.
    #[test]
    fn test_ublk_null_async_deep_queue() {
        async fn io_task(q: Rc<UblkQueue>, tag: u16) -> Result<(), UblkError> {
            let buf = IoBuf::<u8>::new(q.dev().dev_info().max_io_buf_bytes as usize);

            q.submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()))
                .await?;
            loop {
                let iod = q.get_iod(tag);
                let bytes = (iod.nr_sectors << 9) as i32;
                q.submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), bytes)
                    .await?;
            }
        }

        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV;
        let ctrl = UblkCtrlBuilder::default()
            .name("null_deep")
            .nr_queues(1)
            .depth(128)
            .id(-1)
            .dev_flags(dev_flags)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            libublk::UblkRuntime::run_io_tasks(dev, qid, io_task).unwrap();
        };

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            run_ublk_disk_sanity_test(ctrl, dev_flags);
            read_ublk_disk(ctrl, true);

            // Idle past the reactor's park-safety period, then serve IO
            // again: the safety-timeout bounce must leave the queue
            // thread parked where the next FETCH completion can wake it,
            // not on the executor's condvar.
            std::thread::sleep(std::time::Duration::from_millis(1600));
            read_ublk_disk(ctrl, true);

            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    fn __test_ublk_null_zc(bad_buf_idx: bool, fallback: bool, threads: u16) {
        const IORING_NOP_INJECT_RESULT: u32 = 1u32 << 0;
        const IORING_NOP_FIXED_BUFFER: u32 = 1u32 << 3;
        async fn handle_io_cmd(q: &UblkQueue, tag: u16) -> i32 {
            let iod = q.get_iod(tag);
            let bytes = (iod.nr_sectors << 9) as i32;

            // The UBLK_AUTO_BUF_REG_FALLBACK contract: when auto
            // registration fails, the kernel delivers the io with
            // UBLK_IO_F_NEED_REG_BUF set and no buffer registered, and
            // the server must not touch the fixed-buffer slot.
            if (iod.op_flags & sys::UBLK_IO_F_NEED_REG_BUF) != 0 {
                return bytes;
            }

            let mut sqe = opcode::Nop::new()
                .build()
                .flags(io_uring::squeue::Flags::FIXED_FILE);
            override_sqe!(
                &mut sqe,
                rw_flags,
                |=,
                IORING_NOP_FIXED_BUFFER | IORING_NOP_INJECT_RESULT
            );
            override_sqe!(&mut sqe, len, bytes as u32);
            override_sqe!(&mut sqe, buf_index, tag);

            // SAFETY: the NOP references no caller memory (the fixed
            // buffer is registered with the ring).
            let res = match unsafe { q.ublk_submit_sqe(sqe) } {
                Ok(f) => f.await,
                Err(_) => 0,
            };
            res
        }

        async fn test_auto_reg_io_task(
            q: &UblkQueue,
            tag: u16,
            depth: u16,
            bad_buf_idx: bool,
            fallback: bool,
        ) -> Result<(), UblkError> {
            let buf_index = if !bad_buf_idx { tag } else { depth + 1 };

            // Create auto buffer registration data with fallback support
            let auto_buf_reg = sys::ublk_auto_buf_reg {
                index: buf_index,
                flags: if fallback {
                    sys::UBLK_AUTO_BUF_REG_FALLBACK as u8
                } else {
                    0
                },
                ..Default::default()
            };

            // Submit initial prep command - any error will exit the function
            q.submit_io_prep_cmd(tag, BufDesc::AutoReg(auto_buf_reg))
                .await?;

            loop {
                let res = handle_io_cmd(q, tag).await;

                // Any error (including QueueIsDown) will break the loop by exiting the function
                q.submit_io_commit_cmd(tag, BufDesc::AutoReg(auto_buf_reg), res)
                    .await?;
            }
        }

        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV;
        let depth = 64_u16;
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(2)
            .depth(depth)
            .io_threads_per_queue(threads)
            .id(-1)
            .dev_flags(dev_flags)
            .ctrl_flags((sys::UBLK_F_AUTO_BUF_REG | sys::UBLK_F_SUPPORT_ZERO_COPY) as u64)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };

        // queue handler supports Clone(), so will be cloned in each
        // queue pthread context
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            libublk::UblkRuntime::run_io_tasks(dev, qid, move |q, tag| async move {
                test_auto_reg_io_task(&q, tag, depth, bad_buf_idx, fallback).await
            })
            .unwrap();
        };

        // kick off our targets
        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            let success = fallback || !bad_buf_idx;

            // run sanity and disk IO test after ublk disk is ready
            run_ublk_disk_sanity_test(ctrl, dev_flags);
            read_ublk_disk(ctrl, success);

            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    #[test]
    fn test_ublk_null_zc() {
        __test_ublk_null_zc(false, false, 1);
    }

    #[test]
    fn test_ublk_null_zc_bad_idx_fallback() {
        __test_ublk_null_zc(true, true, 1);
    }

    #[test]
    fn test_ublk_null_zc_fallback() {
        __test_ublk_null_zc(false, true, 1);
    }

    /// Auto buffer registration with four io threads per queue: each
    /// thread's ring has its own sparse buffer table indexed by absolute
    /// tag, and the AutoReg permit path counts per partition.
    #[test]
    fn test_ublk_null_zc_io_threads() {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_PER_IO_DAEMON as u64 == 0 {
            println!("skipping: kernel does not advertise UBLK_F_PER_IO_DAEMON");
            return;
        }
        __test_ublk_null_zc(false, false, 4);
    }

    #[test]
    fn test_ublk_null_zc_bad_idx_no_fallback() {
        __test_ublk_null_zc(true, false, 1); //io failure in case that bad buf idx and no fallback
    }

    fn ublk_ramdisk_tester(ctrl: &UblkCtrl, dev_flags: UblkFlags) {
        let dev_path = ctrl.get_bdev_path();

        run_ublk_disk_sanity_test(ctrl, dev_flags);

        //format as ext4 and mount over the created ublk-ramdisk
        {
            let run = |cmd: &str, args: &[&str]| {
                let status = std::process::Command::new(cmd).args(args).status().unwrap();
                assert!(status.success(), "{} {:?} failed", cmd, args);
            };
            run(
                "mkfs.ext4",
                &["-q", "-F", "-I", "512", "-E", "stride=2", &dev_path],
            );

            let tmp_dir = tempfile::TempDir::new().unwrap();
            let mnt = tmp_dir.path().to_str().unwrap();
            run("mount", &[dev_path.as_str(), mnt]);
            run("umount", &[mnt]);
        }
        ctrl.kill_dev().unwrap();
    }

    /// A ublk-ramdisk, optionally with a shared buffer registered for
    /// `UBLK_F_SHMEM_ZC`: the handler then serves matched requests straight
    /// from the mapping and the tester issues O_DIRECT io from it.
    fn __test_ublk_ramdisk(dev_flags: UblkFlags, shmem: Option<ShmemKind>) {
        use std::sync::atomic::Ordering;

        // async function to handle individual I/O commands: the data lives in
        // the shared mapping for a request the driver matched to a registered
        // buffer (the kernel copied nothing), in the tag's own buffer otherwise
        async fn handle_io_cmd(
            q: &UblkQueue,
            tag: u16,
            ramdisk_addr: usize,
            io_buf: &mut [u8],
            shmem: &libublk::ShmemBufs,
            stats: &ShmemStats,
        ) -> i32 {
            let iod = q.get_iod(tag);
            let off = (iod.start_sector << 9) as usize;
            let bytes = (iod.nr_sectors << 9) as usize;
            let op = iod.op_flags & 0xff;

            if op == sys::UBLK_IO_OP_FLUSH {
                return 0;
            }
            if op != sys::UBLK_IO_OP_READ && op != sys::UBLK_IO_OP_WRITE {
                return -libc::EINVAL;
            }

            let data: *mut u8 = match shmem.resolve(iod) {
                Some(p) => {
                    stats.zc.fetch_add(1, Ordering::Relaxed);
                    p
                }
                // matched to a buffer this device never registered
                None if iod.op_flags & sys::UBLK_IO_F_SHMEM_ZC != 0 => return -libc::EINVAL,
                None => {
                    // Ensure we don't read/write beyond buffer boundaries
                    if bytes > io_buf.len() {
                        return -libc::EINVAL;
                    }
                    stats.copy.fetch_add(1, Ordering::Relaxed);
                    io_buf.as_mut_ptr()
                }
            };

            let disk = (ramdisk_addr + off) as *mut u8;
            unsafe {
                if op == sys::UBLK_IO_OP_READ {
                    std::ptr::copy_nonoverlapping(disk, data, bytes);
                } else {
                    std::ptr::copy_nonoverlapping(data, disk, bytes);
                }
            }
            bytes as i32
        }

        async fn test_ramdisk_io_task(
            q: &UblkQueue,
            tag: u16,
            ramdisk_addr: usize,
            mlock_enabled: bool,
            shmem: Arc<libublk::ShmemBufs>,
            stats: Arc<ShmemStats>,
        ) -> Result<(), UblkError> {
            let mut buf = IoBuf::<u8>::new(q.dev().dev_info().max_io_buf_bytes as usize);

            // Submit initial prep command - any error will exit the function
            // The IoBuf is automatically registered
            q.submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()))
                .await?;

            // If mlock is enabled, verify the buffer is mlocked after registration
            if mlock_enabled {
                assert!(
                    range_is_mlocked(buf.as_ptr() as usize, buf.len()),
                    "Buffer should be mlocked when UBLK_DEV_F_MLOCK_IO_BUFFER is set"
                );
            }

            loop {
                let res =
                    handle_io_cmd(q, tag, ramdisk_addr, buf.as_mut_slice(), &shmem, &stats).await;
                // Any error (including QueueIsDown) will break the loop by exiting the function
                q.submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), res)
                    .await?;
            }
        }

        // hugetlb needs a reservation; skip the test when it cannot be had
        let (_hugepages, shmem_size) = match shmem {
            None => (None, 0),
            Some(ShmemKind::Memfd) => (None, 2_usize << 20),
            Some(ShmemKind::Hugetlb) => {
                match HugePages::page_size().and_then(|_| HugePages::reserve(4)) {
                    Some(hp) => (Some(hp), 2 * HugePages::page_size().unwrap()),
                    None => return,
                }
            }
        };

        let size = 32_u64 << 20;
        let ramdisk_buf = libublk::helpers::IoBuf::<u8>::new(size as usize);
        let ramdisk_addr = ramdisk_buf.as_mut_ptr() as usize;
        let depth = 128;
        let ctrl = UblkCtrlBuilder::default()
            .name("ramdisk")
            .id(-1)
            .nr_queues(1)
            .depth(depth)
            .dev_flags(dev_flags)
            .ctrl_flags(if shmem.is_some() {
                sys::UBLK_F_SHMEM_ZC.into()
            } else {
                0
            })
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(size);
            Ok(())
        };

        let bufs = Arc::new(libublk::ShmemBufs::new());
        let stats = Arc::new(ShmemStats::default());
        // registered before START_DEV, so no queue to freeze
        let registered = shmem.map(|kind| {
            let buf = shmem_buf(shmem_size, kind == ShmemKind::Hugetlb);
            let base = buf.as_ptr() as usize;
            (bufs.register(&ctrl, buf).unwrap(), base)
        });

        let (q_bufs, q_stats) = (bufs.clone(), stats.clone());
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            let mlock_enabled = dev
                .flags()
                .intersects(UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER);
            let (bufs, stats) = (q_bufs.clone(), q_stats.clone());

            libublk::UblkRuntime::run_io_tasks(dev, qid, move |q, tag| {
                let (bufs, stats) = (bufs.clone(), stats.clone());
                async move {
                    test_ramdisk_io_task(&q, tag, ramdisk_addr, mlock_enabled, bufs, stats).await
                }
            })
            .unwrap();
        };

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            if let Some((index, base)) = registered {
                ramdisk_shmem_zc_check(ctrl, &bufs, index, base, shmem_size, &stats);
            }
            ublk_ramdisk_tester(ctrl, dev_flags);
        })
        .unwrap();
    }

    /// make one ublk-ramdisk and test:
    /// - if /dev/ublkbN can be created successfully
    /// - if yes, then test format/mount/umount over this ublk-ramdisk
    #[test]
    fn test_ublk_ramdisk() {
        __test_ublk_ramdisk(UblkFlags::UBLK_DEV_F_ADD_DEV, None);
    }

    // ---- UBLK_F_SHMEM_ZC -------------------------------------------------

    fn shmem_zc_supported() -> bool {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_SHMEM_ZC as u64 == 0 {
            println!("skipping: kernel lacks UBLK_F_SHMEM_ZC");
            return false;
        }
        true
    }

    fn page_size() -> usize {
        unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
    }

    /// Reserve `nr` hugepages via /proc/sys/vm/nr_hugepages and put the old
    /// value back on drop.  `None` when that cannot be done (not root, no
    /// hugetlb, fragmented memory).
    struct HugePages {
        prev: String,
    }

    impl HugePages {
        const CTL: &'static str = "/proc/sys/vm/nr_hugepages";

        fn reserve(nr: usize) -> Option<Self> {
            let prev = std::fs::read_to_string(Self::CTL).ok()?;
            let have: usize = prev.trim().parse().ok()?;
            let want = have.max(nr);
            std::fs::write(Self::CTL, format!("{}\n", want)).ok()?;
            // pages the pool holds but someone else has taken, or already
            // promised to (Rsvd), do not help
            let free = Self::meminfo("HugePages_Free:")
                .unwrap_or(0)
                .saturating_sub(Self::meminfo("HugePages_Rsvd:").unwrap_or(0));
            if free < nr {
                std::fs::write(Self::CTL, &prev).ok();
                println!("skipping: only {} of {} hugepages free", free, nr);
                return None;
            }
            Some(Self { prev })
        }

        /// The numeric value of `key` in /proc/meminfo (a count, or kB).
        fn meminfo(key: &str) -> Option<usize> {
            let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
            let line = meminfo.lines().find(|l| l.starts_with(key))?;
            line.split_whitespace().nth(1)?.parse().ok()
        }

        /// Hugepagesize from /proc/meminfo, in bytes.
        fn page_size() -> Option<usize> {
            Self::meminfo("Hugepagesize:").map(|kb| kb << 10)
        }
    }

    impl Drop for HugePages {
        fn drop(&mut self) {
            let _ = std::fs::write(Self::CTL, &self.prev);
        }
    }

    /// A memfd of `size` bytes, hugetlb-backed when asked (that needs a
    /// hugepage reservation and a `size` in whole hugepages).
    fn shmem_memfd(size: usize, hugetlb: bool) -> std::os::fd::OwnedFd {
        use std::os::fd::FromRawFd;

        let flags = libc::MFD_CLOEXEC | if hugetlb { libc::MFD_HUGETLB } else { 0 };
        let fd = unsafe { libc::memfd_create(c"libublk-shmem-zc".as_ptr(), flags) };
        assert!(fd >= 0, "memfd_create: {}", std::io::Error::last_os_error());
        assert_eq!(
            unsafe { libc::ftruncate(fd, size as libc::off_t) },
            0,
            "ftruncate: {}",
            std::io::Error::last_os_error()
        );
        unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
    }

    fn shmem_buf(size: usize, hugetlb: bool) -> libublk::ShmemBuf {
        use std::os::fd::AsFd;
        let fd = shmem_memfd(size, hugetlb);
        libublk::ShmemBuf::from_fd(fd.as_fd(), 0, false).unwrap()
    }

    /// Registration bookkeeping against a live device: indexes come back
    /// lowest-free, unregistering frees them, unknown indexes are ENOENT,
    /// and a device created without the flag refuses REG_BUF.
    #[test]
    fn test_ublk_shmem_zc_reg_unreg() {
        if !shmem_zc_supported() {
            return;
        }
        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV;
        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(1)
            .id(-1)
            .dev_flags(dev_flags)
            .ctrl_flags(sys::UBLK_F_SHMEM_ZC.into())
            .build()
            .unwrap();
        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };
        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            libublk::UblkRuntime::run_io_tasks(dev, qid, move |q, tag| async move {
                let buf = IoBuf::<u8>::new(q.dev().dev_info().max_io_buf_bytes as usize);
                q.submit_io_prep_cmd(tag, BufDesc::Slice(buf.as_slice()))
                    .await?;
                loop {
                    let iod = q.get_iod(tag);
                    let res = (iod.nr_sectors << 9) as i32;
                    q.submit_io_commit_cmd(tag, BufDesc::Slice(buf.as_slice()), res)
                        .await?;
                }
            })
            .unwrap();
        };

        let page = page_size();
        // registered before START_DEV: no disk yet, so no queue freeze
        let bufs = libublk::ShmemBufs::new();
        assert_eq!(bufs.register(&ctrl, shmem_buf(2 * page, false)).unwrap(), 0);

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            run_ublk_disk_sanity_test(ctrl, dev_flags);

            // and after: the driver freezes the live queue around the update
            assert_eq!(bufs.register(ctrl, shmem_buf(page, false)).unwrap(), 1);
            assert_eq!(bufs.len(), 2);

            let freed = bufs.unregister(ctrl, 0).unwrap();
            assert_eq!(freed.len(), 2 * page);
            assert_eq!(bufs.len(), 1);
            drop(freed);

            // the index is recycled
            assert_eq!(bufs.register(ctrl, shmem_buf(page, false)).unwrap(), 0);

            // never registered: refused by the table, and by the driver
            assert!(matches!(
                bufs.unregister(ctrl, 5),
                Err(UblkError::OtherError(e)) if e == -libc::ENOENT
            ));
            assert!(matches!(
                ctrl.unregister_shmem_buf(5),
                Err(UblkError::UringIOError(e)) if e == -libc::ENOENT
            ));

            // read-only mappings register too
            let ro = {
                use std::os::fd::AsFd;
                let fd = shmem_memfd(page, false);
                libublk::ShmemBuf::from_fd(fd.as_fd(), 0, true).unwrap()
            };
            let ro_idx = bufs.register(ctrl, ro).unwrap();
            bufs.unregister(ctrl, ro_idx).unwrap();

            // a device without the feature flag refuses REG_BUF outright
            let plain = UblkCtrlBuilder::default()
                .name("null")
                .nr_queues(1)
                .id(-1)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build()
                .unwrap();
            assert!(matches!(
                plain.register_shmem_buf(&shmem_buf(page, false)),
                Err(UblkError::UringIOError(e)) if e == -libc::EOPNOTSUPP
            ));

            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// What backs the shared buffer a ramdisk test registers.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ShmemKind {
        Memfd,
        Hugetlb,
    }

    /// How many requests the ramdisk handler served from a shared buffer
    /// versus through its own buffer.
    #[derive(Default)]
    struct ShmemStats {
        zc: std::sync::atomic::AtomicU64,
        copy: std::sync::atomic::AtomicU64,
    }

    /// O_DIRECT io on the ramdisk issued **from the registered mapping**
    /// (same process, so the PFNs match and the driver's zero-copy path
    /// fires) and from an ordinary aligned heap buffer (copy path),
    /// cross-checking data written through one path and read through the
    /// other; then unregisters and shows the same mapping falls back to
    /// copying.
    fn ramdisk_shmem_zc_check(
        ctrl: &UblkCtrl,
        bufs: &libublk::ShmemBufs,
        index: u16,
        shmem_base: usize,
        shmem_size: usize,
        stats: &ShmemStats,
    ) {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        use std::sync::atomic::Ordering;

        let bdev = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_DIRECT)
            .open(ctrl.get_bdev_path())
            .unwrap();
        let fd = bdev.as_raw_fd();
        let pwrite = |buf: *const u8, len: usize, off: u64| {
            let n = unsafe { libc::pwrite(fd, buf as *const _, len, off as libc::off_t) };
            assert_eq!(
                n as usize,
                len,
                "pwrite: {}",
                std::io::Error::last_os_error()
            );
        };
        let pread = |buf: *mut u8, len: usize, off: u64| {
            let n = unsafe { libc::pread(fd, buf as *mut _, len, off as libc::off_t) };
            assert_eq!(
                n as usize,
                len,
                "pread: {}",
                std::io::Error::last_os_error()
            );
        };
        let fill = |buf: *mut u8, len: usize, seed: u8| {
            for i in 0..len {
                unsafe { *buf.add(i) = seed.wrapping_add((i / 512) as u8) ^ (i as u8) };
            }
        };
        let equal = |a: *const u8, b: *const u8, len: usize| unsafe {
            std::slice::from_raw_parts(a, len) == std::slice::from_raw_parts(b, len)
        };

        let io_len = 256_usize << 10;
        let heap = IoBuf::<u8>::new(io_len);
        let heap_ptr = heap.as_mut_ptr();
        // shmem offsets: one page in, so the encoded offset is non-zero
        let zc_a = (shmem_base + page_size()) as *mut u8;
        let zc_b = (shmem_base + shmem_size - io_len) as *mut u8;

        // write through shmem (zero copy), read back through the heap (copy)
        fill(zc_a, io_len, 0x11);
        pwrite(zc_a, io_len, 1 << 20);
        fill(heap_ptr, io_len, 0);
        pread(heap_ptr, io_len, 1 << 20);
        assert!(equal(zc_a, heap_ptr, io_len));

        // write through the heap (copy), read back into shmem (zero copy)
        fill(heap_ptr, io_len, 0x77);
        pwrite(heap_ptr, io_len, 8 << 20);
        fill(zc_b, io_len, 0);
        pread(zc_b, io_len, 8 << 20);
        assert!(equal(heap_ptr, zc_b, io_len));

        // shmem to shmem, at a 4k granularity the driver has to match
        // bvec by bvec
        for i in 0..8_u64 {
            fill(unsafe { zc_a.add(i as usize * 4096) }, 4096, 0xa0 + i as u8);
            pwrite(
                unsafe { zc_a.add(i as usize * 4096) },
                4096,
                (16 << 20) + i * 4096,
            );
        }
        pread(zc_b, 8 * 4096, 16 << 20);
        assert!(equal(zc_a, zc_b, 8 * 4096));

        assert!(stats.zc.load(Ordering::Relaxed) >= 11);
        assert!(stats.copy.load(Ordering::Relaxed) >= 2);

        // once unregistered, IO from the mapping takes the copy path
        let kept = bufs.unregister(ctrl, index).unwrap();
        let zc_before = stats.zc.load(Ordering::Relaxed);
        let copy_before = stats.copy.load(Ordering::Relaxed);
        pread(zc_a, io_len, 8 << 20);
        assert!(equal(heap_ptr, zc_a, io_len));
        assert_eq!(stats.zc.load(Ordering::Relaxed), zc_before);
        assert!(stats.copy.load(Ordering::Relaxed) > copy_before);
        drop(kept);
    }

    /// The ramdisk test with a memfd registered: both the zero-copy and the
    /// copy path are exercised, then the usual format/mount pass.
    #[test]
    fn test_ublk_ramdisk_shmem_zc() {
        if !shmem_zc_supported() {
            return;
        }
        __test_ublk_ramdisk(UblkFlags::UBLK_DEV_F_ADD_DEV, Some(ShmemKind::Memfd));
    }

    /// Same with a hugetlb-backed memfd, skipped when hugepages cannot be
    /// reserved.
    #[test]
    fn test_ublk_ramdisk_shmem_zc_hugetlb() {
        if !shmem_zc_supported() {
            return;
        }
        __test_ublk_ramdisk(UblkFlags::UBLK_DEV_F_ADD_DEV, Some(ShmemKind::Hugetlb));
    }

    /// make FnMut closure for IO handling
    #[test]
    fn test_fn_mut_io_closure() {
        /// called from queue_handler closure(), which supports Clone(),
        fn null_queue_mut_io(qid: u16, dev: &Arc<UblkDev>) {
            let bufs_rc = Rc::new(dev.alloc_queue_io_bufs());
            let user_copy = (dev.dev_info().flags & libublk::sys::UBLK_F_USER_COPY as u64) != 0;
            let bufs = bufs_rc.clone();

            // modify this vector in io handling closure
            let mut q_vec = Vec::<i32>::new();
            let io_handler = move |q: &UblkQueue, tag: u16, _io: &UblkIOCtx| {
                let iod = q.get_iod(tag);
                let res = (iod.nr_sectors << 9) as i32;

                {
                    q_vec.push(tag as i32);
                    if q_vec.len() >= 64 {
                        q_vec.clear();
                    }
                }

                let buf_desc = if user_copy {
                    BufDesc::Slice(&[]) // Empty slice for user_copy mode
                } else {
                    BufDesc::Slice(bufs_rc[tag as usize].as_slice())
                };
                q.complete_io_cmd_unified(tag, buf_desc, res).unwrap();
            };

            UblkQueue::new(qid, dev)
                .unwrap()
                .submit_fetch_commands_unified(BufDescList::Slices(if user_copy {
                    None
                } else {
                    Some(&bufs)
                }))
                .unwrap()
                .wait_and_handle_io(io_handler);
        }

        __test_ublk_null(UblkFlags::UBLK_DEV_F_ADD_DEV, 1, null_queue_mut_io);
    }

    /// A sync handler may submit an SQE that posts more than one CQE.
    /// Every request here rides a two-shot multishot timeout and is
    /// completed on the terminal CQE, which `UblkIOCtx::has_more()`
    /// identifies, so the device only keeps serving IO if the sync loop
    /// delivers both.
    #[test]
    fn test_ublk_null_sync_multi_cqe_sqe() {
        fn null_queue_multi_cqe(qid: u16, dev: &Arc<UblkDev>) {
            use io_uring::types::{TimeoutFlags, Timespec};

            static TS: Timespec = Timespec::new().nsec(100_000);
            let mut seen_more = vec![false; dev.dev_info().queue_depth as usize];

            let io_handler = move |q: &UblkQueue, tag: u16, io: &UblkIOCtx| {
                if !io.is_tgt_io() {
                    let sqe = opcode::Timeout::new(&TS)
                        .count(2)
                        .flags(TimeoutFlags::MULTISHOT)
                        .build();
                    let data = UblkIOCtx::build_user_data(tag, 0, 0, true);
                    // SAFETY: the timeout SQE references only the static TS
                    unsafe { q.ublk_submit_sqe_sync(sqe, data) }.unwrap();
                    return;
                }

                let seen = &mut seen_more[tag as usize];
                if io.has_more() {
                    assert_eq!(io.result(), -libc::ETIME);
                    *seen = true;
                    return;
                }
                // Before Linux 6.4 there is no IORING_TIMEOUT_MULTISHOT:
                // the timeout fails with one -EINVAL CQE, which leaves
                // nothing to check but must not wedge the request.
                if io.result() != -libc::EINVAL {
                    assert_eq!(io.result(), -libc::ETIME);
                    assert!(*seen, "terminal CQE without an intermediate one");
                }
                *seen = false;
                let bytes = (q.get_iod(tag).nr_sectors << 9) as i32;
                q.complete_io_cmd_unified(tag, BufDesc::Slice(&[]), bytes)
                    .unwrap();
            };

            UblkQueue::new(qid, dev)
                .unwrap()
                .submit_fetch_commands_unified(BufDescList::Slices(None))
                .unwrap()
                .wait_and_handle_io(io_handler);
        }

        __test_ublk_null(UblkFlags::UBLK_DEV_F_ADD_DEV, 1, null_queue_multi_cqe);
    }

    fn get_curr_bin_dir() -> Option<std::path::PathBuf> {
        if let Err(_current_exe) = env::current_exe() {
            None
        } else {
            env::current_exe().ok().map(|mut path| {
                path.pop();
                if path.ends_with("deps") {
                    path.pop();
                }
                path
            })
        }
    }

    fn ublk_state_wait_until(ctrl: &UblkCtrl, state: u16, timeout: u32) {
        let mut count = 0;
        let unit = 100_u32;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(unit as u64));

            ctrl.read_dev_info().unwrap();
            if ctrl.dev_info().state == state {
                std::thread::sleep(std::time::Duration::from_millis(20));
                break;
            }
            count += unit;
            assert!(count < timeout);
        }
    }

    /// Spawn `examples/ramdisk <cmd> ...` and return its (dev_id, queue tid).
    fn ramdisk_spawn(rd_path: &str, args: &[&str]) -> (i32, libc::pid_t) {
        ramdisk_spawn_env(rd_path, args, &[])
    }

    fn ramdisk_spawn_env(
        rd_path: &str,
        args: &[&str],
        envs: &[(&str, &str)],
    ) -> (i32, libc::pid_t) {
        let mut cmd = Command::new(rd_path)
            .args(args)
            .envs(envs.iter().copied())
            .stdout(Stdio::piped())
            .spawn()
            .expect("fail to run ublk ramdisk");
        let stdout = cmd.stdout.take().expect("Failed to capture stdout");
        let _ = cmd.wait().expect("Failed to wait on child");

        let mut id = -1_i32;
        let mut tid = 0;
        let id_regx = regex::Regex::new(r"dev id (\d+)").unwrap();
        let tid_regx = regex::Regex::new(r"queue 0 tid: (\d+)").unwrap();
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(content) => {
                    if let Some(c) = id_regx.captures(content.as_str()) {
                        id = c.get(1).unwrap().as_str().parse().unwrap();
                    }
                    if let Some(c) = tid_regx.captures(content.as_str()) {
                        tid = c.get(1).unwrap().as_str().parse().unwrap();
                    }
                }
                Err(e) => eprintln!("Error reading line: {}", e), // Handle error
            }
        }
        (id, tid)
    }

    /// A disowned control must leave its device behind, and the device must
    /// still be removable afterwards.
    ///
    /// This is what makes the quiesce handoff possible: without it the
    /// outgoing server deletes the device its successor is meant to recover.
    #[test]
    fn test_ublk_ctrl_disown() {
        fn wait_for_path(path: &str, want: bool, timeout_ms: u64) -> bool {
            crate::common::wait_for_path(Path::new(path), want, timeout_ms)
        }

        // Take the id from dev_info rather than parsing it back out of the
        // path: the name is system policy and udev may rename it.
        let (id, cdev) = {
            let ctrl = UblkCtrlBuilder::default()
                .name("disown")
                .nr_queues(1)
                .depth(16)
                .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
                .build()
                .unwrap();
            let id = ctrl.dev_info().dev_id as i32;
            let cdev = ctrl.get_cdev_path();
            assert!(
                wait_for_path(&cdev, true, 2000),
                "char device {} never appeared",
                cdev
            );

            ctrl.disown();
            (id, cdev)
        };

        // The control is gone; UBLK_DEV_F_ADD_DEV would normally have taken
        // the device with it. This test switches that cleanup off, so from
        // here on nothing removes the device for us -- delete it first and
        // assert afterwards, so a later failure cannot strand it.
        let survived = Path::new(&cdev).exists();
        let removed = UblkCtrl::new_simple(id).and_then(|c| c.del_dev());

        assert!(survived, "disowned device was deleted on drop");
        // disown() must not disarm an explicit removal.
        removed.expect("del_dev() failed on a disowned device");
        assert!(
            wait_for_path(&cdev, false, 2000),
            "del_dev() did not remove disowned device {}",
            cdev
        );
    }

    /// `UBLK_U_CMD_UPDATE_SIZE` must resize the live disk in place.
    ///
    /// The driver assigns `data[0]` straight into `params.basic.dev_sectors`
    /// and calls `set_capacity_and_notify()`, so the new capacity has to be
    /// visible in sysfs without the device being recreated.  This also pins
    /// the byte/sector conversion: a unit slip here resizes by 512x.
    #[test]
    fn test_ublk_update_size() {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_UPDATE_SIZE as u64 == 0 {
            println!("skipping: kernel lacks UBLK_F_UPDATE_SIZE");
            return;
        }

        const INIT_SIZE: u64 = 8_u64 << 30;
        const GROWN_SIZE: u64 = 16_u64 << 30;
        const SHRUNK_SIZE: u64 = 2_u64 << 30;

        let ctrl = UblkCtrlBuilder::default()
            .name("null")
            .nr_queues(1)
            .depth(16)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .ctrl_flags(sys::UBLK_F_UPDATE_SIZE as u64)
            .build()
            .unwrap();

        // ENODEV before START_DEV. This is assertable only because the library
        // checks the device state and refuses on its own: kernels before
        // 25966fc09769 ("ublk: fix NULL pointer dereference in
        // ublk_ctrl_set_size()", v7.0-rc4) do not check ub->ub_disk here, so
        // the command must not be allowed to reach them.
        match ctrl.update_size(GROWN_SIZE) {
            Err(UblkError::OtherError(e)) => assert_eq!(e, -libc::ENODEV),
            other => panic!("expected ENODEV before START_DEV, got {:?}", other),
        }

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(INIT_SIZE);
            Ok(())
        };

        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            let bufs_rc = Rc::new(dev.alloc_queue_io_bufs());
            let bufs = bufs_rc.clone();

            let io_handler = move |q: &UblkQueue, tag: u16, _io: &UblkIOCtx| {
                let iod = q.get_iod(tag);
                let bytes = (iod.nr_sectors << 9) as i32;
                q.complete_io_cmd_unified(
                    tag,
                    BufDesc::Slice(bufs[tag as usize].as_slice()),
                    bytes,
                )
                .unwrap();
            };

            let queue = match UblkQueue::new(qid, dev)
                .unwrap()
                .submit_fetch_commands_unified(BufDescList::Slices(Some(&bufs_rc)))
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
            let sysfs = format!("/sys/block/ublkb{}/size", ctrl.dev_info().dev_id);
            let sectors = || -> u64 {
                std::fs::read_to_string(&sysfs)
                    .expect("read capacity")
                    .trim()
                    .parse()
                    .expect("parse capacity")
            };

            assert_eq!(sectors(), INIT_SIZE >> 9, "unexpected initial capacity");

            // Misaligned sizes are refused client-side, against the device's
            // logical block size, so the capacity must be untouched after.
            assert!(matches!(
                ctrl.update_size(INIT_SIZE + 1),
                Err(UblkError::InvalidVal)
            ));
            assert_eq!(sectors(), INIT_SIZE >> 9, "refused resize still applied");

            ctrl.update_size(GROWN_SIZE).expect("grow failed");
            assert_eq!(sectors(), GROWN_SIZE >> 9, "device did not grow");

            ctrl.update_size(SHRUNK_SIZE).expect("shrink failed");
            assert_eq!(sectors(), SHRUNK_SIZE >> 9, "device did not shrink");

            // the driver keeps its own copy of the params in step
            let mut p = sys::ublk_params {
                ..Default::default()
            };
            ctrl.get_params(&mut p).expect("get_params failed");
            assert_eq!(p.basic.dev_sectors, SHRUNK_SIZE >> 9);

            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// Drive the graceful quiesce path end to end.
    ///
    /// [`test_ublk_ramdisk_recovery`] reaches `UBLK_S_DEV_QUIESCED` by killing
    /// the queue thread, i.e. the crash path. This does it the intended way:
    /// `UBLK_U_CMD_QUIESCE_DEV` cancels the server's pending `uring_cmd`s, the
    /// server unwinds on `UBLK_IO_RES_ABORT` and exits, and the device settles
    /// in `UBLK_S_DEV_QUIESCED` ready for `START_USER_RECOVERY`.
    #[test]
    fn test_ublk_ramdisk_quiesce() {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_QUIESCE as u64 == 0 {
            println!("skipping: kernel lacks UBLK_F_QUIESCE");
            return;
        }

        let tgt_dir = get_curr_bin_dir().unwrap();
        let rd_path = tgt_dir.display().to_string() + "/examples/ramdisk";
        let (id, tid) = ramdisk_spawn(&rd_path, &["add", "-1", "32"]);
        assert!(tid != 0 && id >= 0);

        let ctrl = UblkCtrl::new_simple(id).unwrap();
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_LIVE as u16, 2000);
        assert!(Path::new(&ctrl.get_bdev_path()).exists());

        // Graceful quiesce, in place of the recovery test's SIGKILL.
        // On EBUSY the driver leaves the device canceling, so say so here
        // rather than letting the next wait fail with no explanation.
        ctrl.quiesce_dev(3000)
            .expect("quiesce failed; device is left canceling, not quiesced");
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_QUIESCED as u16, 6000);

        // A quiesced device is still recoverable, and the bdev never went away.
        assert!(Path::new(&ctrl.get_bdev_path()).exists());
        let (rid, rtid) = ramdisk_spawn(&rd_path, &["recover", &id.to_string()]);
        assert!(rtid != 0 && rid == id);
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_LIVE as u16, 20000);

        ctrl.del_dev().unwrap();
    }

    /// O_DIRECT read of the first 4k of `path`.
    fn bdev_read_4k(path: &str) -> std::io::Result<usize> {
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECT)
            .open(path)?;
        let mut buf = IoBuf::<u8>::new(4096);
        f.read(buf.as_mut_slice())
    }

    /// Recovery of a `UBLK_F_USER_RECOVERY_FAIL_IO` device: the server dies,
    /// the device goes to `UBLK_S_DEV_FAIL_IO` and fails IO, then a new
    /// server recovers it back to LIVE.
    #[test]
    fn test_ublk_ramdisk_recovery_fail_io() {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_USER_RECOVERY_FAIL_IO as u64
            == 0
        {
            println!("skipping: kernel lacks UBLK_F_USER_RECOVERY_FAIL_IO");
            return;
        }
        let tgt_dir = get_curr_bin_dir().unwrap();
        let rd_path = tgt_dir.display().to_string() + "/examples/ramdisk";
        let (id, tid) =
            ramdisk_spawn_env(&rd_path, &["add", "-1", "32"], &[("RAMDISK_FAIL_IO", "1")]);
        assert!(tid != 0 && id >= 0);

        let ctrl = UblkCtrl::new_simple(id).unwrap();
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_LIVE as u16, 2000);
        assert!(ctrl.dev_info().flags & sys::UBLK_F_USER_RECOVERY_FAIL_IO as u64 != 0);
        let dev_path = ctrl.get_bdev_path();
        assert!(bdev_read_4k(&dev_path).is_ok());

        unsafe {
            libc::kill(tid, libc::SIGKILL);
        }
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_FAIL_IO as u16, 6000);

        // The disk stays, but IO fails right away instead of queueing.
        assert!(Path::new(&dev_path).exists());
        let fail_io_err = bdev_read_4k(&dev_path).err();

        let out = Command::new(&rd_path)
            .args(["recover", id.to_string().as_str()])
            .output()
            .expect("fail to recover ramdisk");
        ctrl.read_dev_info().unwrap();
        let state = ctrl.dev_info().state;
        let io_ok = bdev_read_4k(&dev_path).is_ok();
        ctrl.del_dev().unwrap();

        assert!(fail_io_err.is_some(), "IO must fail in FAIL_IO");
        assert!(
            out.status.success(),
            "ramdisk recover failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(state, sys::UBLK_S_DEV_LIVE as u16, "not recovered to LIVE");
        assert!(io_ok);
    }

    /// Same as [`test_ublk_ramdisk_recovery_fail_io`], but the new server is
    /// in this process and recovers through the sync `run_target()` path.
    ///
    /// The dying server is still `examples/ramdisk`: `run_target()` sends
    /// STOP_DEV once its queues are gone, so it cannot hand a device off.
    #[test]
    fn test_ublk_sync_recovery_fail_io() {
        if UblkCtrl::get_features().unwrap_or_default() & sys::UBLK_F_USER_RECOVERY_FAIL_IO as u64
            == 0
        {
            println!("skipping: kernel lacks UBLK_F_USER_RECOVERY_FAIL_IO");
            return;
        }
        let tgt_dir = get_curr_bin_dir().unwrap();
        let rd_path = tgt_dir.display().to_string() + "/examples/ramdisk";
        let (id, tid) =
            ramdisk_spawn_env(&rd_path, &["add", "-1", "32"], &[("RAMDISK_FAIL_IO", "1")]);
        assert!(tid != 0 && id >= 0);

        let ctrl = UblkCtrl::new_simple(id).unwrap();
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_LIVE as u16, 2000);
        unsafe {
            libc::kill(tid, libc::SIGKILL);
        }
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_FAIL_IO as u16, 6000);

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(32 << 20);
            Ok(())
        };
        let state = Arc::new(Mutex::new((0_u16, false)));
        let state_c = state.clone();
        let res = UblkCtrlBuilder::default()
            .name("async_ramdisk")
            .id(id)
            .nr_queues(1)
            .depth(128)
            .dev_flags(UblkFlags::UBLK_DEV_F_RECOVER_DEV)
            .build()
            .and_then(|rctrl| {
                rctrl.start_user_recover()?;
                rctrl.run_target(tgt_init, null_handle_queue, move |c: &UblkCtrl| {
                    c.read_dev_info().unwrap();
                    let io_ok = bdev_read_4k(&c.get_bdev_path()).is_ok();
                    *state_c.lock().unwrap() = (c.dev_info().state, io_ok);
                    c.kill_dev().unwrap();
                })
            });
        // A failed run_target() returns without joining its queue threads,
        // which keep /dev/ublkcN open, and DEL_DEV would wait for them.
        if res.is_ok() {
            ctrl.del_dev().unwrap();
        } else {
            ctrl.del_dev_async().unwrap();
        }

        res.expect("sync recovery of a FAIL_IO device failed");
        let (st, io_ok) = *state.lock().unwrap();
        assert_eq!(st, sys::UBLK_S_DEV_LIVE as u16);
        assert!(io_ok);
    }

    /// run examples/ramdisk recovery test
    #[test]
    fn test_ublk_ramdisk_recovery() {
        let tgt_dir = get_curr_bin_dir().unwrap();
        //println!("top dir: path {:?} {:?}", &tgt_dir, &file);
        let rd_path = tgt_dir.display().to_string() + "/examples/ramdisk";
        let (id, tid) = ramdisk_spawn(&rd_path, &["add", "-1", "32"]);
        assert!(tid != 0 && id >= 0);

        let ctrl = UblkCtrl::new_simple(id).unwrap();
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_LIVE as u16, 2000);

        //ublk block device should be observed now
        let dev_path = ctrl.get_bdev_path();
        assert!(Path::new(&dev_path).exists());

        //simulate one panic by sending KILL to queue pthread
        unsafe {
            libc::kill(tid, libc::SIGKILL);
        }

        //wait device becomes quiesced
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_QUIESCED as u16, 6000);

        //recover device
        let mut cmd = Command::new(&rd_path)
            .args(["recover", id.to_string().as_str()])
            .stdout(Stdio::piped())
            .spawn()
            .expect("fail to recover ramdisk");
        cmd.wait().expect("Failed to wait on child");
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_LIVE as u16, 20000);
        ctrl.del_dev().unwrap();
    }

    /// Recover while the old server still holds `/dev/ublkcN`:
    /// START_USER_RECOVERY fails with -EBUSY until the SIGKILL below, and
    /// `start_user_recover` must wake on the char device's last close.
    /// `envs` picks sync or async recovery. Checks correctness, not
    /// latency.
    fn __test_ublk_ramdisk_recover_busy(envs: &[(&str, &str)]) {
        /// On a failed assertion: kill the old server and the recover
        /// launcher, then stop and remove the device (async, so a stuck
        /// server cannot hang the test).
        struct Cleanup {
            armed: bool,
            id: i32,
            tid: libc::pid_t,
            recover: Option<std::process::Child>,
        }
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                if self.tid > 0 {
                    unsafe {
                        libc::kill(self.tid, libc::SIGKILL);
                    }
                }
                if let Some(mut r) = self.recover.take() {
                    let _ = r.kill();
                    let _ = r.wait();
                }
                if let Ok(ctrl) = UblkCtrl::new_simple(self.id) {
                    let _ = ctrl.kill_dev();
                    let _ = ctrl.del_dev_async();
                }
            }
        }

        let tgt_dir = get_curr_bin_dir().unwrap();
        let rd_path = tgt_dir.display().to_string() + "/examples/ramdisk";
        let (id, tid) = ramdisk_spawn(&rd_path, &["add", "-1", "32"]);
        assert!(tid != 0 && id >= 0);
        let mut cleanup = Cleanup {
            armed: true,
            id,
            tid,
            recover: None,
        };

        let ctrl = UblkCtrl::new_simple(id).unwrap();
        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_LIVE as u16, 2000);

        let recover = cleanup.recover.insert(
            Command::new(&rd_path)
                .args(["recover", id.to_string().as_str()])
                .envs(envs.iter().copied())
                .stdout(Stdio::null())
                .spawn()
                .expect("fail to run ramdisk recover"),
        );

        // Deliberate: give the recover time to reach its -EBUSY wait.
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            recover.try_wait().unwrap().is_none(),
            "recover finished while the old server held the device"
        );

        let killed = std::time::Instant::now();
        unsafe {
            libc::kill(tid, libc::SIGKILL);
        }
        // Its pid may be reused now: keep the guard off it.
        cleanup.tid = 0;
        let status = recover.wait().expect("Failed to wait on ramdisk recover");
        assert!(status.success(), "ramdisk recover failed: {}", status);
        println!(
            "dev {}: recover {:?} returned {:?} after the old server was killed",
            id,
            envs,
            killed.elapsed()
        );

        ublk_state_wait_until(&ctrl, sys::UBLK_S_DEV_LIVE as u16, 20000);
        cleanup.armed = false;
        ctrl.del_dev().unwrap();
    }

    #[test]
    fn test_ublk_ramdisk_recover_busy() {
        __test_ublk_ramdisk_recover_busy(&[]);
    }

    /// As above, through `UblkCtrlAsync::start_user_recover`.
    #[test]
    fn test_ublk_ramdisk_recover_busy_async() {
        __test_ublk_ramdisk_recover_busy(&[("RAMDISK_ASYNC_RECOVER", "1")]);
    }

    /// Test UBLK_DEV_F_SINGLE_CPU_AFFINITY integration
    #[test]
    fn test_ublk_single_cpu_affinity() {
        fn verify_single_cpu_affinity(ctrl: &UblkCtrl, dev_flags: UblkFlags) {
            // Verify the device was created with the expected flags
            let tgt_flags = ctrl.get_target_flags_from_json().unwrap();
            assert!(UblkFlags::from_bits(tgt_flags).unwrap() == dev_flags);

            // Read the JSON file to check queue affinities
            let run_path = ctrl.run_path();
            let json_path = Path::new(&run_path);
            assert!(json_path.exists(), "JSON file should exist");

            let json_content =
                std::fs::read_to_string(json_path).expect("Should be able to read JSON file");
            let json: serde_json::Value =
                serde_json::from_str(&json_content).expect("Should be able to parse JSON");

            // Check that queues section exists
            let queues = json.get("queues").expect("JSON should have queues section");

            // Verify each queue has exactly one CPU in its affinity
            for qid in 0..2u16 {
                let queue_info = queues
                    .get(qid.to_string())
                    .unwrap_or_else(|| panic!("Queue {} should exist in JSON", qid));

                let affinity = queue_info
                    .get("affinity")
                    .unwrap_or_else(|| panic!("Queue {} should have affinity field", qid));

                let affinity_array = affinity
                    .as_array()
                    .unwrap_or_else(|| panic!("Queue {} affinity should be an array", qid));

                assert_eq!(
                    affinity_array.len(), 1,
                    "Queue {} should have exactly 1 CPU in affinity when UBLK_DEV_F_SINGLE_CPU_AFFINITY is set, got {}",
                    qid, affinity_array.len()
                );

                let cpu_id = affinity_array[0].as_u64().unwrap_or_else(|| {
                    panic!("Queue {} affinity should contain valid CPU ID", qid)
                });

                println!("Queue {} is bound to CPU {}", qid, cpu_id);
            }

            println!(
                "✓ Single CPU affinity verification passed - each queue bound to exactly one CPU"
            );
        }

        fn single_cpu_null_handle_queue(qid: u16, dev: &Arc<UblkDev>) {
            let bufs_rc = Rc::new(dev.alloc_queue_io_bufs());
            let user_copy = (dev.dev_info().flags & libublk::sys::UBLK_F_USER_COPY as u64) != 0;
            let bufs = bufs_rc.clone();

            let io_handler = move |q: &UblkQueue, tag: u16, _io: &UblkIOCtx| {
                let iod = q.get_iod(tag);
                let bytes = (iod.nr_sectors << 9) as i32;

                let buf_desc = if user_copy {
                    BufDesc::Slice(&[]) // Empty slice for user_copy mode
                } else {
                    BufDesc::Slice(bufs[tag as usize].as_slice())
                };
                q.complete_io_cmd_unified(tag, buf_desc, bytes).unwrap();
            };

            let queue = match UblkQueue::new(qid, dev)
                .unwrap()
                .submit_fetch_commands_unified(BufDescList::Slices(if user_copy {
                    None
                } else {
                    Some(&bufs_rc)
                })) {
                Ok(q) => q,
                Err(e) => {
                    log::error!("submit_fetch_commands_unified failed: {}", e);
                    return;
                }
            };

            queue.wait_and_handle_io(io_handler);
        }

        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_SINGLE_CPU_AFFINITY;

        let ctrl = UblkCtrlBuilder::default()
            .name("single_cpu_null")
            .nr_queues(2)
            .dev_flags(dev_flags)
            .ctrl_flags(libublk::sys::UBLK_F_USER_COPY.into())
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };

        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            single_cpu_null_handle_queue(qid, dev);
        };

        ctrl.run_target(tgt_init, q_fn, move |ctrl: &UblkCtrl| {
            // Run basic sanity tests
            run_ublk_disk_sanity_test(ctrl, dev_flags);

            // Verify single CPU affinity behavior
            verify_single_cpu_affinity(ctrl, dev_flags);

            // Test that the device works normally
            read_ublk_disk(ctrl, true);

            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// Common helper function for testing non-async auto buffer registration APIs
    fn __test_ublk_null_sync_auto_buf_reg(test_name: &str, use_fallback: bool) {
        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV;
        let depth = 64_u16;
        let ctrl = UblkCtrlBuilder::default()
            .name(test_name)
            .nr_queues(1)
            .depth(depth)
            .id(-1)
            .dev_flags(dev_flags)
            .ctrl_flags((sys::UBLK_F_AUTO_BUF_REG | sys::UBLK_F_SUPPORT_ZERO_COPY) as u64)
            .build()
            .unwrap();

        let tgt_init = |dev: &mut UblkDev| {
            dev.set_default_params(250_u64 << 30);
            Ok(())
        };

        let q_fn = move |qid: u16, dev: &Arc<UblkDev>| {
            // Create auto buffer registration data for each tag
            let mut buf_reg_data_list = Vec::with_capacity(depth as usize);
            let flags = if use_fallback {
                sys::UBLK_AUTO_BUF_REG_FALLBACK as u8
            } else {
                0
            };

            for tag in 0..depth {
                buf_reg_data_list.push(sys::ublk_auto_buf_reg {
                    index: tag,
                    flags,
                    ..Default::default()
                });
            }

            let io_handler = move |q: &UblkQueue, tag: u16, _io: &UblkIOCtx| {
                let iod = q.get_iod(tag);
                let bytes = (iod.nr_sectors << 9) as i32;

                // Create auto buffer registration data for completion
                let auto_buf_reg = sys::ublk_auto_buf_reg {
                    index: tag,
                    flags,
                    ..Default::default()
                };

                // Use the unified complete_io_cmd_unified API with auto buffer registration
                q.complete_io_cmd_unified(tag, BufDesc::AutoReg(auto_buf_reg), bytes)
                    .unwrap();
            };

            let queue = match UblkQueue::new(qid, dev)
                .unwrap()
                .submit_fetch_commands_unified(BufDescList::AutoRegs(&buf_reg_data_list))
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
            run_ublk_disk_sanity_test(ctrl, dev_flags);
            read_ublk_disk(ctrl, true);
            ctrl.kill_dev().unwrap();
        })
        .unwrap();
    }

    /// Test the new non-async auto buffer registration APIs
    #[test]
    fn test_ublk_null_sync_auto_buf_reg() {
        __test_ublk_null_sync_auto_buf_reg("null_sync_auto_buf", false);
    }

    /// Test the new non-async auto buffer registration APIs with fallback
    #[test]
    fn test_ublk_null_sync_auto_buf_reg_fallback() {
        __test_ublk_null_sync_auto_buf_reg("null_sync_auto_buf_fallback", true);
    }

    /// Test mlock IO buffer feature
    #[test]
    fn test_ublk_null_mlock_io_buffer() {
        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER;
        __test_ublk_ramdisk(dev_flags, None);
    }

    /// Test mlock IO buffer feature incompatibility with other features
    #[test]
    fn test_ublk_mlock_incompatibility() {
        // Test incompatibility with UBLK_F_USER_COPY
        let dev_flags = UblkFlags::UBLK_DEV_F_ADD_DEV | UblkFlags::UBLK_DEV_F_MLOCK_IO_BUFFER;
        let result = UblkCtrlBuilder::default()
            .name("mlock_incompatible")
            .nr_queues(1)
            .dev_flags(dev_flags)
            .ctrl_flags(sys::UBLK_F_USER_COPY as u64)
            .build();
        assert!(
            result.is_err(),
            "Should fail when mlock is combined with UBLK_F_USER_COPY"
        );

        // Test incompatibility with UBLK_F_AUTO_BUF_REG
        let result = UblkCtrlBuilder::default()
            .name("mlock_incompatible")
            .nr_queues(1)
            .dev_flags(dev_flags)
            .ctrl_flags(sys::UBLK_F_AUTO_BUF_REG as u64)
            .build();
        assert!(
            result.is_err(),
            "Should fail when mlock is combined with UBLK_F_AUTO_BUF_REG"
        );

        // Test incompatibility with UBLK_F_SUPPORT_ZERO_COPY
        let result = UblkCtrlBuilder::default()
            .name("mlock_incompatible")
            .nr_queues(1)
            .dev_flags(dev_flags)
            .ctrl_flags(sys::UBLK_F_SUPPORT_ZERO_COPY as u64)
            .build();
        assert!(
            result.is_err(),
            "Should fail when mlock is combined with UBLK_F_SUPPORT_ZERO_COPY"
        );
    }

    /// Test IoBuf mlock functionality directly
    #[test]
    fn test_iobuf_mlock() {
        // Test regular IoBuf doesn't have mlock
        let buf_regular = IoBuf::<u8>::new(4096);
        assert!(
            !buf_regular.is_mlocked(),
            "Regular IoBuf should not be mlocked"
        );

        // Test IoBuf with mlock
        let buf_mlock = IoBuf::<u8>::new(4096);
        let mlock_success = buf_mlock.mlock();
        // Note: mlock may fail due to permissions, but the method should still work
        // In CI or without CAP_IPC_LOCK, this might return false
        println!(
            "Buffer mlock success: {}, status: {}",
            mlock_success,
            buf_mlock.is_mlocked()
        );
    }
}
