# libublk framework guide

This guide explains how `libublk` works and how to build a block device
with it. You need to know some Rust and some Linux. You do not need to
know the ublk driver.

This guide is for target authors. If you work on libublk itself, read
the [developer guide](developer.md) next.

## Contents

- [1. What is ublk?](#1-what-is-ublk)
- [2. Words you need](#2-words-you-need)
- [3. What you write, and what libublk does](#3-what-you-write-and-what-libublk-does)
- [4. Your first device: a null target](#4-your-first-device-a-null-target)
  - [4.1 Try the real example](#41-try-the-real-example)
- [5. Device lifecycle](#5-device-lifecycle)
- [6. How one request flows](#6-how-one-request-flows)
- [7. Reading a request](#7-reading-a-request)
- [8. Buffers: where the data is](#8-buffers-where-the-data-is)
- [9. Real backend I/O with `ops`](#9-real-backend-io-with-ops)
- [10. Async or sync?](#10-async-or-sync)
- [11. Threads and CPUs](#11-threads-and-cpus)
- [12. Errors and stopping](#12-errors-and-stopping)
- [13. Control and I/O on one thread](#13-control-and-io-on-one-thread)
- [14. Where to read next](#14-where-to-read-next)

---

## 1. What is ublk?

`ublk` is a Linux kernel driver (Linux 6.0+, `CONFIG_BLK_DEV_UBLK`). It
creates a normal block device, `/dev/ublkbN`. But the logic of the device
runs in **your** program, not in the kernel.

When someone reads or writes `/dev/ublkbN`, the kernel sends the request
to your program. Your program does the work and sends back a result.

`libublk` is a Rust library for writing that program.

```mermaid
flowchart LR
    U["fio, dd, a filesystem"] -->|"read / write"| B["/dev/ublkbN<br/>block device"]
    B --> K["ublk driver<br/>(kernel)"]
    K <-->|"requests and results<br/>(io_uring)"| P["your program<br/>built on libublk"]
    P --> S["your storage:<br/>file, memory, network..."]
```

Your program talks to the kernel through two files. libublk opens and
drives both for you.

| File | Used for |
|---|---|
| `/dev/ublk-control` | Device commands: add, set parameters, start, stop, delete |
| `/dev/ublkcN` | One per device. Carries the requests and the results |
| `/dev/ublkbN` | The block device that other programs use |

All commands go through `io_uring` (`IORING_OP_URING_CMD`). libublk never
calls `ioctl()` on these files.

---

## 2. Words you need

| Word | Meaning |
|---|---|
| **Target** | Your device logic: what a read or a write means for your storage |
| **Queue** | A stream of requests. Each queue is served by its own thread |
| **Depth** | How many requests one queue can have in flight at the same time |
| **Tag** | A slot number in a queue, from `0` to `depth - 1`. Each in-flight request owns one tag |
| **IO descriptor** (`iod`) | A small struct the kernel fills for each request: operation, offset, length |
| **FETCH** | "This tag is ready. Send me a request." |
| **COMMIT_AND_FETCH** | "Here is the result. Send me the next request on this tag." |

The most important idea: **a tag is reused forever.** A tag gets a
request, you answer it, and the same tag waits for the next request.

---

## 3. What you write, and what libublk does

| You write | libublk does |
|---|---|
| Device settings: name, number of queues, depth | Creates, starts, stops and deletes the device |
| A setup function that sets the device size | Opens `/dev/ublkcN` and maps the IO descriptors |
| An IO function that handles one request | Starts one thread per queue and pins it to the right CPUs |
| Optional: your own backend I/O | Sends FETCH and COMMIT_AND_FETCH for you |
| | Sets up buffers and zero-copy modes |
| | Wakes the right code when a request arrives |

The main types you will use:

| Type | File | What it is |
|---|---|---|
| `UblkCtrlBuilder` | `src/ctrl.rs` | Settings for a new device. `build()` creates it |
| `UblkCtrl` | `src/ctrl.rs` | The device handle: start, stop, delete, dump |
| `UblkDev` | `src/io.rs` | The device data side, shared by all queue threads |
| `UblkQueue` | `src/io.rs` | One queue on one thread. Sends FETCH and COMMIT, reads IO descriptors |
| `BufDesc` | `src/io.rs` | Says where the data of a request is (see section 8) |
| `IoBuf` | `src/helpers.rs` | A 4096-byte-aligned buffer. In copy mode each tag needs its own buffer, and `IoBuf` is the usual choice. The kernel copies request data into and out of it |
| `UblkRuntime` | `src/runtime.rs` | Runs your async IO tasks on each queue thread |
| `ops` | `src/ops.rs` | Async file, socket and timer operations for your backend |
| `UblkError` | `src/lib.rs` | The error type of every public function |

---

## 4. Your first device: a null target

A null device reads zeros and throws writes away. It is the smallest
useful target. This is a complete program. It also needs the `ctrlc`
crate.

```rust
use libublk::helpers::IoBuf;
use libublk::io::{UblkDev, UblkQueue};
use libublk::{ctrl::UblkCtrlBuilder, BufDesc, UblkError, UblkFlags, UblkRuntime};
use std::sync::Arc;

// (1) IO task: serves every request that uses this tag.
async fn io_task(q: &UblkQueue, tag: u16) -> Result<(), UblkError> {
    // One buffer per tag. The kernel copies request data in and out of it.
    let buf = IoBuf::<u8>::new(q.dev().dev_info().max_io_buf_bytes as usize);
    let desc = BufDesc::Slice(buf.as_slice());

    // FETCH: tell the kernel this tag is ready.
    q.submit_io_prep_cmd(tag, desc.clone()).await?;

    loop {
        // A request has arrived. Read its IO descriptor.
        let iod = q.get_iod(tag);
        // A null device does nothing and reports all bytes as done.
        let res = (iod.nr_sectors << 9) as i32;

        // COMMIT_AND_FETCH: send the result, wait for the next request.
        q.submit_io_commit_cmd(tag, desc.clone(), res).await?;
    }
}

// (2) Queue function: libublk calls it on a new thread, once per queue.
fn queue_fn(qid: u16, dev: &Arc<UblkDev>) {
    UblkRuntime::run_io_tasks(dev, qid, |q, tag| async move { io_task(&q, tag).await })
        .unwrap();
}

fn main() {
    // (3) Create the device.
    let ctrl = Arc::new(
        UblkCtrlBuilder::default()
            .name("my_null")
            .nr_queues(2)
            .dev_flags(UblkFlags::UBLK_DEV_F_ADD_DEV)
            .build()
            .unwrap(),
    );

    // Ctrl+C stops the device. The handler keeps only a weak reference,
    // so `ctrl` is dropped when main ends, and the drop deletes the device.
    let weak = Arc::downgrade(&ctrl);
    ctrlc::set_handler(move || {
        if let Some(c) = weak.upgrade() {
            let _ = c.kill_dev();
        }
    })
    .unwrap();

    // (4) Run the device until it stops.
    ctrl.run_target(
        |dev| {
            dev.set_default_params(250_u64 << 30); // size: 250 GiB
            Ok(())
        },
        |qid, dev| queue_fn(qid, dev),
        |ctrl| ctrl.dump(), // runs once the device is live
    )
    .unwrap();
}
```

The four parts:

| Part | Runs | Job |
|---|---|---|
| `io_task` | Once per tag, as an async task | Wait for a request, handle it, answer it, repeat |
| `queue_fn` | Once per queue, on its own thread | Start one `io_task` for each tag of the queue |
| `UblkCtrlBuilder::build()` | Once, in `main` | Create the device in the kernel |
| `run_target(setup, queue_fn, on_live)` | Once, in `main` | Set up, start, serve, and return when the device stops |

### 4.1 Try the real example

[`examples/null.rs`](../examples/null.rs) is the same target with more
options. Creating a device needs root.

```bash
cargo build --example null
sudo target/debug/examples/null add -n 0 -a   # -a: async IO tasks
sudo dd if=/dev/ublkb0 of=/dev/null bs=1M count=100
sudo target/debug/examples/null list -n 0
sudo target/debug/examples/null del -n 0
```

`add` keeps running in the background until you delete the device. Use
`--foreground` to keep it in the terminal.

---

## 5. Device lifecycle

`build()` adds the device. `run_target()` does everything else.

```mermaid
sequenceDiagram
    participant M as main thread
    participant T as queue threads
    participant K as kernel

    M->>K: build(): ADD_DEV
    Note over K: /dev/ublkcN appears
    M->>M: run_target: your setup function sets the size
    M->>T: start one thread per queue
    T->>T: create UblkQueue, start one task per tag
    T->>K: each task: register buffer, send FETCH
    M->>K: SET_PARAMS
    M->>M: wait until every buffer is registered
    M->>K: START_DEV
    Note over K: /dev/ublkbN appears
    M->>M: your on_live function runs
    Note over T,K: requests are served (section 6)
    M->>K: kill_dev(): STOP_DEV
    K-->>T: every waiting FETCH ends
    T->>T: tasks return, threads exit
    M->>M: run_target returns
    M->>K: drop(ctrl): DEL_DEV
```

How to stop or remove a device:

| Call | Sends | Use it when |
|---|---|---|
| `kill_dev()` | `STOP_DEV` | You want to stop the device. Safe from anywhere, even a signal handler |
| `stop_dev()` | `STOP_DEV` | Same, and also removes the state file. `run_target` calls it at the end |
| `del_dev()` | `DEL_DEV` | You want to delete a device. Do not call it while your own program serves the device: it can hang |
| drop `UblkCtrl` | `DEL_DEV` | Automatic, if this handle created the device (`UBLK_DEV_F_ADD_DEV`) |

libublk writes the device state to `/run/ublksrvd/<id>.json`. The `list`
command and device recovery read it.

---

## 6. How one request flows

```mermaid
sequenceDiagram
    participant A as fio / filesystem
    participant K as ublk driver
    participant T as your io_task (tag 5)

    T->>K: FETCH (tag 5), then wait
    A->>K: write 4 KiB at offset 1 MiB
    K->>K: pick tag 5, fill iod[5]
    K->>K: copy the data into tag 5's buffer
    K-->>T: FETCH completes, task wakes up
    T->>T: get_iod(5): WRITE, 4 KiB, offset 1 MiB
    T->>T: store the data in your backend
    T->>K: COMMIT_AND_FETCH (tag 5, result = 4096)
    K-->>A: write done
    Note over T,K: tag 5 now waits for its next request
```

A read is the same, but the direction of the data is reversed. Your
task fills the buffer. The kernel copies it out when you commit.

Some things to know:

- **One task per tag.** `run_io_tasks` starts one async task for each
  tag. The task *is* the handler. There is no callback table.
- **No request object.** The tag is the request. Read the details with
  `q.get_iod(tag)`.
- **The result is a number.** Return the bytes done, or a negative errno
  such as `-libc::EIO`. libublk passes it to the kernel unchanged.
- **The commit is sent later.** The commit goes to the kernel with the
  next `io_uring_enter`, which also waits for new requests. This keeps
  the number of system calls low.

---

## 7. Reading a request

```rust
let iod = q.get_iod(tag);
let op     = iod.op_flags & 0xff;           // what to do
let offset = iod.start_sector << 9;         // byte offset on the device
let bytes  = iod.nr_sectors << 9;           // byte length
let fua    = (iod.op_flags & libublk::sys::UBLK_IO_F_FUA) != 0;  // a flag
```

A sector is always 512 bytes here, so `<< 9` turns sectors into bytes.

Test a flag such as `UBLK_IO_F_FUA` on `op_flags` itself, as above. The
flag constants already have the right bit position, so do not shift
`op_flags` first.

| `op` | Value | What your target should do | Data? |
|---|---|---|---|
| `UBLK_IO_OP_READ` | 0 | Put `bytes` bytes from `offset` into the buffer | Yes, out |
| `UBLK_IO_OP_WRITE` | 1 | Store the buffer at `offset` | Yes, in |
| `UBLK_IO_OP_FLUSH` | 2 | Make earlier writes durable | No |
| `UBLK_IO_OP_DISCARD` | 3 | The range is no longer needed | No |
| `UBLK_IO_OP_WRITE_ZEROES` | 5 | Make the range read as zeros | No |

The constants live in `libublk::sys`. For an operation you do not
support, commit `-libc::EINVAL`.

---

## 8. Buffers: where the data is

`BufDesc` tells libublk where the data of a request is. Start with copy
mode. Change only if you need the speed.

| Mode | Turn it on with | `BufDesc` you pass | How the data moves | Good for |
|---|---|---|---|---|
| **Copy** (default) | nothing | `Slice(buf.as_slice())` | The kernel copies between the request and your buffer | First targets, any backend |
| **User copy** | `UBLK_F_USER_COPY` | `Slice(&[])` | You read and write the data through `/dev/ublkcN`, at `UblkIOCtx::ublk_user_copy_pos(q_id, tag, offset)` | Special cases |
| **Zero copy** (auto buffer registration) | `UBLK_F_AUTO_BUF_REG` | `AutoReg(...)` | No copy. The request pages become io_uring fixed buffer `q.buf_index(tag)`. Use `ops::read_at_fixed` / `write_at_fixed` | Fast file or network backends |
| **Shared-memory zero copy** | `UBLK_F_SHMEM_ZC` | unchanged | No copy. The data is already in a memory region you shared with the driver | Clients that share memory with your target |

Notes:

- Kernel flags such as `UBLK_F_USER_COPY` go into
  `UblkCtrlBuilder::ctrl_flags()`.
- Shared-memory zero copy is **per request**, not a mode. Check
  `UBLK_IO_F_SHMEM_ZC` in the flags first. If it is set, use
  `ShmemBufs::resolve(iod)` to find the data, and skip your normal buffer
  code. See `src/shmem.rs`.
- In copy mode the buffer must live as long as the tag is in use. A
  buffer created inside the task, like in section 4, does this.

---

## 9. Real backend I/O with `ops`

A real target reads and writes some storage. Do this with the `ops`
module. Its operations run on the same `io_uring` as the ublk commands,
so one thread serves requests and backend I/O together.

```rust
use libublk::ops::{self, TgtFd};

// In setup: register the backing file. The queue's file 0 is
// /dev/ublkcN, so the first file you add is file 1.
dev.tgt.add_fd(file.as_raw_fd())?;

// In the IO task: read from the backing file into the tag's buffer.
// SAFETY: the buffer outlives the operation.
let res = unsafe { ops::read_at_raw(q.fixed_fd(1), buf_ptr, bytes, offset)? }.await;
```

This is a simplified piece of
[`examples/loop.rs`](../examples/loop.rs), which serves a file as a block
device.

Common operations:

| Operation | Does | Notes |
|---|---|---|
| `read_at`, `write_at` | Read or write a file | Safe. You pass a `Box<[u8]>` and get it back |
| `read_at_raw`, `write_at_raw` | Same, with a raw pointer | `unsafe`. Use it with the tag's buffer |
| `read_at_fixed`, `write_at_fixed` | Same, with a fixed buffer | `unsafe`. Use it in zero-copy mode |
| `fsync`, `sync_file_range` | Flush data to disk | Good for `UBLK_IO_OP_FLUSH` |
| `fallocate` | Allocate or punch holes | Good for DISCARD and WRITE_ZEROES |
| `recv`, `send`, `accept` | Socket I/O | For network backends |
| `sleep`, `timeout_multi` | Timers | |
| `poll_add`, `poll_multi` | Wait until an fd is ready | |

`TgtFd::Fixed(n)` uses a registered file. `TgtFd::Raw(fd)` uses a plain
file descriptor.

Ask the queue for the index, do not write the number yourself:

| You need | Write | Not |
|---|---|---|
| Your first backing file | `q.fixed_fd(1)` | `TgtFd::Fixed(1)` |
| The zero-copy buffer of a tag | `q.buf_index(tag)` | `tag` |

Today both give back the plain value. A later release is expected to let
one thread serve queues of several devices, and their files and buffers
will then not start at index 0. A task written this way needs no change.

---

## 10. Async or sync?

libublk supports two styles. **Use async.** All new code and the README
use it.

| | Async (recommended) | Sync |
|---|---|---|
| Per tag | One `async` task | One shared closure for all tags |
| Start | `submit_io_prep_cmd(tag, ..).await` | `submit_fetch_commands_unified(BufDescList)` once |
| Handle | The code after `.await` | Closure `(q, tag, &UblkIOCtx)` |
| Answer | `submit_io_commit_cmd(tag, .., res).await` | `complete_io_cmd_unified(tag, .., res)` |
| Backend I/O | `ops::*` futures | `ublk_submit_sqe_sync` (`unsafe`). The result comes back to the closure |
| Run with | `UblkRuntime::run_io_tasks` | `queue.wait_and_handle_io(closure)` |
| Examples | `null -a`, `loop -a`, `ramdisk`, `batch` | `null` and `loop` without `-a` |

`UblkRuntime` is a small Tokio `LocalRuntime` (a current-thread
runtime that runs `!Send` tasks without a `LocalSet`). It comes with the
`tokio` feature, which is on by default. To use another executor, turn
the feature off and implement the `UblkExecutor` trait
(`src/executor.rs`).

---

## 11. Threads and CPUs

By default each queue has one thread. libublk pins it to the CPUs of
that queue. This matters: the kernel sends a request to the queue of the
CPU that submitted it.

| Setting | Effect |
|---|---|
| `nr_queues(n)` | `n` queues, so `n` threads |
| `depth(d)` | `d` tags per queue |
| `dev_flags(UBLK_DEV_F_SINGLE_CPU_AFFINITY)` | Pin each thread to one CPU of its queue, not all of them |
| `io_threads_per_queue(k)` | `k` threads per queue. Needs the `UBLK_F_PER_IO_DAEMON` kernel flag |

Why more threads per queue? One program that submits I/O from one CPU
uses only one queue. One thread can then become the limit. With
`io_threads_per_queue(k)` the tags of a queue are split between `k`
threads, in turns:

| Depth 8, `k = 2` | Tags |
|---|---|
| Thread 0 | 0, 2, 4, 6 |
| Thread 1 | 1, 3, 5, 7 |

The kernel hands out tags in order, so this split keeps all threads busy.
`UblkQueue::tags()` lists the tags of a thread. The
[`loop` example](../examples/loop.rs) shows this with `-T` /
`--threads-per-queue`.

---

## 12. Errors and stopping

Every public function returns `Result<_, UblkError>`.

| Situation | What you see | What to do |
|---|---|---|
| The device is stopped or deleted | FETCH or COMMIT returns `Err(UblkError::QueueIsDown)` | Return it with `?`. This is the **normal** way a task ends |
| Your backend I/O fails | An error in your own code | Commit a negative errno, e.g. `-libc::EIO`. The kernel fails that one request |
| `/dev/ublk-control` is missing | `build()` fails | Run `modprobe ublk_drv` |
| A bad setting (flags, depth, buffer size) | `build()` fails | Fix the setting |
| Your setup function fails | `run_target()` returns the error | The device is deleted when `ctrl` is dropped |
| A queue fails to start | `run_target()` returns an error | The other queues are told to stop |

---

## 13. Control and I/O on one thread

`run_target` uses a thread per queue and blocks the main thread. For a
small device you can do everything on one thread instead:

- Build the device with `build_async()`. It returns a `UblkCtrlAsync`.
- Spawn the IO tasks yourself, then call `configure_queue` and
  `start_dev(..).await`.

[`examples/ramdisk.rs`](../examples/ramdisk.rs) does this.

---

## 14. Where to read next

| File | Read it for |
|---|---|
| [`examples/null.rs`](../examples/null.rs) | The smallest target, in both styles and every buffer mode |
| [`examples/loop.rs`](../examples/loop.rs) | A real backend with `ops`, zero copy, several threads per queue |
| [`examples/ramdisk.rs`](../examples/ramdisk.rs) | Control and I/O on one thread, device recovery |
| [`examples/batch.rs`](../examples/batch.rs) | Grouping writes between tasks with `ops` |
| [`src/ctrl.rs`](../src/ctrl.rs) | `UblkCtrlBuilder`, `UblkCtrl`, `run_target` |
| [`src/io.rs`](../src/io.rs) | `UblkDev`, `UblkQueue`, `BufDesc` |
| [`src/ops.rs`](../src/ops.rs) | All async operations |
| [`src/op.rs`](../src/op.rs), [`src/reactor.rs`](../src/reactor.rs) | The slab, the `user_data` values, the reactor |
| [`src/runtime.rs`](../src/runtime.rs), [`src/executor.rs`](../src/executor.rs) | The Tokio glue, and the contract a custom executor follows |
| [`developer.md`](developer.md) | Inside the library: internal types, start-up, threads, memory, failures, design rules |
| [`async_runtime_and_ops.md`](async_runtime_and_ops.md) | Inside the async layer: ops, reactor, executor contract, Tokio runtime |
| [`CHANGELOG.md`](../CHANGELOG.md) | What changed, and how to move from 0.4 to 0.5 |
| `libublk-rs-sys/ublk_cmd.h` | The kernel interface: commands, flags, `ublksrv_io_desc` |
