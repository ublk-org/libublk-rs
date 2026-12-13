# libublk framework guide

This guide explains how `libublk` works and how to build a block device
with it. You need to know some Rust and some Linux. You do not need to
know the ublk driver.

Sections 1 to 13 are for target authors. Section 14 is for people who
work on libublk itself.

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
  - [11.1 One thread for several devices](#111-one-thread-for-several-devices)
- [12. Errors and stopping](#12-errors-and-stopping)
- [13. Control and I/O on one thread](#13-control-and-io-on-one-thread)
- [14. For libublk developers: inside the library](#14-for-libublk-developers-inside-the-library)
  - [14.1 From `.await` to the kernel](#141-from-await-to-the-kernel)
  - [14.2 Internal types](#142-internal-types)
  - [14.3 What `run_target` does at start](#143-what-run_target-does-at-start)
  - [14.4 The IO command on the wire](#144-the-io-command-on-the-wire)
  - [14.5 Inside the reactor](#145-inside-the-reactor)
  - [14.6 `user_data` values](#146-user_data-values)
  - [14.7 The sync model inside](#147-the-sync-model-inside)
  - [14.8 Threads and locks](#148-threads-and-locks)
  - [14.9 Memory](#149-memory)
  - [14.10 When things fail](#1410-when-things-fail)
  - [14.11 Design rules](#1411-design-rules)
- [15. Where to read next](#15-where-to-read-next)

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
| **Zero copy** (auto buffer registration) | `UBLK_F_AUTO_BUF_REG` | `AutoReg(...)` | No copy. The request pages become io_uring fixed buffer `tag`. Use `ops::read_at_fixed` / `write_at_fixed` | Fast file or network backends |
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

// In setup: register the backing file. Fixed file 0 is /dev/ublkcN,
// so the first file you add gets index 1.
dev.tgt.add_fd(file.as_raw_fd())?;

// In the IO task: read from the backing file into the tag's buffer.
// SAFETY: the buffer outlives the operation.
let res = unsafe { ops::read_at_raw(TgtFd::Fixed(1), buf_ptr, bytes, offset)? }.await;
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

`UblkRuntime` is a small Tokio current-thread runtime. It comes with the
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

### 11.1 One thread for several devices

Many small devices do not need a thread per queue each. One thread can
serve one queue of several devices. The devices then form a group:

```mermaid
flowchart LR
    subgraph T0["thread 0, one io_uring"]
        A0["dev A queue 0"]
        B0["dev B queue 0"]
        C0["dev C queue 0"]
    end
    subgraph T1["thread 1, one io_uring"]
        A1["dev A queue 1"]
        B1["dev B queue 1"]
        C1["dev C queue 1"]
    end
```

On each thread, call `UblkRuntime::run_io_tasks_shared` with the list of
`(device, queue id)` pairs. It runs the same task function for every tag
of every queue. The task finds its device with `q.dev()`.

A thread has one io_uring, and the queues on it share the ring's file
table and buffer table. So a queue's files and buffers do not start at
index 0 any more. Always ask the queue for an index:

| You need | Write | Not |
|---|---|---|
| Your first backing file | `q.fixed_fd(1)` | `TgtFd::Fixed(1)` |
| The zero-copy buffer of a tag | `q.buf_index(tag)` | `tag` |

Both give the plain value on a thread with one queue, so a task written
this way works in both cases.

Rules for a group:

| Rule | Detail |
|---|---|
| Async tasks only | The sync loop and `UBLK_F_BATCH_IO` are refused |
| The queues are fixed at start | You cannot add a device to a running thread |
| A device can leave | Stop or delete it. Its tasks end, the others go on |
| The thread owns the devices | Drop your own `Arc<UblkDev>` after `start_dev`, or deleting one device waits for the whole group |
| One ring, one fate | If the thread's ring fails, all its devices stop |

`run_target` starts one device, so a group does the start steps itself.
`loop add-group` in the [`loop` example](../examples/loop.rs) shows all of
them:

```sh
cargo run --example loop -- add-group -f a.img -f b.img -f c.img -q 2
```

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

## 14. For libublk developers: inside the library

This section is for people who change libublk itself. You do not need it
to write a target. Each part below stands alone, so read only what you
need.

### 14.1 From `.await` to the kernel

```mermaid
flowchart LR
    T["io task"] -->|"1 submit + .await"| S["op slab<br/>(thread-local)"]
    S -->|"2 SQE, user_data = slab key"| R["queue io_uring"]
    R -->|"3 io_uring_enter"| K["kernel"]
    K -->|"4 CQE"| RE["reactor"]
    RE -->|"5 store result"| S
    RE -->|"6 wake"| T
```

1. Each awaited operation gets an entry in a **slab** (`src/op.rs`). The
   slab key goes into the SQE `user_data`.
2. The task waits. Its waker is stored in the slab entry.
3. The **reactor** (`src/reactor.rs`) is the only code that calls
   `io_uring_enter`. One call both submits new SQEs and waits for
   completions.
4. For each completion, the reactor finds the slab entry by `user_data`,
   stores the result, and wakes the task.
5. `UblkRuntime` calls the reactor when Tokio has nothing to run. Tokio's
   own I/O and timer drivers are off, so `io_uring` is the only event
   source.

Key design points:

| Point | Why |
|---|---|
| Rings are thread-local | Each queue thread owns its ring, slab and queue. The request path takes no locks |
| One control ring, one queue ring per thread | Control commands use 128-byte SQEs, IO commands use 64-byte SQEs. Both are created on first use |
| The IO descriptors are memory-mapped read-only | The kernel writes them, your task reads them in place, no copy |
| The reactor does not depend on Tokio | Any executor can drive it through `libublk::reactor` |
| There is no request object | The tag is the request. A task is spawned for one tag, so it never decodes anything to know which request it serves |

### 14.2 Internal types

| Type | File | What it holds |
|---|---|---|
| `UblkCtrl` | `src/ctrl.rs` | A `RwLock<UblkCtrlInner>`: the `/dev/ublk-control` fd, `dev_info`, the JSON file, queue thread ids. `Drop` sends DEL_DEV if this handle added the device |
| `UblkCtrlAsync` | `src/ctrl_async.rs` | The same inner, for `.await`. It locks the inner only between awaits, and runs one command at a time |
| `UblkDev` | `src/io.rs` | The open `/dev/ublkcN`, `dev_info`, the target params (`UblkTgt`), the start handshake. Shared by all queue threads as `Arc<UblkDev>` |
| `UblkTgt` | `src/io.rs` | `dev_size`, `ublk_params`, and the fixed-file table (`fds[0]` is `/dev/ublkcN`) |
| `UblkQueue` | `src/io.rs` | One queue, or one thread's share of it: mapped descriptors, owned tags, per-tag buffers. Used through `Rc`, never sent to another thread |
| `UblkQueueState` | `src/io.rs` | `cmd_inflight` plus the STOPPING, IDLE and MLOCK_FAIL bits. Shutdown is decided here |
| `OpEntry` / `Op` / `RawOp` | `src/op.rs`, `src/ops.rs` | One awaited operation. `OpEntry` is the 64-byte slab slot, `Op` the internal handle, `RawOp` the public future |
| `UblkExecutor` | `src/executor.rs` | The trait a custom executor implements. `UblkRuntime` (`src/runtime.rs`) is the Tokio one |
| `UblkIOCtx` | `src/io.rs` | Sync model only: one completion, handed to your closure |

### 14.3 What `run_target` does at start

```mermaid
sequenceDiagram
    participant M as main thread
    participant T as queue threads
    participant K as kernel

    M->>K: open /dev/ublkcN (retry for up to 3 s)
    M->>M: tgt_init(&mut dev) sets the params
    M->>T: spawn nr_queues × io_threads_per_queue threads
    T-->>M: report (qid, thread index, tid)
    M->>K: GET_QUEUE_AFFINITY, then pin each thread
    T->>K: create ring, register files, mmap the IO descriptors
    T->>K: per tag: register buffer, send FETCH_REQ
    M->>K: SET_PARAMS
    M->>M: write the JSON file
    T-->>M: all buffers registered
    M->>K: START_DEV
    Note over K: /dev/ublkbN appears
    M->>M: device_fn(&ctrl)
    M->>T: join (threads end with QueueIsDown)
```

- **Affinity is set from the main thread.** blk-mq sends a request to the
  hardware queue of the CPU that issued it. So each thread is pinned to
  its queue's CPU mask.
- **The start waits for buffers, not for FETCH commands.** `start_dev`
  waits until every thread has registered its last per-tag buffer. With
  `UBLK_F_AUTO_BUF_REG` or `UBLK_F_USER_COPY` there is nothing to wait
  for.
- **No FETCH goes out early.** In the async model, `submit_io_prep_cmd`
  registers its buffer, then waits on a semaphore. The semaphore opens
  only when all of the thread's buffers are registered.
- **The sync `start_dev` blocks on a condvar.** `start_dev_async` awaits
  instead, so one thread can start the device and serve it too.
- **The JSON file** (`/run/ublksrvd/<id>.json`) stores `dev_info`, the
  target params, and per queue the affinity, thread ids and
  `io_threads_per_queue`. Recovery reads it back.

### 14.4 The IO command on the wire

Each FETCH and COMMIT_AND_FETCH is one `IORING_OP_URING_CMD` on fixed
file 0 (`/dev/ublkcN`). It carries 16 bytes:

```c
struct ublksrv_io_cmd { __u16 q_id; __u16 tag; __s32 result; __u64 addr; };
```

| Field | Meaning |
|---|---|
| `result` | On COMMIT: bytes done, or a negative errno. libublk passes it through unchanged |
| `addr` | Copy mode: the tag's buffer. User copy and auto-buf-reg: 0. Zoned append: the LBA |

For `BufDesc::AutoReg`, the `ublk_auto_buf_reg` value goes in
`sqe->addr` instead. On kernels without `UBLK_F_CMD_IOCTL_ENCODE`, the
opcode is cut to its low byte.

A COMMIT SQE is only queued. It reaches the kernel with the next
`io_uring_enter`, the same call that waits for new requests.

### 14.5 Inside the reactor

`reactor::wait_for_cqe` is the only place a queue thread blocks. Tokio
calls it from its park hook when it has nothing to run.

| Case | What happens |
|---|---|
| CQEs arrive | `ublk_reap_and_wake` finds each slab entry, stores the result and collects the waker. Wakers run after the ring and slab borrows end |
| 1 s passes with no CQE | A safety timeout. A wake from another thread cannot interrupt `io_uring_enter`, so the root task is woken to let Tokio run once |
| The thread also has a control ring | The control ring's fd is polled from the queue ring (`CTRL_POLL_DATA`), so one wait covers both. The ramdisk example uses this |
| Nothing is in flight | `ParkOutcome::NoPendingOps`: the executor may sleep on its own primitive |
| `io_uring_enter` fails for good | `ParkOutcome::RingFailed`; `reactor::ring_error()` gives the errno. See 14.10 |

Timeouts, `EINTR`, `EBUSY` and `EAGAIN` are not failures.

### 14.6 `user_data` values

Both the reactor and the sync loop sort CQEs with `classify_user_data`
(`src/op.rs`):

| `user_data` | Owner | Meaning |
|---|---|---|
| `>= u64::MAX - 15` | sentinel | No op state, for example `CTRL_POLL_DATA` or an ASYNC_CANCEL |
| bit 63 set | target | A raw SQE the target pushed itself (the batch transport does this). The sync loop hands the word back untouched; the reactor drops the CQE |
| anything else | op slab | An `OpEntry` key. The entry holds a waker (async) or a handler word (sync) |

Each tag has at most one IO command in flight, and each IO command posts
exactly one CQE. A CQE for a dropped future still counts, but it never
marks the queue as stopping. So an old ABORT cannot stop a new queue on
the same thread.

### 14.7 The sync model inside

The sync model has no executor. A sync SQE's slab entry holds a handler
word (`tag | op << 16 | tgt_data << 24`) instead of a waker. Your
closure gets that word back in a `UblkIOCtx`.

| Step | Async model | Sync model |
|---|---|---|
| Arm tags | `submit_io_prep_cmd`, once per task | `submit_fetch_commands_unified`, once per queue |
| Wait | Tokio park hook → `reactor::wait_for_cqe` | `wait_and_handle_io` → `__wait_ios` (20 s timeout) |
| Find the owner | slab key → waker | slab key → handler word (`take_sync_entry`) |
| Run target code | the task continues after `.await` | `handle_cqe` calls your closure. For IO commands, only when the result is `UBLK_IO_RES_OK` |
| Complete | `submit_io_commit_cmd(...).await` | `complete_io_cmd_unified` queues the SQE; the next `__wait_ios` sends it |
| Backend IO | `ops::*` futures | `ublk_submit_sqe_sync(sqe, word)`; its CQE comes back with `is_tgt_io()` set |

Only the sync model marks a queue IDLE: a 20 s timeout with an empty
submission queue.

### 14.8 Threads and locks

The request path takes no locks. Each queue thread owns its ring, slab,
`UblkQueue` and queue state. Locks exist only off the hot path:

| Shared state | Lock | Used for |
|---|---|---|
| `UblkCtrlInner` | `RwLock` | Every control command |
| `UblkDev.buf_reg_sync` | `Mutex` + `Condvar` | The start handshake: threads report, main waits |
| `UblkDev.partition_claims` | `Mutex<Vec<bool>>` | Making sure two live queues never serve the same tags |
| thread → main | `mpsc` channel | Reporting thread ids for affinity |

### 14.9 Memory

| Memory | Owner | Lives until | Notes |
|---|---|---|---|
| IO descriptors | kernel, mapped read-only by each `UblkQueue` | `UblkQueue` drops | `depth × 24` bytes, rounded up to a page |
| Per-tag buffer | the IO task (async) or the queue closure (sync) | its FETCH is aborted | The kernel keeps the address until then. Cancelling a FETCH does not release it |
| Fixed-buffer table | the queue ring | `UblkQueue` drops | Auto-buf-reg only. Slot = tag |
| `OpEntry` | the thread-local slab | the op's last CQE | Exactly 64 bytes. Entries still in flight at thread exit are leaked on purpose: the kernel may still write to their buffers |
| Shared-memory ZC mappings | `ShmemBufs` | `unregister_shmem_buf` | Registered with the driver by index |

### 14.10 When things fail

| Failure | You see | Cleanup |
|---|---|---|
| Bad builder settings, no `/dev/ublk-control` | `InvalidVal` or `OtherError(-ENOENT)` from `build()` | Nothing was created |
| ADD_DEV rejected | `UringIOError` from `build()` | `Drop` tries DEL_DEV and ignores the error |
| Bad `io_threads_per_queue` | `OtherError(-EINVAL)` or `-ENOTSUP` from `build()` | The device was already added, so `Drop` deletes it |
| `tgt_init` fails, or `/dev/ublkcN` never appears | error from `run_target`, before any thread starts | Dropping `UblkCtrl` deletes the device |
| A queue fails to set up, or a task returns an error other than `QueueIsDown` | `OtherError(-EIO)` from the start | The other tasks are released and end with `QueueIsDown` |
| `mlock` fails | `OtherError(-EPERM)` from the start | The queue is marked MLOCK_FAIL and ends |
| SET_PARAMS or START_DEV rejected | `UringIOError` from `run_target` | Threads are not joined. Dropping `UblkCtrl` sends DEL_DEV, which aborts their commands |
| A queue never registers buffers and never reports failure | the start hangs: the wait has no timeout | `run_io_tasks` always reports, so this needs a custom queue function |
| A queue thread's ring dies (`RingFailed`) | `UringIOError` from `run_io_tasks` and `run_target` | A helper thread sends STOP_DEV to end the other queues. See below |
| Backend IO fails | nothing in libublk | The target commits a negative errno, and the kernel fails the block request |
| Submission queue still full after one submit | `OtherError(-EBUSY)` | An IO command that cannot be queued marks the queue as stopping |

A ring failure leaks the dead thread's executor, tasks and buffers on
purpose, because the driver still holds the buffer addresses. Its
descriptor mapping and the char device are released, so DEL_DEV can
finish. In some cases the device stays stuck until the process exits:

- A request was in flight on the dead queue (the usual case under load).
  STOP_DEV then waits for the daemon to exit.
- The device has `UBLK_F_USER_RECOVERY`. No STOP_DEV is sent, so
  `run_target` keeps running.
- The start was awaited with `start_dev_async` or `UblkCtrlAsync`. These
  do not cancel START_DEV.

In these cases, end the process.

### 14.11 Design rules

- **`QueueIsDown` is the normal end.** Code passes it up with `?`, and
  the framework treats it as success.
- **IO errors stay on the IO path.** A failed backend operation becomes
  a negative result in COMMIT_AND_FETCH. libublk never looks at it.
- **The kernel says when to stop.** STOP_DEV and DEL_DEV complete every
  armed command with `UBLK_IO_RES_ABORT` (`-ENODEV`). The queue marks
  itself STOPPING and its tasks see `QueueIsDown`.
- **Whoever creates a thing cleans it up.** `UblkCtrl` deletes the device
  it added. `UblkQueue` unmaps and unregisters what it set up. `UblkDev`
  closes the char device.
- **A panic in a task is logged and counts as completion.** A poisoned
  `RwLock` on the control object is recovered with a warning.

`UBLK_F_BATCH_IO` ([`src/io_batch.rs`](../src/io_batch.rs)) is another
way to move requests: in groups instead of one by one. Tags are prepared
in bulk, fetched with a multishot command, and committed in groups. This
guide does not cover it further.

---

## 15. Where to read next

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
| [`CHANGELOG.md`](../CHANGELOG.md) | What changed, and how to move from 0.4 to 0.5 |
| `libublk-rs-sys/ublk_cmd.h` | The kernel interface: commands, flags, `ublksrv_io_desc` |
