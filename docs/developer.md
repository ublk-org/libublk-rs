# libublk developer guide

This guide is for people who change libublk itself. You do not need it
to write a target: for that, read [framework.md](framework.md). Each part
below stands alone, so read only what you need.

For a deeper look at the async layer (the op slab, the reactor, the
executor contract and the Tokio runtime), see
[async_runtime_and_ops.md](async_runtime_and_ops.md).

## Contents

- [1. The big picture](#1-the-big-picture)
  - [1.1 From `.await` to the kernel](#11-from-await-to-the-kernel)
  - [1.2 Internal types](#12-internal-types)
- [2. Start and the IO command](#2-start-and-the-io-command)
  - [2.1 What `run_target` does at start](#21-what-run_target-does-at-start)
  - [2.2 The IO command on the wire](#22-the-io-command-on-the-wire)
- [3. Completions and dispatch](#3-completions-and-dispatch)
  - [3.1 Inside the reactor](#31-inside-the-reactor)
  - [3.2 `user_data` values](#32-user_data-values)
  - [3.3 The sync model inside](#33-the-sync-model-inside)
  - [3.4 Batch IO](#34-batch-io)
- [4. Threads and memory](#4-threads-and-memory)
  - [4.1 Threads and locks](#41-threads-and-locks)
  - [4.2 Memory](#42-memory)
- [5. Failures and rules](#5-failures-and-rules)
  - [5.1 When things fail](#51-when-things-fail)
  - [5.2 Design rules](#52-design-rules)
- [6. Where to read next](#6-where-to-read-next)

---

## 1. The big picture

What sits between an `.await` and the kernel, and the types that hold it.

### 1.1 From `.await` to the kernel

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

### 1.2 Internal types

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

---

## 2. Start and the IO command

How a device comes up, and what one IO command carries.

### 2.1 What `run_target` does at start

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

### 2.2 The IO command on the wire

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

---

## 3. Completions and dispatch

How a completion finds the code that waits for it, in both models.

### 3.1 Inside the reactor

`reactor::wait_for_cqe` is the only place a queue thread blocks. Tokio's
park hook gets there through `reactor::wait_and_reap_events` when it has
nothing to run.

| Case | What happens |
|---|---|
| CQEs arrive | `ublk_reap_and_wake` finds each slab entry, stores the result and collects the waker. Wakers run after the ring and slab borrows end |
| The reactor returns anything but `NoPendingOps` | The park hook wakes the `block_on` root, so Tokio loops and comes back to the hook instead of sleeping on its condvar, which no CQE can wake. A woken waker is no proof that a task can run. The future given to `block_on` is polled only if its own waker fired |
| 1 s (20 s while the queue is idle) passes with no CQE | A safety timeout. A wake from another thread cannot interrupt `io_uring_enter`; the same root wake lets Tokio run what that thread woke |
| The thread also has a control ring | The control ring's fd is polled from the queue ring (`CTRL_POLL_DATA`), so one wait covers both. The ramdisk example uses this |
| Nothing is in flight | `ParkOutcome::NoPendingOps`: the executor may sleep on its own primitive |
| `io_uring_enter` fails for good | `ParkOutcome::RingFailed`; `reactor::ring_error()` gives the errno. See [5.1](#51-when-things-fail) |

Timeouts, `EINTR`, `EBUSY` and `EAGAIN` are not failures.

### 3.2 `user_data` values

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

### 3.3 The sync model inside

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

### 3.4 Batch IO

`UBLK_F_BATCH_IO` ([`src/io_batch.rs`](../src/io_batch.rs)) is another
way to move requests: in groups instead of one by one. Tags are prepared
in bulk, fetched with a multishot command, and committed in groups. This
guide does not cover it further.

---

## 4. Threads and memory

What is shared, what is locked, and who owns which memory.

### 4.1 Threads and locks

The request path takes no locks. Each queue thread owns its ring, slab,
`UblkQueue` and queue state. Locks exist only off the hot path:

| Shared state | Lock | Used for |
|---|---|---|
| `UblkCtrlInner` | `RwLock` | Every control command |
| `UblkDev.buf_reg_sync` | `Mutex` + `Condvar` | The start handshake: threads report, main waits |
| `UblkDev.partition_claims` | `Mutex<Vec<bool>>` | Making sure two live queues never serve the same tags |
| thread → main | `mpsc` channel | Reporting thread ids for affinity |

### 4.2 Memory

| Memory | Owner | Lives until | Notes |
|---|---|---|---|
| IO descriptors | kernel, mapped read-only by each `UblkQueue` | `UblkQueue` drops | `depth × 24` bytes, rounded up to a page |
| Per-tag buffer | the IO task (async) or the queue closure (sync) | its FETCH is aborted | The kernel keeps the address until then. Cancelling a FETCH does not release it |
| Fixed-buffer table | the queue ring | `UblkQueue` drops | Auto-buf-reg only. Slot = tag |
| `OpEntry` | the thread-local slab | the op's last CQE | Exactly 64 bytes. Entries still in flight at thread exit are leaked on purpose: the kernel may still write to their buffers |
| Shared-memory ZC mappings | `ShmemBufs` | `unregister_shmem_buf` | Registered with the driver by index |

---

## 5. Failures and rules

What happens when something breaks, and the rules the code follows.

### 5.1 When things fail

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

### 5.2 Design rules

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
- **A panic in an io task aborts the process.** The driver fails the
  task's request only once the char device is closed. Every device
  the process serves ends, and stays until it is deleted. So an
  `assert!` in a test's io task aborts the test binary. A panic in any
  other task is logged and counts as completion. A poisoned
  `RwLock` on the control object is recovered with a warning.

---

## 6. Where to read next

| Document | Read it for |
|---|---|
| [`framework.md`](framework.md) | How to write a target: device lifecycle, buffers, `ops`, threads |
| [`async_runtime_and_ops.md`](async_runtime_and_ops.md) | Deeper into the async layer: op slab, reactor, executor contract, Tokio runtime |
| [`CHANGELOG.md`](../CHANGELOG.md) | What changed, and how to move from 0.4 to 0.5 |
