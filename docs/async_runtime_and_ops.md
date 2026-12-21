# Async runtime and io_uring ops

This guide explains how libublk runs async code on top of io_uring. It is
for developers who read or change `src/op.rs`, `src/ops.rs`,
`src/multishot.rs`, `src/reactor.rs`, `src/executor.rs` and
`src/runtime.rs`.

You should know the basics of io_uring (SQE, CQE, `io_uring_enter`).
Sections 1.1 and 1.2 give the Rust async background. For a gentler
overview of the library, read [developer.md](developer.md) first.

## Contents

- [1. The big picture](#1-the-big-picture)
  - [1.1 Background: futures and `.await`](#11-background-futures-and-await)
  - [1.2 Background: executor, reactor, runtime](#12-background-executor-reactor-runtime)
  - [1.3 Four layers](#13-four-layers)
  - [1.4 One thread, its own rings, no locks](#14-one-thread-its-own-rings-no-locks)
  - [1.5 Files at a glance](#15-files-at-a-glance)
- [2. Ops: one async ring operation](#2-ops-one-async-ring-operation)
  - [2.1 The op slab](#21-the-op-slab)
  - [2.2 What `user_data` means](#22-what-user_data-means)
  - [2.3 Life of one op](#23-life-of-one-op)
  - [2.4 Dropping an op early](#24-dropping-an-op-early)
  - [2.5 Ops that complete more than once](#25-ops-that-complete-more-than-once)
  - [2.6 The public catalog (`ops.rs`)](#26-the-public-catalog-opsrs)
- [3. The reactor (`reactor.rs`)](#3-the-reactor-reactorrs)
  - [3.1 Public API](#31-public-api)
  - [3.2 The park loop](#32-the-park-loop)
  - [3.3 `ParkOutcome`: what the executor may do next](#33-parkoutcome-what-the-executor-may-do-next)
  - [3.4 Reaping a ring](#34-reaping-a-ring)
  - [3.5 Bridging the control ring](#35-bridging-the-control-ring)
  - [3.6 The 1 s safety timeout](#36-the-1-s-safety-timeout)
  - [3.7 When the ring dies](#37-when-the-ring-dies)
- [4. The executor contract (`executor.rs`)](#4-the-executor-contract-executorrs)
  - [4.1 The three traits](#41-the-three-traits)
  - [4.2 Liveness rules](#42-liveness-rules)
  - [4.3 The standard queue thread: `run_io_tasks`](#43-the-standard-queue-thread-run_io_tasks)
- [5. The Tokio runtime (`runtime.rs`)](#5-the-tokio-runtime-runtimers)
  - [5.1 How it is built](#51-how-it-is-built)
  - [5.2 The park hook](#52-the-park-hook)
  - [5.3 `RootGate`: kick or wake](#53-rootgate-kick-or-wake)
  - [5.4 Inside `block_on`](#54-inside-block_on)
  - [5.5 Tasks and spawning](#55-tasks-and-spawning)
- [6. One IO, end to end](#6-one-io-end-to-end)
- [7. Pitfalls and design rules](#7-pitfalls-and-design-rules)
- [8. Writing your own executor integration](#8-writing-your-own-executor-integration)
- [9. Where to read next](#9-where-to-read-next)

---

## 1. The big picture

### 1.1 Background: futures and `.await`

Rust async code is lazy. Calling an `async fn` does not run it. It
returns a **future**: a value that can make progress step by step.

Someone must **poll** the future. Each poll runs it until it is done or
until it has to wait:

| `poll` returns | Meaning |
|---|---|
| `Ready(value)` | Done. Do not poll it again |
| `Pending` | It must wait for something. Poll it again after a wake |

Before a future returns `Pending`, it saves the **`Waker`** from
`cx.waker()` where the event source can find it. When the event
happens, the event source calls `waker.wake()`. A wake only says "poll
this task again". It runs nothing by itself.

`.await` polls an inner future. If the inner future is `Pending`, the
outer one returns `Pending` too, all the way up. The compiler turns each
`async fn` into a state machine, so the next poll goes on from the same
`.await`.

A **task** is a top-level future that the executor owns; `spawn`
creates one. Its waker puts the task back on the executor's run queue.

| Word | In libublk |
|---|---|
| Future | `RawOp`, `BufOp`, `Sleep`, `Accept`, ... from `ops.rs` |
| `poll` | `Op::poll_single`, `MultiOp::poll_with` |
| Where the `Waker` is saved | `OpEntry.waker`, in the op slab |
| Who calls `wake()` | The reactor, when it reaps the op's CQE |
| Task | One `IoTask` per tag, spawned by `run_io_tasks` |

```mermaid
sequenceDiagram
    participant E as executor
    participant T as task
    participant F as op future
    participant R as reactor
    E->>T: poll
    T->>F: .await (poll)
    F->>F: no result yet, save the waker
    F-->>T: Pending
    T-->>E: Pending
    Note over E,R: later, the CQE arrives
    R->>E: waker.wake(): task back on the run queue
    E->>T: poll again
    T->>F: poll
    F-->>T: Ready(result)
```

### 1.2 Background: executor, reactor, runtime

Futures need two helpers: one that polls them, and one that wakes them.

| Role | Job | In plain Tokio | In libublk |
|---|---|---|---|
| **Executor** | Keeps a run queue of woken tasks and polls them. When the queue is empty, it parks the thread | Tokio's scheduler | Tokio's `LocalRuntime` scheduler, or your own executor |
| **Reactor** | Turns OS events into wakes. The thread sleeps inside it | Tokio's IO driver (epoll) and timer | `reactor.rs`: io_uring CQEs |
| **Runtime** | An executor and a reactor in one package, with `spawn` and `block_on` | `tokio::runtime::Runtime` | `UblkRuntime` |

One thread runs this loop:

```mermaid
flowchart LR
    Q["run queue"] --> P["executor polls<br/>each woken task"]
    P --> C{"run queue<br/>empty?"}
    C -->|no| Q
    C -->|yes| S["park: sleep<br/>in the reactor"]
    S --> W["event arrives:<br/>reactor calls wakers"]
    W --> Q
```

`block_on(future)` runs this loop until the given future is `Ready`.

libublk keeps Tokio's executor but replaces its reactor. Tokio's IO and
timer drivers are off. When Tokio has nothing to run, its park hook
calls libublk's reactor, which sleeps in `io_uring_enter`. Any other
executor can use the same reactor, see
[8](#8-writing-your-own-executor-integration).

The reactor also differs in kind. epoll, under Tokio's usual reactor,
reports **readiness**. io_uring reports **completion**:

| | epoll (readiness) | io_uring (completion) |
|---|---|---|
| The kernel tells you | "This fd can be read now" | "Your read is done, here is the result" |
| Who does the IO | The future, with a syscall after the wake | The kernel, before it posts the CQE |
| The future is dropped early | Nothing is in flight | The kernel may still use the buffer |

The last row is why the op slab keeps an op's buffer until its last
CQE, even after the future is gone (see
[2.4](#24-dropping-an-op-early)).

### 1.3 Four layers

An io_uring op future cannot run by itself. Some code must push its SQE,
call `io_uring_enter`, read the CQE and wake the future. libublk splits
this work into four layers.

```mermaid
flowchart TB
    T["your io task<br/>(async fn per tag)"]
    subgraph OPS["Ops layer"]
        CAT["ops.rs<br/>typed futures: read_at, sleep, send_zc..."]
        SLAB["op.rs<br/>thread-local op slab, Op / MultiOp"]
    end
    R["reactor.rs<br/>reap CQEs, park in io_uring_enter"]
    E["executor.rs<br/>UblkExecutor contract, run_io_tasks"]
    RT["runtime.rs<br/>UblkRuntime = Tokio LocalRuntime + park hook"]
    K["kernel<br/>io_uring + ublk driver"]

    T -->|".await"| CAT
    CAT --> SLAB
    SLAB -->|"SQE, user_data = slab key"| K
    K -->|"CQE"| R
    R -->|"store result, wake"| SLAB
    RT -->|"implements"| E
    RT -->|"on_thread_park calls"| R
    E -->|"runs"| T
```

| Layer | Knows about Tokio? | Job |
|---|---|---|
| Ops (`op.rs`, `ops.rs`) | No | Turn one SQE into a future |
| Reactor (`reactor.rs`) | No | Wait for CQEs and wake futures |
| Executor contract (`executor.rs`) | No | Rules any executor must follow |
| Runtime (`runtime.rs`) | Yes | The built-in executor, on Tokio |

Only `runtime.rs` depends on Tokio. Turn off the `tokio` feature and you
can drive the same futures from any executor.

### 1.4 One thread, its own rings, no locks

Everything here is **thread-local**. A queue thread owns:

| Thread-local | Name | Where | Notes |
|---|---|---|---|
| Queue ring | `QUEUE_RING` | `io.rs` | 64-byte SQEs, for IO commands and target IO |
| Queue state | `QUEUE_STATE` | `io.rs` | The queue's stopping and idle state and command accounting. The reactor updates it |
| Control ring | `CTRL_URING` | `ctrl.rs` | 128-byte SQEs, for control commands. Optional |
| Op slab | `OP_SLAB` | `op.rs` | One slab for both rings |
| Reactor state | `CTRL_POLL_ARMED`, `RING_ERROR` | `reactor.rs` | Bridge armed? Ring dead? |
| Ambient spawner | `CURRENT_SPAWNER` | `executor.rs` | What `executor::spawn_local` spawns on |
| Root gate | `ROOT_GATE` | `runtime.rs` | For the Tokio park hook |

So the IO path takes no locks. Thread-local state sits in `RefCell` or
`Cell`. One exception: `RootGate` uses an `AtomicBool` and a `OnceLock`,
because it is used as a `Waker`, and a `Waker` must be `Send + Sync`.

The price: an op future is `!Send`. It must be polled and dropped on the
thread that submitted it.

### 1.5 Files at a glance

| File | Main items |
|---|---|
| `src/op.rs` | `OpSlab`, `OpEntry`, `Op`, `MultiOp`, `WakerBatch`, `ublk_reap_and_wake`, `classify_user_data` |
| `src/ops.rs` | Public futures: `read_at`, `write_at`, `fsync`, `sleep`, `poll_add`, `accept`, `send_zc`, `uring_cmd16`, `submit_sqe`, ... |
| `src/multishot.rs` | `TimeoutMulti`, `PollMulti`: multishot streams behind `ops::timeout_multi` / `ops::poll_multi` |
| `src/reactor.rs` | `reap_events`, `wait_and_reap_events`, `ParkOutcome`, `has_pending_ops`, `ring_error` |
| `src/executor.rs` | `UblkExecutor`, `UblkSpawner`, `UblkTask`, `TaskHandle`, `spawn_local`, `run_io_tasks` |
| `src/runtime.rs` | `UblkRuntime`, `park_hook`, `RootGate`, `TokioTask` |

---

## 2. Ops: one async ring operation

### 2.1 The op slab

Every SQE gets an entry in a thread-local slab (`OpSlab`). The entry's
index, the **key**, is the SQE's `user_data`. When the CQE comes back,
one slab lookup finds the entry.

Each `OpEntry` is exactly one cache line (`#[repr(align(64))]`):

```
OpEntry (64 bytes)
+------------------+-------------------------------------------------+
| waker            | Option<Waker>: who to wake on completion        |
| resources        | memory the kernel may still touch (see below)   |
| slots            | two i32 + a tag byte: results or fold state     |
| fold             | Option<fn>: only for multi-CQE ops              |
| flags            | LIVE | TERMINATED | ORPHANED | IS_IO_CMD | IS_SYNC |
+------------------+-------------------------------------------------+
```

`resources` keeps memory alive until the last CQE:

| `Resources` | Used by | Why |
|---|---|---|
| `None` | ublk commands, fsync, raw ops | Nothing to keep, or the caller keeps it |
| `Buffer(Box<[u8]>)` | `read_at`, `write_at`, `recv`, `send`, `uring_cmd80_buf` | The kernel writes or reads this buffer |
| `Timespec(Box<..>)` | `sleep`, `timeout_multi` | The TIMEOUT SQE points at it |
| `ResultFd` | `accept` | If nobody takes the new fd, the reaper closes it |

The handle the future holds is `Op`. It is a single `u64`:

```
 63            34   33     32    31                0
+----------------+------+------+-------------------+
|     unused     | DONE | CTRL |     slab key      |
+----------------+------+------+-------------------+
```

`CTRL` says which ring the op went to, so a cancel reaches the right
ring. One word, not three fields, because the three-field form caused a
store-forwarding stall on every submit.

Free keys sit on a LIFO stack, so a new op reuses the most recently
freed entry. The slab grows only when the stack is empty.

Most entries belong to a future. An `IS_SYNC` entry belongs to the sync
event loop instead. It has no waker, and its `slots` hold the handler's
64-bit word (the old tag-encoded `user_data`). On the last CQE the
reaper hands that word back and reclaims the entry. The reactor has no
use for the word: it only reclaims and counts the entry. See
[developer.md 3.3](developer.md#33-the-sync-model-inside).

### 2.2 What `user_data` means

Both reapers (the reactor and the sync event loop) sort a CQE with
`classify_user_data`:

| `user_data` value | Owner | What the reaper does |
|---|---|---|
| `>= u64::MAX - 15` | Sentinel | Pass to the caller. No slab lookup |
| bit 63 set | Target | No slab lookup. **Sync event loop only**: it hands the word to its handler, and the batch transport relies on this. The reactor drops the CQE, and `has_pending_ops()` does not count the SQE |
| anything else | Op slab | Look up the entry. Async entry: store the result, take the waker. Sync entry: hand back the handler word |

Do not push target-bit SQEs on an executor-driven thread. The reactor
can return `NoPendingOps` while one is in flight, and the executor may
then sleep where that CQE cannot wake it.

Sentinels in use:

| Constant | Value | Meaning |
|---|---|---|
| `CTRL_POLL_DATA` (`reactor.rs`) | `u64::MAX` | The control-ring bridge, see [3.5](#35-bridging-the-control-ring) |
| `IGNORE_USER_DATA` (`op.rs`) | `u64::MAX - 1` | An `ASYNC_CANCEL` SQE |

A compile-time assert in `reactor.rs` checks that `CTRL_POLL_DATA` stays
in the reserved range.

### 2.3 Life of one op

```mermaid
stateDiagram-v2
    [*] --> Vacant
    Vacant --> Live: alloc and init entry, push SQE with key
    Live --> Live: poll with no result, store waker
    Live --> Terminated: reaper gets the last CQE, no F_MORE
    Terminated --> Vacant: Ready poll or drop, reclaim
    Live --> Orphaned: future dropped early, push ASYNC_CANCEL
    Orphaned --> Vacant: reaper gets the last CQE, reclaim
```

The steps in code:

1. `Op::submit` calls `insert_entry`, which takes a vacant entry and
   initializes it **in place**.
2. The caller's closure builds the SQE with the key as `user_data` and
   pushes it. If the push fails, the entry is reclaimed at once.
3. `Op::poll_single` checks the entry. No result: it stores the waker.
   It clones the waker only if the stored one would not wake this task.
4. The reactor reaps the CQE. `OpSlab::complete` stores the result and
   hands back the waker.
5. The next poll returns `Ready((result, resources))` and reclaims the
   entry. If the future is dropped between steps 4 and 5, the drop
   reclaims the entry instead.

### 2.4 Dropping an op early

You may drop an op future at any time. `Drop for Op` calls
`orphan_entry`:

| State at drop | What happens |
|---|---|
| Last CQE already reaped | Discard the result (close an fd if it is one), reclaim now |
| Still in flight | Mark `ORPHANED`, clear the waker, push `ASYNC_CANCEL` |

An orphaned entry keeps its resources. The kernel may still write into
the buffer. The reaper frees the entry when the last CQE comes.

An orphaned **ublk IO command** still counts for queue accounting. But
its `UBLK_IO_RES_ABORT` result is ignored. It may come from an older
queue on the same thread, and must not stop the new one.

If a thread exits with ops still in flight, `Drop for OpSlab` **leaks**
the entries instead of freeing them. The kernel may still complete into
those buffers after the thread is gone.

### 2.5 Ops that complete more than once

Some SQEs post many CQEs (`IORING_CQE_F_MORE`): zero-copy send, multishot
poll, repeating timeout. These use `MultiOp<F>`.

`F` is an `InlineFold`. Its `on_cqe` function folds each CQE into the
entry's `slots`. The fold must keep a small summary, because many CQEs
can come before the consumer runs:

| Op | Fold keeps |
|---|---|
| `send_zc` / `SendZcOp` | Slot 0: send result. Slot 1: the notification |
| `poll_multi` / `PollMulti` (`multishot.rs`) | Poll events ORed into a mask |
| `timeout_multi` / `TimeoutMulti` (`multishot.rs`) | A count of ticks |

The fold is stored as a plain `fn` pointer. No allocation, no `dyn`.

Rules for writing a fold, `InlineFold::on_cqe(slots, res, flags,
orphaned) -> bool`:

| Rule | Why |
|---|---|
| It runs inside the reaper, under the slab borrow | It must not call back into the op layer (submit, drop an op): that borrows the slab again and panics |
| After the handle is dropped it gets `orphaned = true` | Release what the CQE carries (for example, close an fd) instead of keeping it |
| Its return value says whether to wake the consumer | The terminal CQE wakes the consumer anyway |
| Keep a bounded summary in `slots` | A burst of CQEs can come before the consumer runs |

Never send a multi-CQE SQE through `ops::submit_sqe`. That path is for
single-CQE ops. If it happens, the entry is orphaned and later CQEs are
dropped, so a recycled key never gets someone else's CQE.

### 2.6 The public catalog (`ops.rs`)

| Group | Functions | Returns |
|---|---|---|
| File IO, owned buffer | `read_at`, `write_at` | `BufOp`: result + your buffer back |
| File IO, your memory | `read_at_raw`, `write_at_raw`, `*_fixed` | `RawOp` (unsafe: memory must live until the CQE) |
| File sync and space | `fsync`, `sync_file_range`, `fallocate` | `RawOp` |
| Timers | `sleep`, `timeout_multi` | `Sleep`, `TimeoutMulti` stream |
| Polling | `poll_add`, `poll_multi` | `RawOp`, `PollMulti` stream |
| Sockets | `accept`, `recv`, `send`, `*_raw`, `*_fixed`, `sendmsg_raw` | `Accept`, `BufOp`, `RawOp` |
| Zero-copy send | `send_zc`, `send_zc_fixed`, `sendmsg_zc` | `SendZcOp`: `sent()`, then `into_notif()` |
| ublk commands | `uring_cmd16` (queue ring), `uring_cmd80` (control ring), `uring_cmd80_buf` (control ring, keeps a buffer alive) | `RawOp`, `BufOp` for `uring_cmd80_buf` |
| Escape hatch | `submit_sqe`, `nop` | `RawOp` |

A file is named by `TgtFd`: a raw fd, or an index into the queue ring's
fixed-file table.

Tokio's IO and time drivers are off on every `UblkRuntime` thread.
`tokio::time::sleep` panics there, so use `ops::sleep`.

---

## 3. The reactor (`reactor.rs`)

### 3.1 Public API

| Item | Blocks? | Use |
|---|---|---|
| `reap_events()` | No | Drain both rings once, wake futures. Returns the CQE count |
| `wait_and_reap_events()` | Yes | Call from the executor's idle hook. Returns `ParkOutcome` |
| `has_pending_ops()` | No | Is any op in flight on this thread? |
| `ring_error()` | No | The lasting errno if the ring died, else `None` |
| `ParkOutcome` | - | How a park ended, see [3.3](#33-parkoutcome-what-the-executor-may-do-next) |

On an executor-driven thread, the reactor is the **only** code that
consumes CQEs. (The sync event loop and the blocking control-command
path reap on their own, but they do not run under an executor.) If the
executor sleeps somewhere else while ops are in flight, nothing will
wake it.

### 3.2 The park loop

```mermaid
flowchart TD
    A["wait_and_reap_events()"] --> B["reap queue ring + control ring"]
    B --> C{"any waker woken?"}
    C -->|yes| W(["return Woken"])
    C -->|no| D{"has_pending_ops()?"}
    D -->|no| N(["return NoPendingOps"])
    D -->|yes| E["wait_for_cqe():<br/>flush control SQEs, arm bridge,<br/>io_uring_enter(min 1, timeout 1 s,<br/>20 s while idle)"]
    E --> F{"result"}
    F -->|"Ok"| B
    F -->|"EINTR / EBUSY / EAGAIN"| B
    F -->|"ETIME"| S(["return SafetyTimeout"])
    F -->|"other errno"| G["ring_failed(errno)"]
    G --> X(["return RingFailed"])
```

One `io_uring_enter` call both **submits** the queued SQEs and **waits**
for a CQE. Under load, the thread makes almost no extra syscalls.

The FETCH commands are always in flight, so the kernel counts a parked
queue thread as waiting for I/O (iowait). By default, a busy queue keeps
the iowait boost that schedutil gives the CPU when the wait ends.
An idle queue waits with `IORING_ENTER_NO_IOWAIT` (Linux 6.15+):

| Queue state | Enters it when | Wait flag | Park timeout |
|---|---|---|---|
| busy | the next io-command CQE (a request) | none (iowait) | 1 s |
| idle | a park times out and every FETCH is armed | `NO_IOWAIT` | 20 s |

A park ends early when a ring op wakes a task. So a queue whose task
runs a ring timer more often than once a second, such as a periodic
flush, never becomes idle.

The loop counts woken **wakers**, not CQEs. Sentinel CQEs, orphan CQEs
and results for futures that were never polled wake nobody. They are not
progress.

### 3.3 `ParkOutcome`: what the executor may do next

| Outcome | Meaning | Executor may sleep on its own primitive? |
|---|---|---|
| `Woken` | At least one waker fired | **No**. Go back to the scheduler |
| `NoPendingOps` | No op in flight, no CQE can come | **Yes**. This is the only case |
| `SafetyTimeout` | 1 s (20 s while idle) passed, ops still in flight | **No**. Go back to the scheduler |
| `RingFailed` | The ring is dead for good | **No**. Wake the root so it can end |

Why not sleep after `Woken`? The woken waker may belong to a task that
already ended. Then nothing is runnable, but ops are still in flight. A
condvar sleep would hang.

The enum is `#[must_use]` and `#[non_exhaustive]`.

### 3.4 Reaping a ring

```mermaid
sequenceDiagram
    participant R as reap_queue_ring
    participant Ring as queue ring (RefCell)
    participant Slab as op slab (RefCell)
    participant IO as io.rs
    R->>Ring: borrow_mut
    R->>Slab: ublk_reap_and_wake: borrow_mut
    loop each CQE
        Slab->>Slab: classify_user_data, complete(key)
        Slab-->>R: per_cqe(cqe, is_io_cmd, orphaned)
        Note over R: CTRL_POLL_DATA: clear CTRL_POLL_ARMED<br/>io cmd: cmd_cnt += 1<br/>non-orphan ABORT: aborted = true
    end
    Slab-->>R: (count, WakerBatch)
    R->>Slab: release borrow
    R->>Ring: release borrow
    R->>IO: update_queue_state(cmd_cnt, aborted)
    R->>R: WakerBatch::wake_all()
```

Three details:

- **Empty CQ fast path.** `ublk_reap_and_wake` returns before it borrows
  the slab when the completion queue is empty. That is the common case
  on the pass before a sleep.
- **Wake after the borrows end.** A waker can run code inline. That code
  may drop an op, which borrows the slab and ring again. Waking inside
  the borrow would panic with a double borrow.
- **`WakerBatch`** holds the first waker inline. Only the second and
  later ones go into a thread-local spare `Vec`. A one-CQE reap touches
  no buffer.

`reap_ctrl_ring` is the same without the accounting.

### 3.5 Bridging the control ring

A thread can own both a queue ring and the control ring. It can sleep on
only one. The reactor sleeps on the queue ring and **bridges** the
control ring into it.

```mermaid
flowchart LR
    C["control ring<br/>(control command done)"] -->|"fd becomes readable"| P["PollAdd(ctrl_fd, POLLIN)<br/>in the queue ring,<br/>user_data = CTRL_POLL_DATA"]
    P -->|"CQE"| Q["queue ring wakes<br/>the sleeping thread"]
    Q --> R["reap_queue_ring sees CTRL_POLL_DATA:<br/>CTRL_POLL_ARMED = false"]
    R --> A["next wait_for_cqe re-arms the PollAdd"]
```

`wait_for_cqe` also flushes the control ring's SQEs before it sleeps. If
the queue SQ is full (FETCHes fill it at startup), it submits the SQ to
make room for the PollAdd. Only if that frees no slot is the PollAdd
skipped, and the park timeout bounds the wait. The ramdisk example uses
this setup.

If the thread has only a control ring, the reactor sleeps on that ring.
With no ring at all, `wait_for_cqe` returns `Timeout` at once.

### 3.6 The 1 s safety timeout

`PARK_SAFETY_SECS = 1`. CQEs should always wake the thread long before
this. The timeout is a backstop for two cases.

| Case | Why the timeout helps |
|---|---|
| The executor parked while it still had runnable work | Older Tokio did this at a `LocalSet` tick. At startup the FETCH CQEs could only come after those unpolled tasks ran. Returning once a second avoids the deadlock |
| A wake from another thread | It cannot interrupt `io_uring_enter`. It is seen at the next CQE, or at the timeout at the latest |

An idle queue waits 20 s instead (`PARK_IDLE_SECS`, as long as the sync
event loop). Its next request comes as a CQE, so a shorter wait would
only wake the thread. The startup case can't happen then: a queue is
idle only once every FETCH is armed. But a wake from another thread can
take up to 20 s.

A target with a frequent ring timer can set
`UblkFlags::UBLK_DEV_F_NO_IOWAIT` in `dev_flags` to keep a busy queue's
waits out of iowait too, at the cost of the schedutil boost. The
timeouts above don't change.

A queue thread always has FETCH commands in flight, so it is nearly
always asleep in `io_uring_enter`. If you need fast cross-thread
signals, go through the ring: poll an eventfd with `ops::poll_add` and
write to it.

### 3.7 When the ring dies

`io_uring_enter` results sort into three kinds:

| Errno | Kind | Action |
|---|---|---|
| `EINTR`, `EBUSY`, `EAGAIN` | Passing | Retry the wait |
| `ETIME` | Timeout | Return `SafetyTimeout` |
| anything else (`EBADF`, `EBADR`, `EOPNOTSUPP`, ...) | Lasting | `ring_failed(errno)` |

`ring_failed` acts differently the first time and later:

```mermaid
flowchart TD
    A["ring_failed(errno)"] --> S["RING_ERROR = errno<br/>(every time: ring_error() gives the latest)"]
    S --> B{"was RING_ERROR 0 before?<br/>(first error)"}
    B -->|yes| C["log the error"]
    C --> D["io::queue_ring_failed(errno):<br/>mark the queue stopping,<br/>if this thread serves one"]
    D --> E{"returns"}
    E -->|"Some(dev_id)"| F["ctrl::stop_dev_detached(dev_id)"]
    E -->|"None: no queue here,<br/>or UBLK_F_USER_RECOVERY"| G["stop nothing<br/>(recovery: a new daemon<br/>can recover the device)"]
    B -->|no| H["sleep 1 s<br/>(do not spin)"]
    F --> R(["return Failed, so RingFailed"])
    G --> R
    H --> R
```

`EBADR` is treated as lasting even though the kernel returns it once.
It means the kernel dropped a CQE, so some op will never end.

---

## 4. The executor contract (`executor.rs`)

### 4.1 The three traits

```mermaid
classDiagram
    class UblkSpawner {
        <<trait>>
        spawn_boxed(fut) TaskHandle
    }
    class UblkExecutor {
        <<trait>>
        new() Result~Self~
        block_on(fut) Output
        spawn(fut) TaskHandle
        run_io_tasks(dev, qid, io_task) Result
    }
    class UblkTask {
        <<trait>>
        poll(cx) Poll
        cancel(self)
    }
    class TaskHandle {
        inner: boxed UblkTask
        cancel()
    }
    UblkExecutor --|> UblkSpawner
    TaskHandle o-- UblkTask
    UblkRuntime ..|> UblkExecutor
    TokioTask ..|> UblkTask
```

| Item | Rule |
|---|---|
| `UblkSpawner` | Object-safe. The ambient spawner slot stores a `&dyn UblkSpawner` |
| `UblkTask` | A `Future<Output = ()> + Unpin`. Dropping it **detaches** the task. `cancel` asks for cancel |
| `TaskHandle` | Resolves to `()` on finish, cancel **or** panic. It is fused |
| `spawn_local` (free fn) | Spawns on the ambient spawner. Panics outside `block_on` |
| `with_ambient_spawner` | Sets the ambient spawner while a closure runs. Restores the previous one when the closure returns or unwinds |

A task that needs to report success or failure must use its own channel.
`TaskHandle` does not carry the result.

### 4.2 Liveness rules

Any `block_on` must follow these rules, or the thread can hang:

1. While ops may be in flight, park **only** through
   `reactor::wait_and_reap_events` (or poll `reap_events`).
2. Sleep on your own primitive (condvar, futex) **only** after
   `NoPendingOps`.
3. After `RingFailed`, wake the root future so it can see `ring_error()`
   and end.
4. Install the ambient spawner for the whole `block_on`.

### 4.3 The standard queue thread: `run_io_tasks`

`UblkExecutor::run_io_tasks` is the standard body of the queue closure
you pass to `run_target`. `run_target` does not call it itself; for
example, `examples/loop.rs` calls `UblkRuntime::run_io_tasks` in its
queue closure. Both `UblkRuntime` and custom executors get it for free.

```mermaid
flowchart TD
    A["Self::new()"] --> B["block_on"]
    B --> C["UblkQueue::new(qid)"]
    C --> D["for each tag in q.tags():<br/>rt.spawn one IoTask"]
    D --> E{"wait: all tasks done<br/>OR ring_error()"}
    D -.->|"a task fails<br/>(not QueueIsDown)"| X["inside IoTask, at once:<br/>q.fail_buffer_registration()<br/>dev.notify_queue_setup_failed()<br/>keep the first error"]
    X -.->|"waiting siblings end<br/>with QueueIsDown"| E
    E -->|"all done"| F["return first task error, or Ok"]
    E -->|"ring died"| G["return UringIOError(-errno)"]
    G --> H["leak executor + tasks (mem::forget),<br/>abandon queue cmd buffer,<br/>dev.note_tasks_leaked"]
    A -.->|"fails"| Z
    C -.->|"fails"| Z
    F --> Z{"error?"}
    H --> Z
    Z -->|yes| N["dev.notify_queue_setup_failed()<br/>(again: harmless)"]
    Z -->|no| OK(["done"])
    N --> OK
```

Notes:

- One `IoTask` per **owned** tag. With `io_threads_per_queue(n)`, each
  thread owns an interleaved slice of tags (`q.tags()`), or one
  contiguous block under `UBLK_DEV_F_SEQ_TAG_PARTITION`.
- It spawns with `rt.spawn`, not the ambient `spawn_local`. The library
  must not depend on something the compiler cannot check.
- **`IoTask` acts on a task error at once.** For any error but
  `QueueIsDown`, it logs it, keeps the first one, and calls
  `q.fail_buffer_registration()` and `dev.notify_queue_setup_failed()`.
  This must happen inside the task. If a task fails before every buffer
  is registered, its siblings wait on the registration semaphore
  forever, `block_on` never returns, and the call after it never runs.
  `fail_buffer_registration` wakes those siblings, and they end with
  `QueueIsDown`. The test `run_target_fails_fast_when_io_tasks_error`
  covers this.
- **Why leak on ring death?** The tasks own the IO buffers. The driver
  still holds their addresses, because FETCH commands stay armed until
  the ring fd closes at thread exit. Freeing them would be a
  use-after-free.
- **Why notify at all, and why twice?** `run_target` waits in
  `start_dev`, with no timeout, for every queue to register its buffers.
  A failed queue must tell it, or the whole daemon hangs. `IoTask` tells
  it for task errors. The call after `block_on` covers failures of
  `Self::new()` and `UblkQueue::new`. A second notification is
  harmless.

---

## 5. The Tokio runtime (`runtime.rs`)

### 5.1 How it is built

```rust
tokio::runtime::Builder::new_current_thread()
    .on_thread_park(park_hook)
    .build_local(tokio::runtime::LocalOptions::default())
```

| Choice | Effect |
|---|---|
| `LocalRuntime` | `!Send` tasks run straight on the runtime. No `LocalSet` |
| No `enable_io()` / `enable_time()` | Tokio has no IO or time driver. The ring is the only event source. `tokio::time` and `tokio::net` panic on these threads |
| `on_thread_park(park_hook)` | When Tokio has nothing to run, it calls the reactor |

Do not run a `tokio::task::LocalSet` inside `UblkRuntime`. Tokio does
not support it.

### 5.2 The park hook

Tokio calls `on_thread_park` and then sleeps on its own condvar. A CQE
cannot wake that condvar. So the hook must stop Tokio from sleeping
whenever ops are in flight.

```mermaid
sequenceDiagram
    participant Tok as Tokio scheduler
    participant H as park_hook
    participant Re as reactor
    participant G as RootGate
    Tok->>H: nothing runnable: on_thread_park
    H->>Re: wait_and_reap_events()
    Re-->>H: ParkOutcome
    alt NoPendingOps
        H-->>Tok: return (Tokio may sleep on condvar)
    else Woken / SafetyTimeout
        H->>G: kick() (wakes root, woken unchanged)
        H-->>Tok: return (root is runnable, so no condvar sleep)
    else RingFailed
        H->>G: woken = true, then kick()
        H-->>Tok: return (root polls the caller's future)
    end
    Tok->>Tok: run woken tasks + root, then park again
```

The tasks woken by the reactor go straight to Tokio's run queue, because
the hook runs inside the scheduler.

### 5.3 `RootGate`: kick or wake

The kick on every park keeps Tokio awake. But it wakes the `block_on`
root future. On a queue thread, the caller's future is the join over all
IO tasks. Polling it on every park is wasted work.

`RootGate` tells the two kinds of wake apart:

```
RootGate
+---------+---------------------------------------------------+
| woken   | AtomicBool: the caller's future was really woken  |
| root    | OnceLock<Waker>: Tokio's waker for the root       |
+---------+---------------------------------------------------+
```

| Call | Sets `woken`? | Wakes root? | Who calls it |
|---|---|---|---|
| `kick()` | No | Yes | The park hook, after each park |
| `Wake::wake()` | Yes | Yes | Anything the caller's future waits on |

The caller's future is polled with the gate as its waker. So a real wake
sets `woken`, and a kick does not.

### 5.4 Inside `block_on`

```mermaid
flowchart TD
    A["Tokio polls the root poll_fn"] --> B{"gate.root set?"}
    B -->|"no (first poll)"| C["store cx.waker() in gate.root,<br/>put gate in ROOT_GATE thread-local"]
    B -->|yes| D
    C --> D{"gate.woken?"}
    D -->|"no: only a kick"| P(["return Pending"])
    D -->|yes| E["woken = false"]
    E --> F["poll caller's future<br/>with the gate waker"]
    F --> O(["Ready or Pending"])
```

Details that matter:

- `woken` starts `true`, so the first poll always polls the caller's
  future.
- Load, then store `false`, in two steps. A wake that lands in between
  is still seen.
- The root waker is stored once and never compared again. Do not use
  `Waker::will_wake` here: it compares vtable addresses, which differ
  across codegen units. In release builds it returned `false` on every
  poll.
- `block_on` runs inside `with_ambient_spawner(self, ..)`, so
  `executor::spawn_local` works in any task.
- A `ClearGate` guard removes the gate from `ROOT_GATE` when `block_on`
  ends. It uses `try_with`, since the thread-local may be gone at
  thread exit.

### 5.5 Tasks and spawning

| API | Spawns on | Works outside `block_on`? |
|---|---|---|
| `UblkExecutor::spawn` / `UblkSpawner::spawn_boxed` | `self.rt.spawn_local` | Yes. The task starts at the next `block_on` |
| `executor::spawn_local` | Ambient spawner | No, panics |
| `tokio::task::spawn_local` | The runtime | Only while it runs |

Tasks belong to the runtime. They survive between `block_on` calls and
are dropped with the runtime.

`TokioTask` wraps a `JoinHandle` as a `UblkTask`:

| `UblkTask` need | `TokioTask` does |
|---|---|
| Detach on drop | `JoinHandle` already detaches |
| `cancel()` | `JoinHandle::abort()` |
| Resolve to `()` | `Ok` and `Err` both become `()`. A panic is logged first |

---

## 6. One IO, end to end

A `read_at` from an IO task, with `UblkRuntime`:

```mermaid
sequenceDiagram
    participant T as io task
    participant Op as op.rs (slab)
    participant Tok as Tokio
    participant H as park_hook
    participant Re as reactor
    participant K as kernel

    T->>Op: ops::read_at(): alloc entry, push SQE (user_data = key)
    T->>Op: .await: poll_single, no result, store waker
    T-->>Tok: Pending
    Tok->>H: nothing runnable: on_thread_park
    H->>Re: wait_and_reap_events()
    Re->>Re: reap: empty, ops pending
    Re->>K: io_uring_enter(submit SQEs, wait 1, timeout 1 s)
    K-->>Re: CQE(user_data = key, res)
    Re->>Op: ublk_reap_and_wake: store res, take waker
    Re->>T: wake_all(): task goes to Tokio run queue
    Re-->>H: Woken
    H->>H: RootGate::kick()
    H-->>Tok: return
    Tok->>T: poll task
    T->>Op: poll_single: Ready(res, buffer), reclaim entry
```

The SQE is pushed at step 1 but sent to the kernel only at the
`io_uring_enter` call. All SQEs pushed since the last park go in that
one syscall.

---

## 7. Pitfalls and design rules

| Rule | What goes wrong if you break it |
|---|---|
| Park only in the reactor while ops are in flight | The thread sleeps where no CQE can wake it. It hangs |
| Re-enter the scheduler after `Woken` too | Same hang, when the woken task had already ended |
| Wake wakers only after all `RefCell` borrows end | Double-borrow panic when a waker drops an op inline |
| Keep op futures on their own thread | They are `!Send`. The key would point into another thread's slab |
| Raw-pointer ops: keep memory alive until the CQE | The kernel writes into freed memory, even if the future was dropped |
| Multi-CQE SQEs only through `MultiOp` helpers | Later CQEs are dropped, and a debug assert fires |
| Pick sentinels from `>= u64::MAX - 15` | The reaper would treat it as a slab key |
| No raw target-bit SQEs on an executor thread | The reactor drops their CQEs and `has_pending_ops()` ignores them, so the executor can sleep while one is in flight |
| Push `IOSQE_IO_LINK` partners in one poll, with no `.await` between | The library pushes its own SQEs on the queue ring (the bridge `PollAdd`, `ASYNC_CANCEL`); one can land inside your chain. An SQ flush between linked SQEs also splits the chain |
| No `LocalSet` inside `UblkRuntime` | Not supported by Tokio |
| Cross-thread signal to a queue thread | Up to 1 s latency, 20 s while the queue is idle. Use an eventfd + `ops::poll_add` |
| Use `Waker::will_wake` only as a hint | It can return `false` for the same waker, since vtables differ across codegen units. `op.rs` uses it to skip a clone. Never use it to decide whether a waker changed |

---

## 8. Writing your own executor integration

Turn off the `tokio` feature. Then either implement `UblkExecutor` (and
`UblkSpawner`, `UblkTask`) for your executor, or drive the reactor from a
hand-rolled loop like this one:

```rust
use libublk::reactor::{wait_and_reap_events, ParkOutcome};

while !all_tasks_finished() {
    while executor_has_runnable_tasks() {
        run_runnable_tasks();
    }
    match wait_and_reap_events() {
        // Go back to the scheduler: this call is the only CQE consumer.
        ParkOutcome::Woken | ParkOutcome::SafetyTimeout => {}
        // No CQE can come: sleeping on another primitive is safe.
        ParkOutcome::NoPendingOps => park_on_own_primitive(),
        // The ring is dead; the device is being stopped. End the tasks.
        ParkOutcome::RingFailed => break,
        _ => {}
    }
}
```

Checklist:

- [ ] Park only through the reactor while ops are in flight.
- [ ] Sleep on your own primitive only after `NoPendingOps`.
- [ ] On `RingFailed`, poll the root so it can check `ring_error()`.
- [ ] Install `with_ambient_spawner` for the whole `block_on`.
- [ ] Make `UblkTask` detach on drop. If the native handle cancels on
      drop (smol's `Task` does), detach it in your `Drop`.

`runtime.rs` is this same pattern applied to Tokio. Use it as the
reference implementation.

---

## 9. Where to read next

| Topic | Where |
|---|---|
| Overview of libublk, request flow, buffers | [framework.md](framework.md) |
| Reactor and `user_data` summary | [developer.md, 3.1 and 3.2](developer.md#31-inside-the-reactor) |
| Failure handling across the device | [developer.md, 5.1](developer.md#51-when-things-fail) |
| Real use of the runtime | `examples/loop.rs`, `examples/ramdisk.rs` (control + IO on one thread), `examples/batch.rs` |
| Tests that pin the rules down | `src/reactor.rs` tests (safety timeout, dead ring, full queue SQ), `src/runtime.rs` tests (gate, ring death, `run_target` fail-fast) |
