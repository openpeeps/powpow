# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## This module implements the core event loop and timer wheel. It can be used to build custom event-driven
## applications or as the foundation for higher-level abstractions like HTTP servers, WebSocket servers, etc.
##
## The loop uses a hierarchical timer wheel for efficient timer management, and supports edge-triggered I/O events.
## The API is designed to be minimal and efficient, with a focus on low-latency event handling and minimal overhead.
##
## Two backends share this single module, selected at compile time:
##   - readiness (default): `epoll` (Linux), `kqueue` (macOS/BSD), `iocp` (Windows), `poll` (fallback)
##   - submission (opt-in, Linux): io_uring (`when iouEnabled`), driven by operation completions.
## The timer wheel, deferred calls, posts, observers and idle handlers are identical in both.

import std/[tables, deques, sets, monotimes, times, bitops, sequtils, locks]
when defined(threads):
  import std/threads
import ./types
import ./net/common
export types

when iouEnabled:
  import std/posix
  import ./io/uring
  export uring
else:
  import ./platform
  export platform
  when defined(windows):
    proc closesocket(s: int): cint {.importc: "closesocket", stdcall, dynlib: "ws2_32.dll".}
  else:
    import std/posix

const
  WheelSlots = 256
  WheelLevels = 4
  MaxTimerBatch = 256
  MaxIdleBatch = 64
  MaxBufPoolSize = 1024

when iouEnabled:
  proc eventfd(initval: cuint, flags: cint): cint {.
    importc: "eventfd", header: "<sys/eventfd.h>".}
  const EFD_NONBLOCK = 0x800

  const
    WatcherTokenTag = 1'u64 shl 63        # completion is an fd watcher (POLL_ADD)
    WritabilityTokenTag = 1'u64 shl 62    # completion is a one-shot writability poll

  when defined(powpowBufferSelect):
    const
      ReadBufGroupSize = 512   # buffers in the shared multishot read group
      ReadBufBgid* = 1'u16

# ── Timer wheel types ────────────────────────────────────────────────────────

type
  TimerNode = ref TimerNodeObj
  TimerNodeObj = object
    id:       TimerId
    deadline: int64
    interval: int64
    delayMs:  int64
    callback: TimerCallback
    cancelled: bool
    paused:   bool
    next:     TimerNode

# ── Watcher ──────────────────────────────────────────────────────────────────

type
  FdWatcher* = ref object
    fd*:            int
    events*:        set[EventType]
    callback*:      FdCallback
    edgeTriggered*: bool
    when iouEnabled:
      token:          uint64   # io_uring POLL_ADD user_data
      queued:         bool     # waiting in rearmQueue for an SQE slot
    gen:            int
    alive:          bool

  Observer* = ref object
    varPtr*:  ptr uint64
    lastVal:  uint64
    cb*:      ObserverCallback
    alive:    bool

  RawNode = object
    ## Unmanaged MPSC queue node for `postRaw`. Lives in shared-heap memory
    ## (`allocShared`) so any thread can allocate, link and free it — Nim
    ## managed heaps are per-thread, and a worker-side `seq.add` realloc of a
    ## loop-owned queue frees/allots the wrong thread's heap (verified
    ## use-after-join heap corruption). Never touch the payload here; the
    ## loop-thread callback owns its interpretation.
    next: ptr RawNode
    cb:   RawCallback
    data: pointer

  LoopStats* = object
    ## Value-copy snapshot of loop activity. Counters only move when
    ## compiled with `-d:powpowEnableMetrics`; otherwise they stay zero
    ## and every increment compiles out (zero hot-path overhead).
    polls*:            uint64
    eventsTotal*:      uint64
    eventsRead*:       uint64
    eventsWrite*:      uint64
    eventsError*:      uint64
    eventsHup*:        uint64
    timersAdded*:      uint64
    timersFired*:      uint64
    timersCancelled*:  uint64
    deferredRun*:      uint64
    postedRun*:        uint64
    wakes*:            uint64
    watcherPoolHits*:  uint64
    watcherPoolAllocs*: uint64
    bufPoolHits*:      uint64
    bufPoolAllocs*:    uint64
    parserPoolHits*:   uint64
    parserPoolAllocs*: uint64
    reqPoolHits*:      uint64
    reqPoolAllocs*:    uint64
    resPoolHits*:      uint64
    resPoolAllocs*:    uint64
    sessPoolHits*:     uint64
    sessPoolAllocs*:   uint64
    tcpConnPoolHits*:  uint64
    tcpConnPoolAllocs*: uint64

template bumpStat*(loop, field: untyped) =
  ## Increment a `LoopStats` counter only under `-d:powpowEnableMetrics`.
  ## No-op otherwise, so production builds keep zero overhead.
  when defined(powpowEnableMetrics):
    inc loop.stats.field

when iouEnabled:
  type OpCallback* = proc(token: uint64, res: int32, flags: uint32) {.closure.}

# ── Loop ─────────────────────────────────────────────────────────────────────

type
  Loop* = ref object
    when iouEnabled:
      ring:        Ring
      wakeFd:      cint
      wakeToken:   uint64
      wakeArmed:   bool
      timeoutToken: uint64
      timeoutPending: bool
      timeoutDeadline: int64
      timeoutTs:   KernelTimespec
      nextToken:   uint64
      opVals:      seq[OpCallback]  # slot i holds the in-flight completion cb (nil = free)
      opGens:      seq[uint32]      # slot generation; token = gen shl 32 | idx
      opFree:      seq[int]         # stack of free slot indices
      watcherTokens: Table[uint64, int]
      writabilityHooks: seq[proc(fd: int) {.closure.}]
      writabilityTokens: Table[uint64, int]
      takeoverCbs: Table[int, proc() {.closure.}]
      rearmQueue:  seq[FdWatcher]
      reaped:      int
      zcFailed*:   bool   # SEND_ZC op returned -EINVAL/-EOPNOTSUPP: disable it
      sendZcFixedBuf*: ptr UncheckedArray[byte]  # registered buffer for SEND_ZC_FIXED
      sendZcFixedSize*: int
      sendZcFixedBusy*: bool   # a SEND_ZC_FIXED op references the buffer
      when defined(powpowBufferSelect):
        bufGroup:     ptr UncheckedArray[byte]   # shared multishot read buffers
        bufGroupSize: int
        bufGroupCount: int
    else:
      platform*:   Platform
    fdWatchers:    seq[FdWatcher]  # live watchers indexed by fd (nil = none)
    nextGen:       int
    wheel:         array[WheelLevels, array[WheelSlots, TimerNode]]
    wheelBase:     int64
    totalTimers:   int
    nextTimerId:   int
    cancelled:     HashSet[TimerId]
    deferred:      Deque[Callback]
    microtasks:    Deque[Callback]  # loop-thread continuations, drained first
    maxMicrotasksPerTurn*: int      # bound per drain; overflow waits for next turn
    maxDeferredPerTurn*: int        # >0 caps callbacks per deferred drain (0 = unlimited)
    maxPostedPerTurn*: int          # >0 caps callbacks (raw+seq) per posted drain (0 = unlimited)
    slowThresholdMs*: int64         # >0 enables slow-callback reporting
    slowCb*:       proc(name: string, elapsedMs: int64) {.closure.}
    lagThresholdMs*: int64          # >0 enables loop-lag reporting
    lagCb*:      proc(lagMs: int64) {.closure.}
    lastLagMs:   int64              # lag of the last finite blocking wait
    maxLagMs:    int64              # worst finite-wait lag since creation
    idleCbs:       Table[int, Callback]
    nextIdleId:    int
    deadCount:     int
    liveWatchers:  int   # alive fd watchers; 0 means the selector has nothing to report
    deadFds:       seq[int]
    fdWatcherPool: seq[FdWatcher]
    running:       bool
    stopFlag:      bool
    bufPool*:      seq[ptr UncheckedArray[byte]]
    occBits:       array[4, array[4, uint64]]  # 256 bits per level for bitmap-accelerated lookup
    nextDead:      int64                       # Earliest timer deadline across all levels
    timerMap:      Table[TimerId, TimerNode]    # TimerId → TimerNode lookup for pause/resume
    pausedList:    seq[TimerNode]               # Timers removed from wheel while paused
    observers:     seq[Observer]                # Variable observers polled each loop
    obsDead:       int
    dns*:          ref RootObj                  # optional DNS resolver context (net/dns)
    sigSource*:    ref RootObj                  # optional OS signal source (signal.nim)
    cleanupCbs:    seq[Callback]                # invoked from close(), for sub-systems
      ## that own loop-thread state (e.g. the DNS resolver) and need to free it
      ## when the loop shuts down.
    turnEndCbs:    seq[Callback]                # run at the end of every poll()
      ## turn, after I/O callbacks and timers (e.g. the H2 send-staging
      ## flush in proto/http2conn). Idempotent callbacks only.
    turnHookTags:  HashSet[string]              # dedupe tags for addTurnEndHook
    closed*:       bool                         # set once close() runs
    stats*:        LoopStats                    # activity counters (gated)
    postedLock:    Lock                         # guards postedCbs + postedHead/Count
    postedCbs:     seq[Callback]                # loop-thread posts (managed closures)
    postedHead:   ptr RawNode                  # MPSC stack of unmanaged postRaw nodes
    postedCount*: int                          # queued raw nodes (under postedLock)
    ownerThread:   int                          # id of the creating thread (-1 w/o threads)
      ## Set to the creating thread's id so higher layers (e.g. WebSocket sends)
      ## can detect calls from other threads and defer them to the loop via
      ## `postToLoop` instead of racing the loop thread's connection state.

  AsyncHandle* = ref object
    ## Cancellable handle for a cross-thread `callSoonThreadsafe` post.
    ## `cancel` is best-effort: if the callback already ran it has no effect.
    loop*:      Loop
    cancelled*: bool
    fired*:     bool

  LoopInfo* = object
    ## Point-in-time inspector snapshot. Cheap counts only, safe to call
    ## from the loop thread at any time.
    timers*:    int
    paused*:    int
    fdsAlive*:  int
    fdsSlots*:  int
    deferred*:  int
    microtasks*: int
    posted*:    int
    observers*: int
    idle*:      int
    turnEnd*:   int
    nextDeadlineMs*: int64  # ms until next timer, -1 when none
    lagMs*:     int64  # lag of last finite blocking wait (0 = on time/none)
    maxLagMs*:  int64  # worst finite-wait lag since loop creation
    running*:   bool
    stopped*:   bool
    closed*:    bool

# ── Timer wheel helpers ──────────────────────────────────────────────────────

when defined(macosx):
  # std/monotimes' getMonoTime() re-derives the clock frequency on *every* call:
  # it reads mach_absolute_time() and then mach_timebase_info(). The timebase is
  # constant for the process lifetime, so read it once at module init and keep
  # only the mach_absolute_time() read on the hot path (~3 ns/call cheaper;
  # monoMs() runs at least once per poll iteration). `clock_gettime(CLOCK_
  # MONOTONIC)` was measured slower than both (65 vs 29 ns) because of the libc
  # wrapper, so it is not the replacement here.
  type MachTimebaseInfoData {.pure, final,
      importc: "mach_timebase_info_data_t",
      header: "<mach/mach_time.h>".} = object
    numer, denom: int32

  proc mach_absolute_time(): int64 {.importc, header: "<mach/mach.h>".}
  proc mach_timebase_info(info: var MachTimebaseInfoData) {.importc,
      header: "<mach/mach_time.h>".}

  let monoTimebase = block:
    var info: MachTimebaseInfoData
    mach_timebase_info(info)
    info

  # mach_timebase_info can fail (nonzero denom is the success signal) —
  # e.g. under some sanitizer runtimes it leaves the struct zeroed, which
  # would divide by zero in monoMs. Fall back to std/monotimes there.
  let monoUseMach = monoTimebase.denom != 0

proc monoMs*(): int64 {.inline.} =
  when defined(macosx):
    if monoUseMach:
      (mach_absolute_time() * monoTimebase.numer.int64) div
        monoTimebase.denom.int64 div 1_000_000
    else:
      getMonoTime().ticks div 1_000_000
  else:
    getMonoTime().ticks div 1_000_000

var pollNowMs* {.threadvar.}: int64
  ## Monotonic clock sampled once per `poll` iteration (refreshed again after
  ## the blocking wait). Per-request stamps (e.g. HTTP keep-alive idle marks)
  ## read this instead of paying a `clock_gettime` VDSO call each — timeout
  ## granularity is already far coarser (200 ms sweep), so per-iteration
  ## quantization is unobservable. Zero outside a running loop (unit tests);
  ## readers must fall back to `monoMs()` then.
var pollWallSec* {.threadvar.}: int64
  ## Wall-clock Unix seconds, same sampling contract as `pollNowMs`. Backs the
  ## cached HTTP Date header: at most one poll iteration (<- typically ~1 ms)
  ## stale, far below the header's 1-second resolution.
var wallBaseSec {.threadvar.}: int64   ## wall clock at the last anchor refresh
var monoBaseMs {.threadvar.}: int64    ## monoMs() at that refresh

proc sampleWallClock(now: int64) {.inline.} =
  ## Refresh `pollWallSec` from `now` without calling `gettimeofday()` on every
  ## poll iteration: derive it from the monotonic clock instead, and re-read the
  ## wall clock once per second of monotonic time so a clock step is picked up
  ## within a second rather than persisting for the process lifetime. Cheaper
  ## than the direct call because `getTime()` is a libc call per iteration and
  ## only one reader (the cached HTTP Date) exists, at 1-second resolution.
  if wallBaseSec == 0 or now - monoBaseMs >= 1000:
    wallBaseSec = getTime().toUnix()
    monoBaseMs = now
  pollWallSec = wallBaseSec + (now - monoBaseMs) div 1000

# ── io_uring helpers ─────────────────────────────────────────────────────────

when iouEnabled:
  proc maskOf(events: set[EventType]): int =
    if Read in events:  result = result or uring.POLLIN
    if Write in events: result = result or uring.POLLOUT
    result = result or uring.POLLRDHUP

  proc eventsOf(mask: int): set[EventType] =
    if (mask and uring.POLLIN) != 0:  result.incl Read
    if (mask and uring.POLLOUT) != 0: result.incl Write
    if (mask and uring.POLLERR) != 0: result.incl Error
    if (mask and (uring.POLLHUP or uring.POLLRDHUP)) != 0: result.incl Hup

  proc drainWake(loop: Loop) =
    var val: uint64
    discard posix.read(loop.wakeFd, addr val, 8)

  proc wake*(loop: Loop) {.inline.} =
    var val: uint64 = 1
    discard posix.write(loop.wakeFd, addr val, 8)

# ── io_uring submission helpers ──────────────────────────────────────────────

when iouEnabled:
  proc getOpSqe*(loop: Loop): ptr IoUringSqe {.gcsafe.} =
    ## Claim an SQE slot for a submitted operation (no completion callback yet).
    ## Returns nil when the SQ ring is full.
    loop.ring.getSqe()

  proc allocOpSlot(loop: Loop): int {.inline, gcsafe.} =
    ## Pop a free completion slot, growing the tables when empty. In-flight ops
    ## are bounded by the SQ ring size, so growth happens at most a few times
    ## per loop lifetime and the steady state allocates nothing.
    if loop.opFree.len == 0:
      let old = loop.opVals.len
      let add = max(256, old)
      loop.opVals.setLen(old + add)
      loop.opGens.setLen(old + add)
      for i in countdown(old + add - 1, old):
        loop.opFree.add(i)
    result = loop.opFree.pop()

  proc commitOp*(loop: Loop, sqe: ptr IoUringSqe, onDone: OpCallback): uint64 {.gcsafe, inline.} =
    ## Assign `user_data` to a claimed SQE and register its completion callback.
    ## `onDone` is stored, never invoked here, so this is GC-safe. The token
    ## encodes slot + generation (`gen shl 32 | idx`), so stale completions
    ## from a previous slot lifecycle never match — the same guarantee the
    ## old monotonic Table keys gave. Generations stay below bit 62 so op
    ## tokens can never collide with the watcher/writability tag bits.
    let idx = loop.allocOpSlot()
    var gen = loop.opGens[idx] + 1
    if gen == 0 or gen >= 0x40000000'u32:
      gen = 1
    loop.opGens[idx] = gen
    loop.opVals[idx] = onDone
    let token = (gen.uint64 shl 32) or idx.uint64
    sqe.userData = token
    result = token

  proc submitOp*(loop: Loop, prep: proc(sqe: ptr IoUringSqe) {.closure.},
                 onDone: OpCallback): uint64 =
    ## Submit an arbitrary operation. `prep` fills the SQE (opcode/fd/addr/len/
    ## opFlags); `user_data` and the completion callback are managed here.
    ## Returns 0 when the SQ ring is full (caller must defer and retry).
    let sqe = loop.ring.getSqe()
    if sqe == nil:
      return 0
    let idx = loop.allocOpSlot()
    var gen = loop.opGens[idx] + 1
    if gen == 0 or gen >= 0x40000000'u32:
      gen = 1
    loop.opGens[idx] = gen
    loop.opVals[idx] = onDone
    let token = (gen.uint64 shl 32) or idx.uint64
    prep(sqe)
    sqe.userData = token
    result = token

  proc cancelOp*(loop: Loop, token: uint64) {.gcsafe.} =
    ## Best-effort cancellation of an in-flight op identified by its token.
    if token == 0: return
    let sqe = loop.ring.getSqe()
    if sqe == nil: return
    inc loop.nextToken
    sqe.opcode = IORING_OP_ASYNC_CANCEL.uint8
    sqe.paddr = token
    sqe.userData = loop.nextToken

  proc syncCancelOp*(loop: Loop, token: uint64) {.gcsafe.} =
    ## Cancel an in-flight op synchronously (IORING_REGISTER_SYNC_CANCEL,
    ## kernel >= 5.19), falling back to the async cancel when the register op
    ## is unsupported. The synchronous form is required when a watcher takes
    ## over a multishot buffer-select connection: the async cancel races the
    ## still-armed RECV, which could swallow bytes the watcher is meant to
    ## read (see the WebSocket upgrade path).
    if token == 0: return
    if not loop.ring.syncCancel(token):
      loop.cancelOp(token)

  proc armWake(loop: Loop) {.gcsafe.} =
    if loop.wakeArmed: return
    let sqe = loop.ring.getSqe()
    if sqe == nil: return
    sqe.opcode = IORING_OP_POLL_ADD.uint8
    sqe.fd = loop.wakeFd
    if loop.ring.isFixedFd(loop.wakeFd):
      sqe.flags = IOSQE_FIXED_FILE.uint8
    sqe.opFlags = uring.POLLIN.uint32
    sqe.userData = loop.wakeToken
    loop.wakeArmed = true

  proc armTimeout(loop: Loop, ms: int): bool {.gcsafe.} =
    ## Arm (or reuse) a kernel timeout that fires in `ms`. Returns true when the
    ## loop now has a live timeout in the kernel it can block on, false when no
    ## SQE slot was available (ring full) and the caller must NOT block.
    let deadline = monoMs() + ms.int64
    if loop.timeoutPending and loop.timeoutDeadline <= deadline:
      # The armed timeout fires no later than the requested deadline; reusing it
      # avoids a cancel-rearm per poll (each cancel completion wakes enter early
      # and would make the loop spin instead of sleeping).
      return true
    let sqe = loop.ring.getSqe()
    if sqe == nil:
      # Ring full: keep the existing timeout armed (it still fires no later than
      # its original deadline) so the loop is never left with no timeout in the
      # kernel. State stays consistent — no op is orphaned.
      return loop.timeoutPending
    if loop.timeoutPending:
      loop.cancelOp(loop.timeoutToken)
    loop.timeoutTs.tvSec = (ms div 1000).int64
    loop.timeoutTs.tvNsec = ((ms mod 1000) * 1_000_000).int64
    inc loop.nextToken
    loop.timeoutToken = loop.nextToken
    loop.timeoutDeadline = deadline
    sqe.opcode = IORING_OP_TIMEOUT.uint8
    sqe.paddr = cast[uint64](addr loop.timeoutTs)
    sqe.len = 1
    sqe.opFlags = 0
    sqe.userData = loop.timeoutToken
    loop.timeoutPending = true
    true

  proc flushQueued(loop: Loop) =
    ## Re-arm watchers/wake whose one-shot polls completed, claiming SQE slots
    ## for them. Does NOT submit: the single blocking `io_uring_enter` in
    ## `poll()` submits every queued SQE (re-arms + ops + timeout) in one call.
    var i = 0
    while i < loop.rearmQueue.len:
      let sqe = loop.ring.getSqe()
      if sqe == nil: break
      let w = loop.rearmQueue[i]
      loop.rearmQueue.del(i)
      if w.alive:
        sqe.opcode = IORING_OP_POLL_ADD.uint8
        sqe.fd = w.fd.cint
        sqe.opFlags = maskOf(w.events).uint32
        sqe.userData = w.token
        w.queued = false
      else:
        loop.watcherTokens.del(w.token)
    loop.armWake()

  proc submitNow*(loop: Loop) {.gcsafe.} =
    ## Submit all queued SQEs to the kernel without waiting. Used by higher
    ## layers (e.g. UDP send) that must guarantee an operation is in flight
    ## before the caller can tear the resource down. Pending fixed-file slot
    ## updates are flushed first so any op referencing a freshly-registered fd
    ## is ordered after its slot is live.
    loop.ring.flushFixedFiles()
    discard loop.ring.submit(0, 0)

  when defined(powpowBufferSelect):
    proc deferCall*(loop: Loop, cb: Callback) {.inline, gcsafe.}
      ## Forward: defined in the deferred-calls section below.

    proc provideBuffers(loop: Loop, nbufs: int, base: pointer,
                        bufLen: int, bgid: uint16) {.gcsafe.} =
      ## Queue an IORING_OP_PROVIDE_BUFFERS op (one SQE adds `nbufs` contiguous
      ## buffers of `bufLen` bytes to group `bgid`). Submission happens with the
      ## rest of the pending SQEs; if the ring is full the op is deferred.
      let sqe = loop.ring.getSqe()
      if sqe == nil:
        loop.deferCall(proc() =
          loop.provideBuffers(nbufs, base, bufLen, bgid))
        return
      sqe.opcode = IORING_OP_PROVIDE_BUFFERS.uint8
      sqe.fd = nbufs.int32
      sqe.paddr = cast[uint64](base)
      sqe.len = bufLen.uint32
      sqe.setBufGroup(bgid)

    proc bufferSelectEnabled*(loop: Loop): bool {.inline, gcsafe.} =
      ## True when the shared provided-buffer group is active (opt-in via
      ## `-d:powpowBufferSelect` and a kernel that supports multishot recv).
      loop.bufGroup != nil

    proc readBufAt*(loop: Loop, bufId: int): ptr UncheckedArray[byte] {.inline.} =
      ## Address of buffer `bufId` in the shared read group (0-based).
      cast[ptr UncheckedArray[byte]](cast[int](loop.bufGroup) + bufId * loop.bufGroupSize)

    proc recycleReadBuf*(loop: Loop, bufId: int) {.gcsafe.} =
      ## Return a consumed read buffer to the ring so an armed multishot RECV can
      ## select it again. Fire-and-forget: no completion callback is needed.
      loop.provideBuffers(1, cast[pointer](loop.readBufAt(bufId)),
                          loop.bufGroupSize, ReadBufBgid)

  proc registerFixedFd*(loop: Loop, fd: int): bool {.gcsafe.} =
    ## Install `fd` into the ring's fixed-file table (slot[fd] = fd). The
    ## update is deferred and flushed with the rest of the iteration's slot
    ## updates right before the next submit. Returns true when the fd is now
    ## eligible for IOSQE_FIXED_FILE ops.
    loop.ring.markFixedFileDirty(fd, fd.cint)

  proc unregisterFixedFd*(loop: Loop, fd: int) {.gcsafe.} =
    ## Clear slot[fd] in the fixed-file table. Must run before `close(fd)` so
    ## the fd number is still owned while the slot is cleared (avoids a reuse
    ## race where a fresh connection grabs the same number before we release
    ## the slot).
    discard loop.ring.markFixedFileDirty(fd, -1)

  proc supportsOp*(loop: Loop, opcode: int): bool {.inline, gcsafe.} =
    ## True when the kernel probe reports `opcode` as supported (or the probe
    ## was unavailable and a permissive default is used).
    loop.ring.supports(opcode)

  proc hasFeature*(loop: Loop, feat: uint32): bool {.inline, gcsafe.} =
    ## True when the ring advertises the IORING_FEAT_* bit `feat`.
    loop.ring.hasFeature(feat)

  proc probeAuthoritative*(loop: Loop): bool {.inline, gcsafe.} =
    ## True when IORING_REGISTER_PROBE succeeded, so the per-opcode support
    ## bitmap (rather than the permissive fallback) is authoritative.
    loop.ring.probed

  proc markShutdownVerified*(loop: Loop) {.inline, gcsafe.} =
    ## Record that an IORING_OP_SHUTDOWN op completed successfully; later
    ## SHUTDOWN ops may submit with IOSQE_CQE_SKIP_SUCCESS (no CQE).
    loop.ring.shutdownState = uring.shutdownVerified

  proc markShutdownFailed*(loop: Loop) {.inline, gcsafe.} =
    ## Record that the kernel rejects IORING_OP_SHUTDOWN; graceful close must
    ## always fall back to the sockShutdown(2) syscall.
    loop.ring.shutdownState = uring.shutdownFailed

  proc shutdownVerified*(loop: Loop): bool {.inline, gcsafe.} =
    ## True when IORING_OP_SHUTDOWN is known to work on this ring and may be
    ## submitted with IOSQE_CQE_SKIP_SUCCESS.
    loop.ring.shutdownState == uring.shutdownVerified

  proc shutdownFailed*(loop: Loop): bool {.inline, gcsafe.} =
    ## True when the kernel rejected IORING_OP_SHUTDOWN.
    loop.ring.shutdownState == uring.shutdownFailed

  proc pendingSubmit*(loop: Loop): uint32 {.inline, gcsafe.} =
    ## Number of SQEs claimed but not yet submitted (for callers that must not
    ## monopolize the ring, e.g. the accept batch reserving timeout space).
    loop.ring.pendingSubmit()

  proc ringEntries*(loop: Loop): uint32 {.inline, gcsafe.} =
    ## Size of the submission ring (number of SQE slots).
    loop.ring.entries.uint32

  proc zcEnabled*(loop: Loop): bool {.inline, gcsafe.} =
    ## True when IORING_OP_SEND_ZC may be used for large writes: opt-in via
    ## `-d:powpowSendZc`, the kernel probe says the opcode exists, and no
    ## previous SEND_ZC op failed with an unsupported error.
    (when defined(powpowNoSendZc): false else: true) and
      not loop.zcFailed and loop.supportsOp(uring.IORING_OP_SEND_ZC)

  proc zcFixedEnabled*(loop: Loop): bool {.inline, gcsafe.} =
    ## True when SEND_ZC_FIXED can be used right now: a per-loop registered
    ## send buffer exists and is not referenced by an in-flight op. Only one
    ## SEND_ZC_FIXED can be outstanding per loop (single shared buffer).
    loop.sendZcFixedBuf != nil and not loop.sendZcFixedBusy

  proc registerBuffers*(loop: Loop, iovecs: ptr IOVec, count: int): bool {.gcsafe.} =
    ## Register `count` buffers with the ring so fixed ops (READ_FIXED/
    ## WRITE_FIXED/SEND_ZC_FIXED) reference them by index.
    loop.ring.registerBuffers(iovecs, count)

  proc unregisterBuffers*(loop: Loop): bool {.gcsafe.} =
    ## Release the registered buffer table.
    loop.ring.unregisterBuffers()

  proc registerBuffersUpdate*(loop: Loop, offset: int, iov: ptr IOVec): bool {.gcsafe.} =
    ## Replace the registered buffer at slot `offset` with `iov`.
    loop.ring.registerBuffersUpdate(offset, iov)

  proc buffersRegistered*(loop: Loop): bool {.inline, gcsafe.} =
    ## True when a buffer table is currently registered with the ring.
    loop.ring.buffersRegistered

  proc ringFdRaw*(loop: Loop): cint {.inline, gcsafe.} =
    ## The raw io_uring fd (advanced/low-level use, e.g. diagnostics).
    loop.ring.ringFd

# ── Lifecycle ────────────────────────────────────────────────────────────────

proc newLoop*(entries = 4096): Loop =
  result = Loop(
    fdWatchers:  newSeq[FdWatcher](256),
    nextGen:     1,
    wheelBase:   monoMs(),
    totalTimers: 0,
    nextTimerId: 0,
    cancelled:   initHashSet[TimerId](1024),
    deferred:    initDeque[Callback](16),
    microtasks:   initDeque[Callback](16),
    maxMicrotasksPerTurn: 512,
    maxDeferredPerTurn: 0,
    maxPostedPerTurn: 0,
    slowThresholdMs: 0,
    slowCb:       nil,
    lagThresholdMs: 0,
    lagCb:       nil,
    lastLagMs:   0,
    maxLagMs:    0,
    idleCbs:     initTable[int, Callback](),
    nextIdleId:  0,
    deadCount:   0,
    liveWatchers: 0,
    deadFds:     newSeqOfCap[int](16),
    fdWatcherPool: newSeqOfCap[FdWatcher](16),
    running:     false,
    stopFlag:    false,
    bufPool:     newSeqOfCap[ptr UncheckedArray[byte]](16),
    occBits:     [default array[4, uint64], default array[4, uint64],
                  default array[4, uint64], default array[4, uint64]],
    nextDead:    int64.high,
    timerMap:    initTable[TimerId, TimerNode](1024),
    pausedList:  newSeqOfCap[TimerNode](16),
    observers:   newSeqOfCap[Observer](16),
    obsDead:     0,
    dns:         nil,
    sigSource:   nil,
    cleanupCbs:  @[],
    closed:      false,
    postedCbs:   @[],
    postedHead:  nil,
    postedCount: 0,
    ownerThread: (when defined(threads): cast[int](getThreadId()) else: -1),
  )
  initLock(result.postedLock)
  when iouEnabled:
    result.ring = initRing(entries)
    # Preallocate the per-op completion slots so the hot path never allocates
    # after warmup (slot pop/push moves no memory, unlike a Table rehash).
    result.opVals = newSeq[OpCallback](1024)
    result.opGens = newSeq[uint32](1024)
    result.opFree = newSeqOfCap[int](1024)
    for i in countdown(1023, 0):
      result.opFree.add(i)
    result.watcherTokens = initTable[uint64, int](1024)
    result.writabilityTokens = initTable[uint64, int](64)
    result.takeoverCbs = initTable[int, proc() {.closure.}](64)
    discard result.ring.registerProbe()
    result.wakeFd = eventfd(0, EFD_NONBLOCK)
    if result.wakeFd < 0:
      raise newException(OSError, "powpow io_uring: eventfd() failed for wake")
    discard result.ring.registerFixedFiles(result.wakeFd)
    inc result.nextToken
    result.wakeToken = result.nextToken
    result.armWake()
    discard result.ring.submit(0, 0)
    when defined(powpowSendZcFixed):
      # A per-loop registered buffer backing SEND_ZC_FIXED: copy the payload
      # here once, then reference it by buf_index — no per-op page pinning.
      if result.ring.supports(uring.IORING_OP_SEND_ZC):
        const SendZcFixedSize = when defined(powpowSendZcFixedSize):
          powpowSendZcFixedSize else: (1 shl 20)
        var buf = cast[ptr UncheckedArray[byte]](allocShared(SendZcFixedSize))
        var iov = IOVec(iov_base: buf, iov_len: SendZcFixedSize.csize_t)
        if result.ring.registerBuffers(addr iov, 1):
          result.sendZcFixedBuf = buf
          result.sendZcFixedSize = SendZcFixedSize
          result.sendZcFixedBusy = false
        else:
          deallocShared(buf)
    when defined(powpowBufferSelect):
      if kernelAtLeast(5, 19) and result.ring.supports(uring.IORING_OP_RECV):
        result.bufGroupSize = DefaultBufSize
        result.bufGroupCount = ReadBufGroupSize
        result.bufGroup = cast[ptr UncheckedArray[byte]](
          allocShared(ReadBufGroupSize * DefaultBufSize))
        # Register the shared read group so fixed-buffer ops (READ_FIXED,
        # SEND_ZC_FIXED) can reference it without per-op page pinning.
        var iov = IOVec(iov_base: result.bufGroup,
                        iov_len: (ReadBufGroupSize * DefaultBufSize).csize_t)
        discard result.ring.registerBuffers(addr iov, 1)
        result.provideBuffers(ReadBufGroupSize, result.bufGroup,
                              DefaultBufSize, ReadBufBgid)
  else:
    result.platform = Platform.init()

proc addCleanup*(loop: Loop; cb: Callback) =
  ## Register a callback that runs on `loop.close()` (on the same thread that
  ## created the loop). Sub-systems that own loop-thread state — e.g. the DNS
  ## resolver's socket and query table — use this to free themselves.
  loop.cleanupCbs.add(cb)

proc acquireBuf*(loop: Loop): ptr UncheckedArray[byte] {.inline.} =
  if loop.bufPool.len > 0:
    bumpStat(loop, bufPoolHits)
    loop.bufPool.pop()
  else:
    bumpStat(loop, bufPoolAllocs)
    cast[ptr UncheckedArray[byte]](allocShared(DefaultBufSize))

proc releaseBuf*(loop: Loop, buf: ptr UncheckedArray[byte]) {.inline.} =
  ## Return a read buffer to the loop's pool, or deallocate it if the loop is
  ## closed (the pool has already been freed) or the pool is full.
  if loop.closed or loop.bufPool.len >= MaxBufPoolSize:
    deallocShared(buf)
  else:
    loop.bufPool.add(buf)

proc close*(loop: Loop) =
  ## Shut the loop down and free its resources. Close servers/connections and
  ## the DNS resolver BEFORE the loop — anything that returns buffers via
  ## `releaseBuf` after this point deallocates them immediately (they cannot be
  ## re-pooled into a freed pool), so buffers handed back post-close are never
  ## leaked. Idempotent.
  if loop.closed: return
  loop.closed = true
  for cb in loop.cleanupCbs:
    cb()
  loop.cleanupCbs.setLen(0)
  loop.dns = nil
  for fd in 0 ..< loop.fdWatchers.len:
    let w = loop.fdWatchers[fd]
    if w != nil and w.alive:
      when defined(windows):
        discard closesocket(fd)
      else:
        discard posix.close(fd.cint)
  loop.fdWatchers.setLen(0)
  loop.deadCount = 0
  loop.liveWatchers = 0
  loop.lastLagMs = 0
  loop.maxLagMs = 0
  for buf in loop.bufPool:
    deallocShared(buf)
  loop.bufPool.setLen(0)
  when iouEnabled:
    if loop.wakeFd >= 0:
      discard posix.close(loop.wakeFd)
      loop.wakeFd = -1
    loop.ring.close()
    # Drop every retained closure/connection reference so a closed loop forms no
    # reference cycles. If left populated, opVals → callback → Connection → loop
    # keeps the whole object graph alive and the ORC cycle collector later
    # traverses (and crashes on) it under GC pressure.
    loop.opVals.setLen(0)
    loop.opGens.setLen(0)
    loop.opFree.setLen(0)
    loop.watcherTokens.clear()
    loop.writabilityHooks.setLen(0)
    loop.writabilityTokens.clear()
    loop.takeoverCbs.clear()
    loop.rearmQueue.setLen(0)
    if loop.sendZcFixedBuf != nil:
      deallocShared(loop.sendZcFixedBuf)
      loop.sendZcFixedBuf = nil
    when defined(powpowBufferSelect):
      if loop.bufGroup != nil:
        deallocShared(loop.bufGroup)
        loop.bufGroup = nil
  else:
    loop.platform.close()

  loop.deferred.clear()
  loop.microtasks.clear()
  loop.postedCbs.setLen(0)
  var h: ptr RawNode
  withLock(loop.postedLock):
    h = loop.postedHead
    loop.postedHead = nil
    loop.postedCount = 0
  while h != nil:  # payloads are caller-owned; nodes are always ours to free
    let nxt = h.next
    deallocShared(h)
    h = nxt
  loop.idleCbs.clear()
  for level in 0 ..< 4:
    for slot in 0 ..< 256:
      loop.wheel[level][slot] = nil
  loop.pausedList.setLen(0)
  loop.cancelled.clear()
  loop.timerMap.clear()
  loop.totalTimers = 0

# ── Timer wheel ──────────────────────────────────────────────────────────────

proc addToWheel(loop: Loop; node: TimerNode) {.inline.} =
  # Insert `node` into the wheel at the slot for its deadline. This is a pure
  # "put in the wheel" primitive — it does NOT change `totalTimers`, which is
  # managed by the semantic entry/exit points (addTimer/addInterval, the fire
  # loop, pause/resume). Callers that re-add an already-counted node (cascade,
  # interval re-fire) therefore do not double-count.
  let diff = node.deadline - loop.wheelBase
  var level, slot: int
  if diff < 256:
    level = 0
    slot = (node.deadline and 0xFF).int
  elif diff < 65536:
    level = 1
    slot = ((node.deadline shr 8) and 0xFF).int
  elif diff < 16777216:
    level = 2
    slot = ((node.deadline shr 16) and 0xFF).int
  else:
    level = 3
    slot = ((node.deadline shr 24) and 0xFF).int
  node.next = loop.wheel[level][slot]
  loop.wheel[level][slot] = node
  let bitIdx = slot shr 6
  let bitOff = slot and 63
  loop.occBits[level][bitIdx] = loop.occBits[level][bitIdx] or (1.uint64 shl bitOff)
  loop.timerMap[node.id] = node
  if node.deadline < loop.nextDead:
    loop.nextDead = node.deadline

proc cascade(loop: Loop; level: int) {.inline.} =
  let slot = ((loop.wheelBase shr (level * 8)) and 0xFF).int
  var node = loop.wheel[level][slot]
  if node == nil: return
  loop.wheel[level][slot] = nil
  # Bit cleared lazily (dirty tracking): timerTimeout will clean stale bits
  while node != nil:
    let next = node.next
    node.next = nil
    addToWheel(loop, node)
    node = next

# ── fd watchers ──────────────────────────────────────────────────────────────
# Fd numbers are small and dense (the kernel allocates the lowest free fd),
# so watchers live in a seq indexed by fd: no hashing on the per-event data
# path (`isCurrentWatcher` is one bounds check + pointer compare), no rehash
# stalls under connection churn. A nil slot means "no registration" exactly
# like a missing Table key; dead watchers are pooled and the slot cleared
# eagerly (the `deadCount`/`sweepDead` machinery stays as a safety net for
# orphaned registrations such as the EBADF early-return below).

proc fdWatcherEnsure(loop: Loop, fd: int) {.inline.} =
  ## Grow the table so `fd` is addressable. Growth is rare after warmup
  ## (fds are reused), so the steady state allocates nothing.
  if fd >= loop.fdWatchers.len:
    loop.fdWatchers.setLen(max(loop.fdWatchers.len * 2, fd + 1))

proc warmFdWatcherPool*(loop: Loop, n: int) =
  ## Pre-allocate blank watcher shells so the first registrations don't
  ## allocate. `register` overwrites every field (plus token/queued after),
  ## so a blank object is safe to park here.
  while loop.fdWatcherPool.len < n:
    loop.fdWatcherPool.add(FdWatcher(fd: -1, alive: false))

proc register*(loop: Loop, fd: int, events: set[EventType],
               callback: FdCallback, edgeTriggered = false,
               freshFd = false) =
  let gen = loop.nextGen
  inc loop.nextGen
  if fd >= 0 and fd < loop.fdWatchers.len and loop.fdWatchers[fd] != nil:
    let old = loop.fdWatchers[fd]
    if old.alive:
      old.alive = false
      dec loop.liveWatchers
      inc loop.deadCount
      loop.fdWatcherPool.add(old)
      when iouEnabled:
        loop.cancelOp(old.token)
  let watcher = if loop.fdWatcherPool.len > 0:
    bumpStat(loop, watcherPoolHits)
    let w = loop.fdWatcherPool.pop()
    w.fd = fd; w.events = events; w.callback = callback
    w.edgeTriggered = edgeTriggered; w.gen = gen; w.alive = true
    w
  else:
    bumpStat(loop, watcherPoolAllocs)
    FdWatcher(
      fd: fd, events: events, callback: callback,
      edgeTriggered: edgeTriggered, gen: gen, alive: true)
  loop.fdWatcherEnsure(fd)
  loop.fdWatchers[fd] = watcher
  # Count BEFORE backend registration and roll back on failure below: the
  # selector-skip fast path in poll() treats liveWatchers == 0 as "the
  # selector has nothing to report", so the count must never under-report
  # an installed-alive watcher: a raising platform.add used to unwind
  # before the inc at the end, permanently low by one (and negative after
  # a later unregister of that slot).
  inc loop.liveWatchers
  try:
    when iouEnabled:
      inc loop.nextToken
      watcher.token = loop.nextToken or WatcherTokenTag
      loop.watcherTokens[watcher.token] = fd
      # A higher layer may be taking an op-driven connection over with its own
      # readiness watcher; let it cancel its in-flight ops first.
      let takeover = loop.takeoverCbs.getOrDefault(fd)
      if takeover != nil:
        loop.takeoverCbs.del(fd)
        takeover()
      let sqe = loop.ring.getSqe()
      if sqe == nil:
        watcher.queued = true
        loop.rearmQueue.add(watcher)
      else:
        sqe.opcode = IORING_OP_POLL_ADD.uint8
        sqe.fd = fd.cint
        sqe.opFlags = maskOf(events).uint32
        sqe.userData = watcher.token
        watcher.queued = false
    else:
      when not defined(windows):
        # A stale path can register an fd that was already closed and reused (a
        # closed fd is EBADF to kevent/epoll). Tolerate it: leave the watcher
        # dormant instead of raising and killing the whole loop.
        # Fresh accept4/accept fds skip the extra fcntl syscall (one saved
        # syscall per accepted connection).
        if not freshFd and fcntl(fd.cint, F_GETFD, 0) < 0:
          watcher.alive = false
          dec loop.liveWatchers
          inc loop.deadCount
          return
      loop.platform.add(fd, events, edgeTriggered, cast[pointer](watcher))
      loop.platform.ensureCapacity(loop.fdWatchers.len)
  except CatchableError:
    # Backend rejected the registration (epoll EPERM on a regular file,
    # IOCP association failure, ...). Roll back to the pre-register state:
    # slot cleared, watcher pooled, count restored, and a best-effort
    # kernel deregistration in case a partial ADD/MOD landed (epoll
    # EEXIST -> MOD path). Re-raise so the caller knows it has no watcher.
    # Note: on macOS kqueue add() stages changes without raising here; a
    # rejected change surfaces from the next platform.poll instead, with
    # the watcher still counted, the safe direction for the skip fast
    # path, which must never skip while a watcher believes it registered.
    watcher.alive = false
    dec loop.liveWatchers
    inc loop.deadCount
    loop.fdWatchers[fd] = nil
    loop.fdWatcherPool.add(watcher)
    when iouEnabled:
      loop.watcherTokens.del(watcher.token)
    else:
      try:
        loop.platform.remove(fd)
      except CatchableError:
        discard
    raise

proc unregister*(loop: Loop, fd: int) =
  if fd >= 0 and fd < loop.fdWatchers.len and loop.fdWatchers[fd] != nil:
    let w = loop.fdWatchers[fd]
    if not w.alive: return
    w.alive = false
    dec loop.liveWatchers
    inc loop.deadCount
    loop.fdWatcherPool.add(w)
    loop.fdWatchers[fd] = nil
    when iouEnabled:
      loop.cancelOp(w.token)
    else:
      loop.platform.remove(fd)

proc unregisterFd*(loop: Loop, fd: int) =
  ## Remove fd watcher. On POSIX the fd is already closed by the caller and
  ## the OS removes it from epoll/kqueue automatically, so only in-memory
  ## state is cleaned. On Windows/IOCP the per-fd state must be explicitly
  ## removed — deferred-free handles late completions from closesocket.
  ##
  ## Safe to call on an fd whose watcher was already torn down via
  ## `unregister` (e.g. the TCP connect fallback path: the event handler
  ## unregisters, then close() calls this). Only the first teardown pools the
  ## watcher — pooling twice would hand the SAME watcher object to two live
  ## registrations, aliasing their fd/callback fields and silently swallowing
  ## one registration's events.
  if fd < 0 or fd >= loop.fdWatchers.len or loop.fdWatchers[fd] == nil:
    return
  let w = loop.fdWatchers[fd]
  if w.alive:
    w.alive = false
    dec loop.liveWatchers
    inc loop.deadCount
    loop.fdWatcherPool.add(w)
    when iouEnabled:
      loop.cancelOp(w.token)
    else:
      when defined(windows):
        loop.platform.remove(fd)
  when iouEnabled:
    loop.watcherTokens.del(w.token)
  loop.fdWatchers[fd] = nil

proc isCurrentWatcher(loop: Loop, w: FdWatcher): bool {.inline.} =
  ## Stale-event guard: is `w` still the live registration for its own fd?
  ##
  ## Compares pointers rather than fields, and reaches the entry through `[]`
  ## (a borrow, not a copy). The copy is not free: `FdWatcher` owns a closure,
  ## so every dispatched event incs the watcher's refcount and the temporary's
  ## destructor decs it again.
  if w.fd < 0 or w.fd >= loop.fdWatchers.len: return false
  cast[pointer](loop.fdWatchers[w.fd]) == cast[pointer](w)

proc modify*(loop: Loop, fd: int, events: set[EventType]) {.inline.} =
  when iouEnabled:
    if fd >= 0 and fd < loop.fdWatchers.len and loop.fdWatchers[fd] != nil:
      let w = loop.fdWatchers[fd]
      if w.alive:
        w.events = events
        loop.cancelOp(w.token)
        if not w.queued:
          w.queued = true
          loop.rearmQueue.add(w)
    elif Write in events and loop.writabilityHooks.len > 0:
      # Op-driven connections (io/tcp) don't use fd watchers, but higher layers
      # (e.g. the HTTP server's zero-copy sendfile) still signal "watch for
      # writability" via `modify(fd, {Read, Write})`. Arm a one-shot POLL_ADD
      # Write poll and notify the registered hooks when the socket drains.
      let sqe = loop.ring.getSqe()
      if sqe != nil:
        inc loop.nextToken
        let token = loop.nextToken or WritabilityTokenTag
        loop.writabilityTokens[token] = fd
        sqe.opcode = IORING_OP_POLL_ADD.uint8
        sqe.fd = fd.cint
        sqe.opFlags = uring.POLLOUT.uint32
        sqe.userData = token
  else:
    if fd >= 0 and fd < loop.fdWatchers.len and loop.fdWatchers[fd] != nil:
      let w = loop.fdWatchers[fd]
      if w.alive:
        w.events = events
        loop.platform.modify(fd, events, w.edgeTriggered, cast[pointer](w))

when iouEnabled:
  proc addWritabilityHook*(loop: Loop, cb: proc(fd: int) {.closure.}) {.gcsafe.} =
    loop.writabilityHooks.add(cb)

  proc setTakeoverCb*(loop: Loop, fd: int, cb: proc() {.closure.}) {.gcsafe.} =
    ## Register a callback for an op-driven connection's fd: when a watcher is
    ## later registered for that fd (a higher layer taking the connection over),
    ## the callback runs so the TCP layer can cancel its in-flight RECV.
    loop.takeoverCbs[fd] = cb

  proc clearTakeoverCb*(loop: Loop, fd: int) {.gcsafe.} =
    loop.takeoverCbs.del(fd)

  proc isWatched*(loop: Loop, fd: int): bool {.inline, gcsafe.} =
    fd >= 0 and fd < loop.fdWatchers.len and loop.fdWatchers[fd] != nil

  proc pokeFdWatcher*(loop: Loop, fd: int) =
    ## Synchronously invoke the fd's watcher callback (with a synthetic Read
    ## event) when it is registered and alive. Used to hand a connection's
    ## takeover watcher bytes that a still-armed multishot buffer-select RECV
    ## swallowed before its cancel settled — the socket itself is drained, so
    ## the watcher must be poked rather than waiting for a Read event.
    let w = if fd >= 0 and fd < loop.fdWatchers.len: loop.fdWatchers[fd]
              else: nil
    if w != nil and w.alive:
      w.callback(fd, {Read})

# ── deferred calls ──────────────────────────────────────────────────────────

proc deferCall*(loop: Loop, cb: Callback) {.inline.} =
  loop.deferred.addLast(cb)

proc postToLoop*(loop: Loop, cb: Callback) =
  ## Thread-safe: run `cb` on the loop's thread at the next poll iteration.
  ## Loop-thread callers (the common case: `runUntilComplete`'s wake, deferred
  ## work) may capture anything. Calls from other threads must NOT capture
  ## managed (GC-tracked) state created off the loop thread — worker-created
  ## closures capturing strings, seqs, refs or futures corrupt ORC's
  ## per-thread cycle registry (verified crash) — and even captureless worker
  ## closures risk a cross-heap seq realloc of this queue. Workers must use
  ## `postRaw` / `completeThreadsafe` / `failThreadsafe` for payloads.
  ## The wake is coalesced: only an empty-to-non-empty transition arms it.
  ## This is safe because the wake fd is level-triggered (a written byte
  ## persists until `poll` drains it) and every `poll` drains the queue
  ## before blocking — so a skipped wake always means the loop is awake and
  ## about to drain our item anyway. Per-completion wakes otherwise cost a
  ## lock + write + drain-read + a whole extra poll iteration each, which
  ## fragments batching under future-heavy workloads (e.g. an asyncio
  ## handler completing 2-3 futures per request).
  var needsWake = false
  withLock(loop.postedLock):
    needsWake = loop.postedCbs.len + loop.postedCount == 0
    loop.postedCbs.add(cb)
    if needsWake:
      bumpStat(loop, wakes)
  if needsWake:
    when iouEnabled:
      loop.wake()
    else:
      loop.platform.wake()

proc postRaw*(loop: Loop, cb: RawCallback, data: pointer) =
  ## Sound cross-thread post: queues a static function pointer plus an
  ## unmanaged `data` pointer, run as `cb(data)` on the loop thread at the
  ## next poll iteration. Safe from any thread — no closure environment and
  ## no Nim-heap allocation happen on the poster: the queue node lives in
  ## shared-heap memory. `data` is caller-owned: it must stay valid until
  ## `cb` runs (typically an `allocShared` slot the callback frees). Drained
  ## before `postedCbs` (cross-thread signals first). Same coalesced-wake
  ## discipline as `postToLoop`.
  let n = cast[ptr RawNode](allocShared(sizeof(RawNode)))
  n.cb = cb
  n.data = data
  var needsWake = false
  withLock(loop.postedLock):
    n.next = loop.postedHead
    loop.postedHead = n
    if loop.postedCbs.len + loop.postedCount == 0:
      needsWake = true
      bumpStat(loop, wakes)
    inc loop.postedCount
  if needsWake:
    when iouEnabled:
      loop.wake()
    else:
      loop.platform.wake()

proc isLoopThread*(loop: Loop): bool {.inline.} =
  ## True when called on the thread that created the loop.
  ## Cross-thread callers must use `postToLoop` / `callSoonThreadsafe`
  ## instead of `deferCall` / `nextTick`.
  when defined(threads):
    if loop.ownerThread == -1: true
    else: cast[int](getThreadId()) == loop.ownerThread
  else:
    true

proc nextTick*(loop: Loop, cb: Callback) {.inline.} =
  ## Queue `cb` on the microtask queue, drained before timers and I/O.
  ## Loop-thread only for managed captures; off-thread callers are rerouted
  ## to `postToLoop` (same capture constraint: no managed state — use
  ## `postRaw` for payloads) so no wake is lost.
  if loop.isLoopThread():
    loop.microtasks.addLast(cb)
  else:
    loop.postToLoop(cb)

proc drainMicrotasks(loop: Loop) {.inline.} =
  ## Drain at most `maxMicrotasksPerTurn` callbacks queued at entry.
  ## Re-queues during the drain wait for the next turn (no starvation).
  let bound = min(loop.microtasks.len, loop.maxMicrotasksPerTurn)
  var i = 0
  while i < bound:
    let cb = loop.microtasks.popFirst()
    if loop.slowThresholdMs > 0:
      let t0 = monoMs()
      cb()
      let dt = monoMs() - t0
      if dt >= loop.slowThresholdMs and loop.slowCb != nil:
        loop.slowCb("microtask", dt)
    else:
      cb()
    inc i

proc callSoonThreadsafe*(loop: Loop, cb: Callback): AsyncHandle =
  ## Fire-once post with a best-effort `cancel` handle. The wrapper closure
  ## is built on the calling thread, so `cb` (and the call itself) must
  ## originate on the loop thread for managed captures — only `cancel` is
  ## meant to run off-thread. Delivery is `postToLoop` with coalesced wake.
  result = AsyncHandle(loop: loop)
  let h = result
  # Slow-callback timing for posted callbacks lives in drainPosted
  # (uniform for plain postToLoop and this wrapper); timing here too
  # would double-report the same callback.
  loop.postToLoop(proc() =
    if h.cancelled or h.fired: return
    h.fired = true
    cb())

proc cancel*(h: AsyncHandle) =
  ## Best-effort cancel. Safe from any thread.
  if h == nil or h.fired: return
  when defined(threads):
    withLock(h.loop.postedLock):
      h.cancelled = true
  else:
    h.cancelled = true

proc setSlowHook*(loop: Loop, thresholdMs: int64,
    cb: proc(name: string, elapsedMs: int64) {.closure.}) {.inline.} =
  ## Report any single callback taking >= `thresholdMs` (0 disables).
  ## Hook runs on the loop thread right after the slow callback.
  loop.slowThresholdMs = thresholdMs
  loop.slowCb = cb

proc setLagHook*(loop: Loop, thresholdMs: int64,
    cb: proc(lagMs: int64) {.closure.}) {.inline.} =
  ## Report finite blocking waits that returned >= `thresholdMs` past
  ## their expected wake deadline (0 disables reporting; lag counters
  ## in `LoopInfo` always update on finite waits). Hook runs on the
  ## loop thread right after the wait returns, before dispatch.
  loop.lagThresholdMs = thresholdMs
  loop.lagCb = cb

proc info*(loop: Loop): LoopInfo =
  ## Cheap inspector snapshot. `posted` is read under the posted lock and may
  ## be one turn stale under concurrent posters; all other counts are exact
  ## on the loop thread. `fdsAlive` reads the maintained `liveWatchers`
  ## counter (inc/dec on every alive transition in register/unregister/
  ## unregisterFd) instead of scanning fdWatchers.
  var posted = 0
  withLock(loop.postedLock):
    posted = loop.postedCbs.len + loop.postedCount
  let nd = if loop.totalTimers == 0: -1'i64
           elif loop.nextDead == int64.high: -1'i64
           else: max(0'i64, loop.nextDead - monoMs())
  LoopInfo(
    timers: loop.totalTimers,
    paused: loop.pausedList.len,
    fdsAlive: loop.liveWatchers,
    fdsSlots: loop.fdWatchers.len,
    deferred: loop.deferred.len,
    microtasks: loop.microtasks.len,
    posted: posted,
    observers: loop.observers.len,
    idle: loop.idleCbs.len,
    turnEnd: loop.turnEndCbs.len,
    nextDeadlineMs: nd,
    lagMs: loop.lastLagMs,
    maxLagMs: loop.maxLagMs,
    running: loop.running,
    stopped: loop.stopFlag,
    closed: loop.closed,
  )

proc dump*(loop: Loop): string =
  ## Human-readable one-line inspector summary for logs / REPL.
  let i = loop.info()
  "timers=" & $i.timers & " paused=" & $i.paused &
    " fds=" & $i.fdsAlive & "/" & $i.fdsSlots &
    " deferred=" & $i.deferred & " microtasks=" & $i.microtasks &
    " posted=" & $i.posted & " observers=" & $i.observers &
    " idle=" & $i.idle & " turnEnd=" & $i.turnEnd &
    " nextDeadlineMs=" & $i.nextDeadlineMs &
    " lagMs=" & $i.lagMs & " maxLagMs=" & $i.maxLagMs &
    " running=" & $i.running & " stopped=" & $i.stopped &
    " closed=" & $i.closed

# ── timers ───────────────────────────────────────────────────────────────────

proc addTimer*(loop: Loop, delayMs: int, callback: TimerCallback): TimerId =
  inc loop.nextTimerId
  result = TimerId(loop.nextTimerId)
  let node = TimerNode(
    id:       result,
    deadline: monoMs() + delayMs.int64,
    interval: 0,
    delayMs:  delayMs.int64,
    callback: callback,
    cancelled: false,
    paused:   false,
  )
  inc loop.totalTimers
  bumpStat(loop, timersAdded)
  addToWheel(loop, node)

proc addInterval*(loop: Loop, intervalMs: int,
                  callback: TimerCallback): TimerId =
  inc loop.nextTimerId
  result = TimerId(loop.nextTimerId)
  let node = TimerNode(
    id:       result,
    deadline: monoMs() + intervalMs.int64,
    interval: intervalMs.int64,
    delayMs:  intervalMs.int64,
    callback: callback,
    cancelled: false,
    paused:   false,
  )
  inc loop.totalTimers
  bumpStat(loop, timersAdded)
  addToWheel(loop, node)

proc cancelTimer*(loop: Loop; id: TimerId) =
  ## Cancel a timer. A timer still in the wheel is flagged for lazy removal
  ## when it reaches the front of the wheel (so no wheel surgery is needed).
  ## A timer already paused (moved out of the wheel) is dropped immediately —
  ## it was already removed from `totalTimers` when it was paused.
  bumpStat(loop, timersCancelled)
  for i in 0 ..< loop.pausedList.len:
    if loop.pausedList[i].id == id:
      loop.pausedList.del(i)
      loop.timerMap.del(id)
      return
  loop.cancelled.incl(id)

proc pauseTimer*(loop: Loop; id: TimerId) =
  ## Pause a timer at its next scheduled fire.
  ## The timer is lazily removed from the wheel during processTimers
  ## and stored in a paused list. When resumed, it is re-scheduled
  ## from the current time (paused duration is not compensated).
  let node = loop.timerMap.getOrDefault(id)
  if node != nil:
    node.paused = true

proc resumeTimer*(loop: Loop; id: TimerId) =
  ## Resume a previously paused timer. The timer fires after its
  ## original delay/interval from the moment of resume.
  for i in 0 ..< loop.pausedList.len:
    if loop.pausedList[i].id == id:
      let node = loop.pausedList[i]
      loop.pausedList.del(i)
      node.paused = false
      node.deadline = monoMs() + (if node.interval > 0: node.interval else: node.delayMs)
      inc loop.totalTimers   # re-enter the wheel: was decremented when paused
      addToWheel(loop, node)
      return
  # Not yet in pausedList — still in the wheel with paused=true
  let node = loop.timerMap.getOrDefault(id)
  if node != nil:
    node.paused = false

proc timerCount*(loop: Loop): int {.inline.} =
  ## Number of timers currently in the wheel (not paused, not cancelled-pending).
  ## 0 means the loop can skip timer processing entirely. Exposed for
  ## observability/tests.
  loop.totalTimers

proc stats*(loop: Loop): LoopStats {.inline.} =
  ## Value-copy snapshot of loop activity. All zeros unless compiled with
  ## `-d:powpowEnableMetrics`. Idempotent reads.
  loop.stats

# ── idle handlers ────────────────────────────────────────────────────────────

proc addIdle*(loop: Loop, cb: Callback): int {.inline.} =
  inc loop.nextIdleId
  result = loop.nextIdleId
  loop.idleCbs[result] = cb

proc removeIdle*(loop: Loop, id: int) {.inline.} =
  loop.idleCbs.del(id)

# ── turn-end handlers ─────────────────────────────────────────────────────────

proc addTurnEndHook*(loop: Loop, tag: string, cb: Callback) {.inline.} =
  ## Run `cb` at the end of every `poll()` turn. For idempotent,
  ## queue-draining work (e.g. flushing staged socket bytes). `tag` dedupes
  ## per loop (pointer-identity must NOT be used: loop objects are recycled
  ## by the allocator, so a new loop can share a dead loop's address).
  ## The callback must tolerate an empty queue.
  if tag in loop.turnHookTags:
    return
  loop.turnHookTags.incl(tag)
  loop.turnEndCbs.add(cb)

# ── observers ─────────────────────────────────────────────────────────────────

proc observe*(loop: Loop; varPtr: ptr uint64; cb: ObserverCallback): Observer =
  ## Observe a variable at `varPtr`. The callback is invoked on each poll
  ## iteration when the variable's value changes from the last observed value.
  ## Returns an Observer handle that can be passed to `cancelObserver`.
  result = Observer(varPtr: varPtr, lastVal: varPtr[], cb: cb, alive: true)
  loop.observers.add(result)

proc cancelObserver*(obs: Observer) =
  ## Cancel an observer. The observer is lazily removed from the loop
  ## during the next sweep.
  obs.alive = false

# ── control ──────────────────────────────────────────────────────────────────

proc stop*(loop: Loop) =
  loop.stopFlag = true
  bumpStat(loop, wakes)
  when iouEnabled:
    loop.wake()
  else:
    loop.platform.wake()

proc isRunning*(loop: Loop): bool =
  loop.running

proc stopped*(loop: Loop): bool {.inline.} =
  ## True once `stop()` was called or the loop was closed. Used by
  ## cooperative `asyncdispatch` drivers (`runAsync`), which pump with
  ## `poll(0)` + `sleepAsync` and must exit promptly on stop.
  loop.stopFlag or loop.closed

proc beginRun*(loop: Loop) {.inline.} =
  ## Mark the loop as running for an external driver (e.g. `runAsync`).
  ## Mirrors the setup half of `run()`; pair with `endRun()`.
  loop.running = true
  loop.stopFlag = false

proc endRun*(loop: Loop) {.inline.} =
  ## Clear the running flag after an external driver exits.
  loop.running = false

# ── internal: process timers ─────────────────────────────────────────────────

proc processTimers(loop: Loop; now: int64) =
  if loop.totalTimers == 0:
    loop.wheelBase = now
    return
  # Advance wheelBase to now, cascading at level-1 boundaries (every 256ms).
  # Jump directly to each boundary instead of stepping 1ms at a time,
  # reducing O(idle_gap) to O(idle_gap / 256) iterations.
  # Update wheelBase before cascade so the slot computation uses the correct
  # boundary time (fixes stale-wheelBase cascade bug).
  var t = loop.wheelBase
  while t < now:
    let toBoundary = 256 - (t and 0xFF)
    if t + toBoundary <= now:
      t += toBoundary
      loop.wheelBase = t
      cascade(loop, 1)
      if (t and 0xFFFF) == 0:
        cascade(loop, 2)
      if (t and 0xFFFFFF) == 0:
        cascade(loop, 3)
    else:
      t = now
  loop.wheelBase = now

  # Fast path: no timer can be due before the cached earliest deadline, so
  # skip the 256-slot fire scan (it runs twice per poll iteration). The cache
  # is maintained as a minimum by addToWheel and refreshed by timerTimeout;
  # a stale entry (earliest timer cancelled/paused since) only costs one
  # spurious full scan at its deadline — a missed fire is impossible, since
  # every live deadline is >= the cached value and the full scan filters
  # cancelled/paused timers when it runs.
  if loop.nextDead != int64.high and now < loop.nextDead:
    return

  # Fire all expired Level-0 timers up to batch limit, walking only
  # occupied slots via the level-0 occupancy bitmap (lazy dirty-bit
  # cleanup exactly as in timerTimeout: bits set on insert, cleared
  # here when a slot is or turns out empty). Ascending slot order is
  # preserved. A timer added by a firing callback into a slot this
  # scan already passed, or into a word whose bitmask snapshot was
  # already taken, fires on the next timer phase instead.
  var batch = 0
  var done = false
  for word in 0 ..< 4:
    if done: break
    var bits = loop.occBits[0][word]
    while bits != 0 and not done:
      let bitPos = countTrailingZeroBits(bits)
      let mask = 1.uint64 shl bitPos
      bits = bits and not mask
      let slot = word * 64 + bitPos
      var node = loop.wheel[0][slot]
      if node == nil:
        loop.occBits[0][word] = loop.occBits[0][word] and not mask
        continue
      var prev: TimerNode = nil
      while node != nil and batch < MaxTimerBatch:
        let next = node.next
        if node.deadline <= now:
          if prev == nil:
            loop.wheel[0][slot] = next
          else:
            prev.next = next
          node.next = nil
          inc batch
          if node.paused:
            loop.pausedList.add(node)
            dec loop.totalTimers
          elif node.id in loop.cancelled:
            loop.cancelled.excl(node.id)
            dec loop.totalTimers
            loop.timerMap.del(node.id)
          else:
            bumpStat(loop, timersFired)
            if loop.slowThresholdMs > 0:
              let t0 = monoMs()
              node.callback(node.id.int)
              let dt = monoMs() - t0
              if dt >= loop.slowThresholdMs and loop.slowCb != nil:
                loop.slowCb("timer", dt)
            else:
              node.callback(node.id.int)
            if node.interval > 0:
              node.deadline = now + node.interval
              addToWheel(loop, node)
            else:
              dec loop.totalTimers
              loop.timerMap.del(node.id)
        else:
          prev = node
        node = next
      if loop.wheel[0][slot] == nil:
        loop.occBits[0][word] = loop.occBits[0][word] and not mask
      if batch >= MaxTimerBatch:
        done = true

  # Prune cancelled ids whose timer has already been resolved (no longer in the
  # wheel or paused list) so the set stays bounded. Never drop an id for a
  # still-pending timer — that would let its callback fire after cancellation.
  if loop.cancelled.len > loop.totalTimers * 2 + 16:
    var stale: seq[TimerId]
    for id in loop.cancelled:
      if id notin loop.timerMap:
        stale.add(id)
    for id in stale:
      loop.cancelled.excl(id)
  loop.nextDead = int64.high

proc timerTimeout(loop: Loop; now: int64): int =
  if loop.totalTimers == 0:
    return -1
  if loop.wheelBase < now:
    return 0

  # Skip-ahead: only use cached nextDead when it hasn't been invalidated
  if loop.nextDead != int64.high and now < loop.nextDead:
    let wait = loop.nextDead - now
    if wait > int64(high(int)):
      return high(int)
    return wait.int

  # Bitmap-accelerated scan with lazy dirty-bit cleanup.
  # Stale bits (set but slot empty after fire/cascade) are cleared on discovery.
  var earliest = int64.high
  for level in 0 ..< 4:
    if earliest != int64.high: break
    for i in 0 ..< 4:
      var bits = loop.occBits[level][i]
      while bits != 0:
        let bitPos = countTrailingZeroBits(bits)
        let mask = 1.uint64 shl bitPos
        bits = bits and not mask
        let slot = i * 64 + bitPos
        var node = loop.wheel[level][slot]
        if node == nil:
          loop.occBits[level][i] = loop.occBits[level][i] and not mask
        else:
          while node != nil:
            if node.deadline < earliest:
              earliest = node.deadline
            node = node.next

  if earliest == int64.high:
    return -1
  loop.nextDead = earliest
  let wait = earliest - now
  if wait <= 0: return 0
  if wait > int64(high(int)):
    return high(int)
  return wait.int

# ── internal: process deferred ───────────────────────────────────────────────

proc processDeferred(loop: Loop) {.inline.} =
  # Run only the callbacks queued before this drain began. A callback may
  # re-defer itself (e.g. armRead/armAccept retrying a ring-full submission);
  # running those re-deferrals in the SAME drain livelocks: the retry can
  # never claim an SQE slot because the ring is only drained by `submit`
  # later in this iteration, so it defers itself again and `while len > 0`
  # spins forever. New deferrals are drained on the next drain — the
  # post-I/O drain later in this poll (after submit on io_uring), or the
  # next poll iteration.
  let snapshot = loop.deferred.len
  let count = if loop.maxDeferredPerTurn > 0:
                min(snapshot, loop.maxDeferredPerTurn)
              else:
                snapshot
  var i = 0
  while i < count:
    let cb = loop.deferred.popFirst()
    bumpStat(loop, deferredRun)
    if loop.slowThresholdMs > 0:
      let t0 = monoMs()
      cb()
      let dt = monoMs() - t0
      if dt >= loop.slowThresholdMs and loop.slowCb != nil:
        loop.slowCb("deferred", dt)
    else:
      cb()
    inc i

proc drainPosted(loop: Loop) {.inline.} =
  ## Run callbacks posted from other threads (postToLoop) plus unmanaged
  ## raw posts (postRaw MPSC stack, drained first — cross-thread signals
  ## before loop-thread chatter, reversed to FIFO). The emptiness check and
  ## the batch move run under the same lock acquisition: a concurrent `add`
  ## may realloc the seq, so a lock-free length peek paired with a later
  ## locked copy can tear the header and iterate garbage.
  var batch: seq[Callback]
  var head: ptr RawNode = nil
  var hasWork = false
  withLock(loop.postedLock):
    if loop.postedCbs.len + loop.postedCount > 0:
      batch = move(loop.postedCbs)
      loop.postedCbs = @[]
      head = loop.postedHead
      loop.postedHead = nil
      loop.postedCount = 0
      hasWork = true
  if not hasWork:
    return
  var rev: ptr RawNode = nil  # reverse the LIFO stack to FIFO, in place
  var cur = head
  while cur != nil:
    let nxt = cur.next
    cur.next = rev
    rev = cur
    cur = nxt
  cur = rev
  # Optional per-drain budget (maxPostedPerTurn, 0 = unlimited): raw
  # posts first, then the seq batch, against one shared budget.
  # Leftover work is requeued below and runs on the next drain; poll()
  # treats leftover posted work as pending loop work so it can never
  # block in the wait with posts stranded.
  var budget = if loop.maxPostedPerTurn > 0: loop.maxPostedPerTurn
               else: int.high
  while cur != nil and budget > 0:
    let nxt = cur.next
    bumpStat(loop, postedRun)
    if loop.slowThresholdMs > 0:
      let t0 = monoMs()
      cur.cb(cur.data)
      let dt = monoMs() - t0
      if dt >= loop.slowThresholdMs and loop.slowCb != nil:
        loop.slowCb("postRaw", dt)
    else:
      cur.cb(cur.data)
    deallocShared(cur)
    cur = nxt
    dec budget
  if cur != nil:
    # Budget exhausted mid-list: the un-run suffix is FIFO-ordered.
    # Reverse it back to stack order (tail is the suffix head, whose
    # next the reversal leaves nil) and splice it onto postedHead.
    let suffixHead = cur
    var back: ptr RawNode = nil
    var cnt = 0
    var n = cur
    while n != nil:
      let nxt = n.next
      n.next = back
      back = n
      n = nxt
      inc cnt
    withLock(loop.postedLock):
      suffixHead.next = loop.postedHead
      loop.postedHead = back
      loop.postedCount += cnt
  var seqRan = 0
  for cb in batch:
    if budget <= 0: break
    bumpStat(loop, postedRun)
    if loop.slowThresholdMs > 0:
      let t0 = monoMs()
      cb()
      let dt = monoMs() - t0
      if dt >= loop.slowThresholdMs and loop.slowCb != nil:
        loop.slowCb("postToLoop", dt)
    else:
      cb()
    dec budget
    inc seqRan
  if seqRan < batch.len:
    # Return un-run seq callbacks to the front of the queue; posts
    # that arrived during this drain stay behind them.
    withLock(loop.postedLock):
      loop.postedCbs = batch[seqRan .. ^1] & loop.postedCbs

proc postedPending(loop: Loop): bool {.inline.} =
  ## True when posted work (leftover or newly arrived) is queued.
  ## Lengths are only consistent under postedLock (see drainPosted).
  withLock(loop.postedLock):
    result = loop.postedCbs.len + loop.postedCount > 0

# ── internal: sweep dead watchers ────────────────────────────────────────────

proc sweepDead(loop: Loop) {.inline.} =
  if loop.deadCount > 64:
    loop.deadFds.setLen(0)
    for fd in 0 ..< loop.fdWatchers.len:
      let w = loop.fdWatchers[fd]
      if w != nil and not w.alive:
        loop.deadFds.add(fd)
    for fd in loop.deadFds:
      loop.fdWatchers[fd] = nil
    loop.deadCount = 0

when iouEnabled:
  proc countDispatched(loop: Loop; events: set[EventType]) {.inline.} =
    bumpStat(loop, eventsTotal)
    if Read in events: bumpStat(loop, eventsRead)
    if Write in events: bumpStat(loop, eventsWrite)
    if Error in events: bumpStat(loop, eventsError)
    if Hup in events: bumpStat(loop, eventsHup)

  proc dispatchWatcher(loop: Loop, fd: int, token: uint64, res: int32) =
    let w = if fd >= 0 and fd < loop.fdWatchers.len: loop.fdWatchers[fd]
              else: nil
    if w == nil or not w.alive or w.token != token:
      return
    if res >= 0:
      let events = eventsOf(res)
      if events != {}:
        countDispatched(loop, events)
        w.callback(fd, events)
    if w.alive and not w.queued:
      w.queued = true
      loop.rearmQueue.add(w)

  proc reap(loop: Loop) =
    loop.reaped = 0
    while true:
      let cqe = loop.ring.peekCqe()
      if cqe == nil: break
      let ud = cqe.userData
      let res = cqe.res
      let fl = cqe.flags
      loop.ring.advanceCq()
      if ud == loop.wakeToken:
        loop.wakeArmed = false
        loop.drainWake()
      elif ud == loop.timeoutToken:
        loop.timeoutPending = false
      elif (ud and WatcherTokenTag) != 0:
        # Watcher completion: token encodes the category, so no hash probes
        # are needed to rule out the (more frequent) op completions.
        let fd = loop.watcherTokens.getOrDefault(ud, -1)
        if fd != -1:
          loop.dispatchWatcher(fd, ud, res)
          inc loop.reaped
      elif (ud and WritabilityTokenTag) != 0:
        let wfd = loop.writabilityTokens.getOrDefault(ud, -1)
        if wfd != -1:
          loop.writabilityTokens.del(ud)
          if res >= 0:
            bumpStat(loop, eventsTotal)
            bumpStat(loop, eventsWrite)
            for cb in loop.writabilityHooks:
              cb(wfd)
      else:
        # Slot-array lookup: no hashing. A token from a previous slot lifecycle
        # (cancelled timeout, retired connection, reused slot) fails the
        # generation check and is ignored, like a Table miss before.
        if ud != 0:
          let idx = (ud and 0xFFFFFFFF'u64).int
          if idx < loop.opVals.len and
             loop.opGens[idx] == (ud shr 32).uint32:
            let cb = loop.opVals[idx]
            if cb != nil:
              if (fl and uring.IORING_CQE_F_MORE) == 0:
                # Final completion: free the slot. A multishot op (e.g. multishot
                # ACCEPT) keeps its slot while IORING_CQE_F_MORE is set so it
                # can dispatch subsequent completions.
                loop.opVals[idx] = nil
                loop.opFree.add(idx)
              bumpStat(loop, eventsTotal)
              cb(ud, res, fl)
              inc loop.reaped

proc sampleLag(loop: Loop, deadlineMs: int64) {.inline.} =
  ## Record how late a finite blocking wait returned past its expected
  ## wake deadline. Runs right after the wait, before any dispatch, so
  ## callback time is never attributed to the wait itself (the slow
  ## hook covers callback duration separately).
  let lag = max(0'i64, monoMs() - deadlineMs)
  loop.lastLagMs = lag
  if lag > loop.maxLagMs:
    loop.maxLagMs = lag
  if loop.lagThresholdMs > 0 and lag >= loop.lagThresholdMs and
      loop.lagCb != nil:
    loop.lagCb(lag)

# ── main loop ────────────────────────────────────────────────────────────────

proc poll*(loop: Loop, timeoutMs: int = -1) {.inline.} =
  bumpStat(loop, polls)
  let now = monoMs()
  pollNowMs = now
  sampleWallClock(now)

  loop.drainMicrotasks()
  processDeferred(loop)
  drainPosted(loop)
  if loop.stopFlag: return

  processTimers(loop, now)
  if loop.stopFlag: return
  # Continuations queued by deferred/posted/timer callbacks must run before
  # the blocking wait — otherwise a loop-thread `nextTick` during this same
  # poll() would sleep until the next wake. Bounded, overflow waits one turn.
  loop.drainMicrotasks()

  # Loop-thread queues (`deferred`/`microtasks` via deferCall/nextTick) carry
  # no fd wake, so work queued by the continuations just run — the next
  # `sleepAsync(0)`'s deferred completion, or `runUntilComplete`'s wake —
  # would be stranded behind a blocking wait that nothing interrupts
  # (2x sequential `sleepAsync(0)` hangs in the second, blocking poll).
  # Never block with ready loop-thread work pending.
  var timeout = timeoutMs
  let pendingLoopWork = loop.deferred.len > 0 or loop.microtasks.len > 0 or
                        loop.postedPending()
  if pendingLoopWork:
    timeout = 0
  elif timeout < 0:
    timeout = timerTimeout(loop, now)

  # Expected wake instant for loop-lag sampling, anchored at this poll's
  # `now` sample so pre-wait callback overrun counts as lag (the finite
  # timeout was derived from the same `now`). Only finite waits
  # (timeout > 0) are sampled; poll(0) and infinite waits have no
  # expected deadline to miss.
  let waitDeadlineMs = if timeout > 0: now + timeout.int64 else: 0'i64

  var nEvents = 0
  when iouEnabled:
    # One io_uring_enter per iteration. Completions are reaped first (posted by
    # the previous iteration's enter); the submit below then puts every newly-
    # queued SQE — ops queued by the callbacks just dispatched (read/write
    # re-arms), watcher re-arms, the wake poll, and the timeout — in flight.
    # We only block when the iteration did no work (nEvents == 0): after busy
    # iterations we submit without waiting and return immediately, otherwise a
    # completion that already settled the caller's condition (e.g. a sync HTTP
    # response setting `done`) would be stuck behind the blocking enter.
    loop.reap()
    nEvents = loop.reaped
    flushQueued(loop)
    var minComplete: cuint = 0
    if nEvents == 0:
      if timeout >= 0:
        if timeout > 0:
          # Block on io_uring_enter only when a live timeout is actually in the
          # kernel. If the SQ ring was too full to arm one (e.g. a burst of
          # accepts claimed every slot on a tiny ring), submit without waiting
          # and re-try arming next iteration once the ring drains — otherwise
          # the blocking enter would sleep forever on completions that never
          # come.
          if armTimeout(loop, timeout):
            minComplete = 1
      else:
        minComplete = 1
    loop.ring.flushFixedFiles()
    var ret = loop.ring.submit(minComplete, IORING_ENTER_GETEVENTS)
    while ret == -EINTR:
      ret = loop.ring.submit(minComplete, IORING_ENTER_GETEVENTS)
    if timeout > 0 and minComplete == 1:
      loop.sampleLag(waitDeadlineMs)
  else:
    # Ready loop-thread work with nothing registered in the selector: no fd
    # and no timer can make progress by waiting, so skip the syscall entirely
    # (`kevent(0)` is ~13us on macOS, which otherwise dominates an await
    # cycle). As soon as any watcher or timer exists we still poll(0) every
    # turn so I/O and timers cannot starve behind a microtask/deferred chain.
    if pendingLoopWork and loop.totalTimers == 0 and loop.liveWatchers == 0:
      nEvents = 0
    else:
      nEvents = loop.platform.poll(timeout)
      if timeout > 0:
        loop.sampleLag(waitDeadlineMs)
    # Read the event seq through `addr` — deliberately NOT via a local
    # `let events = loop.platform.events`. `PlatformEvent` holds no traced
    # fields, so `seq[PlatformEvent]` carries no refcount: that `let` is a bare
    # bit-copy of the `{len, p}` header that shares the pointer, and Nim still
    # emits `=destroy` on scope exit, which expands to
    #   if (p && !(p->cap & NIM_STRLIT_FLAG)) alignedDealloc(p);
    # so it frees the platform's OWN buffer on every single loop iteration and
    # leaves `poll()` writing into freed memory (and `close()` double-freeing
    # it). Verified in the generated C; keep this as `addr`.
    #
    # `evs[]` is re-read every iteration rather than captured, because a
    # dispatched callback can `register()` and grow `events` via
    # `ensureCapacity`, which reallocates the buffer mid-loop.
    let evs = addr loop.platform.events
    for i in 0 ..< nEvents:
      let pev = addr evs[][i]
      let w = cast[FdWatcher](pev[].udata)
      # Stale-event guard: the watcher pointer in this event must still be the
      # CURRENT registration for its fd. A watcher that was unregistered and
      # pooled (then possibly reused for another fd/registration) must not be
      # dispatched — this is the generation-counter check.
      if w != nil and w.alive and loop.isCurrentWatcher(w):
        bumpStat(loop, eventsTotal)
        if Read in pev[].events: bumpStat(loop, eventsRead)
        if Write in pev[].events: bumpStat(loop, eventsWrite)
        if Error in pev[].events: bumpStat(loop, eventsError)
        if Hup in pev[].events: bumpStat(loop, eventsHup)
        if loop.slowThresholdMs > 0:
          let t0 = monoMs()
          w.callback(w.fd, pev[].events)
          let dt = monoMs() - t0
          if dt >= loop.slowThresholdMs and loop.slowCb != nil:
            loop.slowCb("fd", dt)
        else:
          w.callback(w.fd, pev[].events)
  if loop.stopFlag: return
  # Deferred and posted work queued by I/O callbacks drains here, in
  # the same turn instead of waiting for the next poll() call's
  # top-of-turn drain (each drain is a snapshot taken at entry, so
  # re-queued work still waits for a later drain and nothing can
  # livelock); the single microtask drain after them batches their
  # continuations with the I/O callbacks' own, before post-wait timers,
  # so a settled future does not wait a full extra turn. That keeps
  # the per-poll microtask bound at three drains.
  processDeferred(loop)
  drainPosted(loop)
  loop.drainMicrotasks()

  if loop.totalTimers > 0:
    # Timers may have expired during the I/O wait — recompute and fire them.
    let now2 = monoMs()
    pollNowMs = now2
    sampleWallClock(now2)
    processTimers(loop, now2)
  if loop.stopFlag: return

  sweepDead(loop)  # Check observers for variable changes
  if loop.observers.len > 0:
    for obs in loop.observers.mitems:
      if obs.alive:
        let val = obs.varPtr[]
        if val != obs.lastVal:
          obs.lastVal = val
          obs.cb(val)
      else:
        inc loop.obsDead
    if loop.obsDead > 64:
      loop.observers.keepItIf(it.alive)
      loop.obsDead = 0

  if loop.turnEndCbs.len > 0:
    for cb in loop.turnEndCbs:
      cb()

  if nEvents == 0 and loop.idleCbs.len > 0:
    var batch = 0
    for cb in loop.idleCbs.values:
      if batch >= MaxIdleBatch: break
      cb()
      inc batch

proc run*(loop: Loop) =
  loop.running = true
  loop.stopFlag = false
  while not loop.stopFlag:
    loop.poll()
  loop.running = false

proc runOnce*(loop: Loop) =
  loop.running = true
  loop.poll()
  loop.running = false
