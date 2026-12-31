# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/threadpool.nim - the thread pool as a C ABI (powpow/threadpool.h).
##
## The Nim pool is generic (`submitWork[T]` with closures). For C, T is
## `pointer`: the job function returns an opaque result pointer that the
## done callback receives (and owns). A small ref box carries the C
## function pointers and userdatas through the Nim closures; like the Nim
## pool's own task boxes it is created on the submitter thread, travels
## with the task, and is released on the dispatch thread. It holds only
## unmanaged fields (function pointers and `void*`), so no Nim allocation
## crosses threads inside it.
##
## Without threads (`-d:powpowNoThreads`) the Nim module compiles but every
## entry point raises `ThreadPoolError`; ffiGuard converts that to
## POWPOW_ERR_INTERNAL here, matching the native behavior.

import ./core
when not defined(powpowNoThreads):
  import ../threadpool as poolmod

when not defined(powpowNoThreads):
  type
    PowpowThreadpoolHandle* = ref object
      ## Opaque pool handle owned by the host, rooted in core's registry.
      pool: poolmod.ThreadPool

    JobBox = ref object
      jobFn: PowpowThreadpoolJobFn
      jobUserdata: pointer
      onDone: PowpowThreadpoolDoneCallback
      onError: PowpowThreadpoolErrorCallback
      userdata: pointer

    PowpowThreadpoolJobFn* = proc(userdata: pointer): pointer {.cdecl.}
    PowpowThreadpoolDoneCallback* = proc(result: pointer;
                                         userdata: pointer) {.cdecl.}
    PowpowThreadpoolErrorCallback* = proc(message: ptr PowpowString;
                                          userdata: pointer) {.cdecl.}

  var poolRegistry: HandleRegistry[PowpowThreadpoolHandle]
  initRegistry(poolRegistry)

  proc invalidArg(msg: string): cint {.inline.} =
    setLastError(msg)
    powErrInvalidArg

  proc poolFromHandle*(h: ptr PowpowThreadpoolHandle): poolmod.ThreadPool {.inline.} =
    if h == nil:
      return nil
    var tmp = cast[PowpowThreadpoolHandle](cast[pointer](h))
    result = tmp.pool
    wasMoved(tmp)

  proc powpow_threadpool_create*(size: cint;
                                 outPool: ptr ptr PowpowThreadpoolHandle): cint {.
    exportc, cdecl, dynlib.} =
    ## Create a thread pool (see threadpool.h).
    ffiGuard:
      if outPool == nil:
        return invalidArg("powpow_threadpool_create: out_pool is NULL")
      outPool[] = nil
      if size < 1:
        return invalidArg("powpow_threadpool_create: size must be >= 1")
      let wrapper = PowpowThreadpoolHandle(pool: poolmod.newThreadPool(int(size)))
      registryRegister(poolRegistry, wrapper)
      outPool[] = cast[ptr PowpowThreadpoolHandle](wrapper)
      return powOk
    return powErrInternal

  proc powpow_threadpool_submit*(poolH: ptr PowpowThreadpoolHandle;
                                 jobFn: PowpowThreadpoolJobFn;
                                 jobUserdata: pointer;
                                 onDone: PowpowThreadpoolDoneCallback;
                                 onError: PowpowThreadpoolErrorCallback;
                                 priority: cint;
                                 outHandle: ptr uint64): cint {.
    exportc, cdecl, dynlib.} =
    ## Queue a job (see threadpool.h).
    ffiGuard:
      let pool = poolFromHandle(poolH)
      if pool == nil:
        return invalidArg("powpow_threadpool_submit: pool is NULL")
      if jobFn == nil:
        return invalidArg("powpow_threadpool_submit: job is NULL")
      if priority < 0 or priority > 2:
        return invalidArg("powpow_threadpool_submit: priority out of range")
      if outHandle != nil:
        outHandle[] = 0
      let box = JobBox(jobFn: jobFn, jobUserdata: jobUserdata,
                       onDone: onDone, onError: onError, userdata: jobUserdata)
      let prio = case priority
        of 0: poolmod.JobLow
        of 2: poolmod.JobHigh
        else: poolmod.JobNormal
      let handle = pool.submitJob(
        job = proc(): pointer =
          box.jobFn(box.jobUserdata),
        cb = proc(res: pointer) =
          if box.onDone != nil:
            try:
              box.onDone(res, box.userdata)
            except CatchableError as e:
              setLastError(e.msg)
            except Defect as e:
              setLastError(e.msg),
        onError = proc(err: ref CatchableError) =
          if box.onError != nil:
            try:
              var view: PowpowString
              let msg = err.msg
              setStringView(addr view,
                            if msg.len > 0: cast[pointer](unsafeAddr msg[0])
                            else: nil,
                            msg.len)
              box.onError(addr view, box.userdata)
            except CatchableError as e:
              setLastError(e.msg)
            except Defect as e:
              setLastError(e.msg),
        priority = prio)
      if not handle.isValid():
        setLastError("powpow_threadpool_submit: pool is shutting down")
        return powErrClosed
      if outHandle != nil:
        outHandle[] = uint64(handle)
      return powOk
    return powErrInternal

  proc powpow_threadpool_cancel*(poolH: ptr PowpowThreadpoolHandle;
                                 handle: uint64;
                                 outCancelled: ptr cint): cint {.
    exportc, cdecl, dynlib.} =
    ## Cancel a queued job (see threadpool.h).
    ffiGuard:
      let pool = poolFromHandle(poolH)
      if pool == nil:
        return invalidArg("powpow_threadpool_cancel: pool is NULL")
      if outCancelled != nil:
        outCancelled[] = 0
      if handle == 0:
        return powOk
      let cancelled = pool.cancel(poolmod.JobHandle(handle))
      if outCancelled != nil:
        outCancelled[] = cint(cancelled)
      return powOk
    return powErrInternal

  proc powpow_threadpool_close*(poolH: ptr PowpowThreadpoolHandle): cint {.
    exportc, cdecl, dynlib.} =
    ## Graceful shutdown, handle kept (see threadpool.h).
    ffiGuard:
      let pool = poolFromHandle(poolH)
      if pool == nil:
        return powOk
      pool.closeThreadPool()
      return powOk
    return powErrInternal

  proc powpow_threadpool_shutdown*(poolH: ptr PowpowThreadpoolHandle): cint {.
    exportc, cdecl, dynlib.} =
    ## Immediate shutdown, handle kept (see threadpool.h).
    ffiGuard:
      let pool = poolFromHandle(poolH)
      if pool == nil:
        return powOk
      pool.shutdownThreadPool()
      return powOk
    return powErrInternal

  proc powpow_threadpool_destroy*(poolH: ptr PowpowThreadpoolHandle): cint {.
    exportc, cdecl, dynlib.} =
    ## Destroy a pool handle (graceful close first). NULL-safe.
    ensureInit()
    if poolH == nil:
      return powOk
    try:
      let wrapper = registryUnregister(poolRegistry, cast[pointer](poolH))
      if wrapper == nil:
        return invalidArg("powpow_threadpool_destroy: unknown pool handle")
      wrapper.pool.closeThreadPool()
      return powOk
    except CatchableError as e:
      setLastError(e.msg)
      return powErrInternal
    except Defect as e:
      setLastError(e.msg)
      return powErrInternal

else:
  # powpowNoThreads build: the pool module refuses every entry point with
  # ThreadPoolError, which ffiGuard would surface identically if we called
  # it; keep the exports present so symbols match the threaded build.
  type
    PowpowThreadpoolHandle* = ref object
      dummy: int
    PowpowThreadpoolJobFn* = proc(userdata: pointer): pointer {.cdecl.}
    PowpowThreadpoolDoneCallback* = proc(result: pointer;
                                         userdata: pointer) {.cdecl.}
    PowpowThreadpoolErrorCallback* = proc(message: ptr PowpowString;
                                          userdata: pointer) {.cdecl.}

  from ../threadpool import ThreadPool

  proc poolFromHandle*(h: ptr PowpowThreadpoolHandle): ThreadPool {.inline.} =
    ## NoThreads stub (see above): always nil.
    nil

  proc noThreads(what: string): cint {.inline.} =
    setLastError(what & ": threadpool requires a threads build " &
      "(the library was compiled with powpowNoThreads)")
    powErrInternal

  proc powpow_threadpool_create*(size: cint;
                                 outPool: ptr ptr PowpowThreadpoolHandle): cint {.
    exportc, cdecl, dynlib.} =
    if outPool != nil: outPool[] = nil
    noThreads("powpow_threadpool_create")

  proc powpow_threadpool_submit*(poolH: ptr PowpowThreadpoolHandle;
                                 jobFn: PowpowThreadpoolJobFn;
                                 jobUserdata: pointer;
                                 onDone: PowpowThreadpoolDoneCallback;
                                 onError: PowpowThreadpoolErrorCallback;
                                 priority: cint;
                                 outHandle: ptr uint64): cint {.
    exportc, cdecl, dynlib.} =
    noThreads("powpow_threadpool_submit")

  proc powpow_threadpool_cancel*(poolH: ptr PowpowThreadpoolHandle;
                                 handle: uint64;
                                 outCancelled: ptr cint): cint {.
    exportc, cdecl, dynlib.} =
    noThreads("powpow_threadpool_cancel")

  proc powpow_threadpool_close*(poolH: ptr PowpowThreadpoolHandle): cint {.
    exportc, cdecl, dynlib.} =
    noThreads("powpow_threadpool_close")

  proc powpow_threadpool_shutdown*(poolH: ptr PowpowThreadpoolHandle): cint {.
    exportc, cdecl, dynlib.} =
    noThreads("powpow_threadpool_shutdown")

  proc powpow_threadpool_destroy*(poolH: ptr PowpowThreadpoolHandle): cint {.
    exportc, cdecl, dynlib.} =
    powOk
