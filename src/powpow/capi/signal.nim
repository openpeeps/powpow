# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/capi/signal.nim - signal relay and OS signals as a C ABI.
##
## Wraps `powpow/signal`: integer-id pub/sub listeners on a relay bound to
## a loop (delivery is deferred onto the loop by Nim `emit`), plus OS
## signal bridging. Listener records are registry-rooted wrappers around
## the Nim `ListenerHandle`; the callback trampoline captures a small box
## (C function pointer + userdata + the id to report) and releases it with
## the Nim closure.

import ./core
import ./loop as capiloop
import ../signal as sigmod

type
  PowpowSignalRelayHandle = ref object
    relay: sigmod.SignalRelay
    maxSignals: int

  PowpowSignalListenerHandle = ref object
    handle: sigmod.ListenerHandle

  SignalBox = ref object
    cb: PowpowSignalCallback
    userdata: pointer
    signalId: uint32

  PowpowSignalCallback* = proc(signalId: uint32; userdata: pointer) {.cdecl.}

var
  relayRegistry: HandleRegistry[PowpowSignalRelayHandle]
  listenerRegistry: HandleRegistry[PowpowSignalListenerHandle]

initRegistry(relayRegistry)
initRegistry(listenerRegistry)

proc invalidArg(msg: string): cint {.inline.} =
  setLastError(msg)
  powErrInvalidArg

proc validOsSignal(v: cint): bool {.inline.} =
  case v
  of 1, 2, 3, 10, 12, 13, 14, 15, 16, 17, 29: true
  else: false

proc callSignal(box: SignalBox) {.inline.} =
  if box.cb != nil:
    try:
      box.cb(box.signalId, box.userdata)
    except CatchableError as e:
      setLastError(e.msg)
    except Defect as e:
      setLastError(e.msg)

proc checkedRelay(h: ptr PowpowSignalRelayHandle): PowpowSignalRelayHandle {.inline.} =
  ## Owned reference from a C handle for use inside one export call: the
  ## cast does not inc, `result = tmp` does, and wasMoved cancels the
  ## temporary's own decrement. Net zero (see capi/http_server.nim).
  if h == nil:
    return nil
  var tmp = cast[PowpowSignalRelayHandle](cast[pointer](h))
  result = tmp
  wasMoved(tmp)

proc powpow_signal_relay_create*(loopH: ptr capiloop.PowpowLoopHandle;
                                 maxSignals: cint;
                                 outRelay: ptr ptr PowpowSignalRelayHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create a signal relay (see signal.h).
  ffiGuard:
    if loopH == nil:
      return invalidArg("powpow_signal_relay_create: loop is NULL")
    if maxSignals <= 0:
      return invalidArg("powpow_signal_relay_create: max_signals must be > 0")
    if outRelay == nil:
      return invalidArg("powpow_signal_relay_create: out_relay is NULL")
    outRelay[] = nil
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil:
      return invalidArg("powpow_signal_relay_create: loop is NULL")
    if lp.closed:
      setLastError("powpow_signal_relay_create: loop is closed")
      return powErrClosed
    let wrapper = PowpowSignalRelayHandle(
      relay: sigmod.newSignalRelay(lp, int(maxSignals)),
      maxSignals: int(maxSignals))
    registryRegister(relayRegistry, wrapper)
    outRelay[] = cast[ptr PowpowSignalRelayHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_signal_relay_create_os*(loopH: ptr capiloop.PowpowLoopHandle;
                                    outRelay: ptr ptr PowpowSignalRelayHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Create an OS-signal-sized relay (see signal.h).
  ffiGuard:
    if loopH == nil:
      return invalidArg("powpow_signal_relay_create_os: loop is NULL")
    if outRelay == nil:
      return invalidArg("powpow_signal_relay_create_os: out_relay is NULL")
    outRelay[] = nil
    let lp = capiloop.loopFromHandle(cast[pointer](loopH))
    if lp == nil:
      return invalidArg("powpow_signal_relay_create_os: loop is NULL")
    if lp.closed:
      setLastError("powpow_signal_relay_create_os: loop is closed")
      return powErrClosed
    let wrapper = PowpowSignalRelayHandle(
      relay: sigmod.newOsSignalRelay(lp), maxSignals: 32)
    registryRegister(relayRegistry, wrapper)
    outRelay[] = cast[ptr PowpowSignalRelayHandle](wrapper)
    return powOk
  return powErrInternal

proc powpow_signal_relay_destroy*(relayH: ptr PowpowSignalRelayHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Destroy a relay handle. NULL-safe (see signal.h).
  ensureInit()
  if relayH == nil:
    return powOk
  try:
    let wrapper = registryUnregister(relayRegistry, cast[pointer](relayH))
    if wrapper == nil:
      return invalidArg("powpow_signal_relay_destroy: unknown relay handle")
    wrapper.relay.close()
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc listenImpl(wrapper: PowpowSignalRelayHandle; signalId: int;
               once: bool; cb: PowpowSignalCallback; userdata: pointer;
               outListener: ptr ptr PowpowSignalListenerHandle;
               what: string): cint {.inline.} =
  ## Shared listen path. `signalId` is already validated by the caller.
  if cb == nil:
    return invalidArg(what & ": cb is NULL")
  if outListener == nil:
    return invalidArg(what & ": out_listener is NULL")
  let box = SignalBox(cb: cb, userdata: userdata, signalId: uint32(signalId))
  let li = if once:
             wrapper.relay.listenOnce(signalId, proc() = callSignal(box))
           else:
             wrapper.relay.listen(signalId, proc() = callSignal(box))
  let lw = PowpowSignalListenerHandle(handle: li)
  registryRegister(listenerRegistry, lw)
  outListener[] = cast[ptr PowpowSignalListenerHandle](lw)
  powOk

proc powpow_signal_relay_listen*(relayH: ptr PowpowSignalRelayHandle;
                                 signalId: cint; once: cint;
                                 cb: PowpowSignalCallback;
                                 userdata: pointer;
                                 outListener: ptr ptr PowpowSignalListenerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Subscribe to an integer signal id (see signal.h).
  ffiGuard:
    let wrapper = checkedRelay(relayH)
    if wrapper == nil:
      return invalidArg("powpow_signal_relay_listen: relay is NULL")
    if signalId < 0 or int(signalId) >= wrapper.maxSignals:
      return invalidArg("powpow_signal_relay_listen: signal_id out of range")
    return listenImpl(wrapper, int(signalId), once != 0, cb, userdata,
                      outListener, "powpow_signal_relay_listen")
  return powErrInternal

proc powpow_signal_relay_listen_os*(relayH: ptr PowpowSignalRelayHandle;
                                    osSignal: cint; once: cint;
                                    cb: PowpowSignalCallback;
                                    userdata: pointer;
                                    outListener: ptr ptr PowpowSignalListenerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Subscribe to an OS signal (see signal.h).
  ffiGuard:
    let wrapper = checkedRelay(relayH)
    if wrapper == nil:
      return invalidArg("powpow_signal_relay_listen_os: relay is NULL")
    if not validOsSignal(osSignal):
      return invalidArg("powpow_signal_relay_listen_os: unknown os_signal")
    let sig = sigmod.OsSignal(int(osSignal))
    let platformId = int(sig.signalNumber())
    if platformId < 0 or platformId >= wrapper.maxSignals:
      return invalidArg("powpow_signal_relay_listen_os: relay too small " &
        "for this signal (use powpow_signal_relay_create_os)")
    # Register through the OsSignal overload so Nim applies the same
    # platform mapping listenImpl would otherwise duplicate.
    if cb == nil:
      return invalidArg("powpow_signal_relay_listen_os: cb is NULL")
    if outListener == nil:
      return invalidArg("powpow_signal_relay_listen_os: out_listener is NULL")
    let box = SignalBox(cb: cb, userdata: userdata,
                        signalId: uint32(platformId))
    let li = if once != 0:
               wrapper.relay.listenOnce(sig, proc() = callSignal(box))
             else:
               wrapper.relay.listen(sig, proc() = callSignal(box))
    let lw = PowpowSignalListenerHandle(handle: li)
    registryRegister(listenerRegistry, lw)
    outListener[] = cast[ptr PowpowSignalListenerHandle](lw)
    return powOk
  return powErrInternal

proc powpow_signal_listener_unlisten*(listenerH: ptr PowpowSignalListenerHandle): cint {.
  exportc, cdecl, dynlib.} =
  ## Unsubscribe a listener and free its handle. NULL-safe (see signal.h).
  ensureInit()
  if listenerH == nil:
    return powOk
  try:
    let wrapper = registryUnregister(listenerRegistry,
                                     cast[pointer](listenerH))
    if wrapper == nil:
      return invalidArg("powpow_signal_listener_unlisten: unknown listener handle")
    if wrapper.handle != nil:
      sigmod.unlisten(wrapper.handle)
    return powOk
  except CatchableError as e:
    setLastError(e.msg)
    return powErrInternal
  except Defect as e:
    setLastError(e.msg)
    return powErrInternal

proc powpow_signal_relay_emit*(relayH: ptr PowpowSignalRelayHandle;
                               signalId: cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Emit a signal id onto the loop (see signal.h). Loop thread only.
  ffiGuard:
    let wrapper = checkedRelay(relayH)
    if wrapper == nil:
      return invalidArg("powpow_signal_relay_emit: relay is NULL")
    if signalId < 0 or int(signalId) >= wrapper.maxSignals:
      return invalidArg("powpow_signal_relay_emit: signal_id out of range")
    wrapper.relay.emit(int(signalId))
    return powOk
  return powErrInternal

proc powpow_signal_relay_watch_os_signal*(relayH: ptr PowpowSignalRelayHandle;
                                          osSignal: cint): cint {.
  exportc, cdecl, dynlib.} =
  ## Deliver one OS signal to this relay (see signal.h).
  ffiGuard:
    let wrapper = checkedRelay(relayH)
    if wrapper == nil:
      return invalidArg("powpow_signal_relay_watch_os_signal: relay is NULL")
    if not validOsSignal(osSignal):
      return invalidArg("powpow_signal_relay_watch_os_signal: unknown os_signal")
    wrapper.relay.watchOsSignal(sigmod.OsSignal(int(osSignal)))
    return powOk
  return powErrInternal

proc powpow_signal_relay_watch_os_signals*(relayH: ptr PowpowSignalRelayHandle;
                                           signals: ptr cint; count: csize_t): cint {.
  exportc, cdecl, dynlib.} =
  ## Deliver several OS signals to this relay (see signal.h).
  ffiGuard:
    let wrapper = checkedRelay(relayH)
    if wrapper == nil:
      return invalidArg("powpow_signal_relay_watch_os_signals: relay is NULL")
    if count > 0 and signals == nil:
      return invalidArg("powpow_signal_relay_watch_os_signals: signals is NULL but count > 0")
    if count == 0:
      return powOk
    var sigs: seq[sigmod.OsSignal]
    let arr = cast[ptr UncheckedArray[cint]](signals)
    for i in 0 ..< int(count):
      if not validOsSignal(arr[i]):
        return invalidArg("powpow_signal_relay_watch_os_signals: unknown os_signal")
      sigs.add(sigmod.OsSignal(int(arr[i])))
    wrapper.relay.watchOsSignals(sigs)
    return powOk
  return powErrInternal
