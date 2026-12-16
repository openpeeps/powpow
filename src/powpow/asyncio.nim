# asyncio — async/await for Nim on the powpow event loop.
#
# Mirrors `std/asyncdispatch` naming (`{.async.}`, `await`, `Future[T]`,
# `sleepAsync`, `waitFor`, `gather`, `race`, `asyncCheck`) with a custom
# `Future` + macro pair driven by powpow (`epoll`/`kqueue`/`IOCP`, or the
# opt-in Linux `io_uring` backend — asyncio only uses the public `Loop` API).
#
# ```nim
# import powpow/asyncio
#
# proc main(): Future[void] {.async.} =
#   await sleepAsync(100)
#   echo "tick"
#
# waitFor main()
# ```

import ./asyncio/futures
import ./asyncio/asyncmacro
import ./asyncio/eventloop
import ./asyncio/timers
import ./asyncio/tasks
import ./asyncio/sync
import ./asyncio/resolve
import ./asyncio/datagrams
import ./asyncio/files
from ./types import iouEnabled
from ./net/tcp import AsyncStream, AsyncServer, AsyncStreamClosedError,
  connectAsync, serve, recvSome, recvExactly, recvLine, send, isClosed, close
when not iouEnabled:
  from ./net/tcp import serveSharedFd

export futures
export asyncmacro
export eventloop
export timers
export tasks
export AsyncStream
export AsyncServer
export AsyncStreamClosedError
export connectAsync
export serve
export recvSome
export recvExactly
export recvLine
export send
export isClosed
export close
when not iouEnabled:
  export serveSharedFd
export sync
export resolve
export datagrams
export files
