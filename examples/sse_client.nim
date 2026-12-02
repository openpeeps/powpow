## examples/sse_client.nim — Streaming H1 client demo (Server-Sent Events).
##
## Consumes `/events` incrementally with `requestStream` + `nextEvent`:
## headers first, then one event at a time, without ever buffering the
## whole body. Run `examples/sse_server.nim` first (port 9007), then:
##   nim c -r examples/sse_client.nim

import ../src/powpow
import std/[asyncdispatch, options, strutils]

proc main() {.async.} =
  let client = newAsyncHttpClient()
  try:
    let stream = await client.getStream("http://localhost:9007/events")
    echo "status: ", stream.getStatusCode().int
    echo "type:   ", stream.getHeaderValue("content-type")
    while true:
      let ev = await stream.nextEvent()
      if ev.isNone:
        break
      let e = ev.get
      echo "event: name=", (if e.event.len > 0: e.event else: "message"),
           " id=", e.id, " data=", e.data.replace("\n", "\\n")
    echo "stream closed by server"
  except HttpError as e:
    echo "error:  ", e.msg
  client.close()

waitFor main()
