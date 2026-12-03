## examples/h2_async.nim — Async H2 server + async client demo.
##
## The per-server async handler may `await` directly (DB, timers,
## `AsyncH2Client`, ...) while the loop is pumped cooperatively with
## asyncdispatch (`runAsync`: `poll(0)` + `sleepAsync`). The client
## multiplexes concurrent awaits over shared connections, with optional
## total/connect deadlines.
##
## Run:
##   nim c -r examples/h2_async.nim

import ../src/powpow
import std/asyncdispatch

proc handler(req: H2Request, res: H2Response): Future[void] {.async.} =
  if req.path == "/slow":
    # Simulate async work (DB query, upstream fetch, ...) without
    # blocking the loop: sibling streams proceed meanwhile.
    await sleepAsync(50)
    res.send("slow response (awaited 50ms)")
  else:
    res.send("h2 hello " & req.path)

proc main() {.async.} =
  let server = newAsyncH2Server(handler)
  server.listen("127.0.0.1", 8443)
  let srvFut = server.runAsync()
  await sleepAsync(5)

  let client = newAsyncH2Client(timeoutMs = 5000, connectTimeoutMs = 2000)
  try:
    let r = await client.get("127.0.0.1", 8443, false, "/")
    echo r.status, " len=", r.body.len

    # multiplexed: both in flight on one connection
    let a = client.get("127.0.0.1", 8443, false, "/a")
    let b = client.get("127.0.0.1", 8443, false, "/slow")
    echo (await a).status, " ", (await b).status
  except H2ClientError as e:
    # Timeout / reset / refused. Note: crossing `await` appends an
    # "Async traceback" suffix, so match the prefix, not `==`.
    echo "h2 error: ", e.msg
  finally:
    client.close()

  server.stop()
  await srvFut
  echo "done"

waitFor main()
