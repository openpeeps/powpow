# examples/asyncio_httpserver_threads.nims — switch the whole powpow library
# to the `powpow/asyncio` future framework for this example (HttpServer
# runAsync, async handlers, async clients). Equivalent to building with
# `--features:asyncio`.
switch("define", "features.powpow.asyncio")
