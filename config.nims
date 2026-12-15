# config.nims — io_uring is OPT-IN and epoll remains the Linux default.
#
# This file deliberately does NOT change the backend. The io_uring backend
# must be selected explicitly, exactly like any consumer of the library would:
#
#   nim c -d:powpowIoUring ...                      # direct nim build
#   clue test --features:io_uring                   # clue
#   nimble --features:io_uring <cmd>                # nimble feature
#   requires "powpow[io_uring]"                     # dependent package
#
# Enabling it here (e.g. `when defined(linux): switch("define",
# "features.powpow.io_uring")`) silently changes the repo's default build on
# Linux, which regresses the epoll path in benchmarks and tests.
#
# Compiler flags for release builds. `clue build --release` only sets
# `-d:release`; optimization (and anything else) is decided here so the hot
# path is built for speed rather than the size default.
when defined(release):
  switch("opt", "speed")

  # Benchmark-only speed flags, gated behind powpowPewPew so normal release
  # builds (and all downstream consumers) keep every runtime check on.
  # NOTE: no -march=native here: it miscompiles threadvar access with
  # Apple clang on some x86_64 hosts (startup EXC_BAD_ACCESS in tlv_get_addr)
  # and benchmark binaries should not be tied to the build host's CPU.
  when defined(powpowPewPew):
    switch("define", "danger")
    switch("assertions", "off")
    switch("boundChecks", "off")
    switch("overflowChecks", "off")
