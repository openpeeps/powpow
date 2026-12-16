# examples/bench_pingpong_chronos.nims — build flags for the Chronos baseline.
# Release-grade numbers need optimizations: `nim c -r` picks these up
# automatically (same as `nimble benchChronos`). Add extra tuning flags here.
switch("define", "release")
switch("opt", "speed")
