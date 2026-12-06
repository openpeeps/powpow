# Security Policy

> [!IMPORTANT]
> **Note:** powpow is pre-1.0 (`0.2.8`) and pre-production hardening.
> See the `README.md` warning and the Security roadmap. Reporting is still
> welcome: it directly shapes the hardening work.

## Supported Versions

Only the latest release line receives security fixes. There is no LTS
while `0.x` is moving fast.

| Version | Supported          |
| ------- | ------------------ |
| 0.2.x (latest patch, currently 0.2.8) | :white_check_mark: |
| < 0.2   | :x:                |

If you are on an older tag, upgrade to the latest `0.2.x` first and
confirm the issue still reproduces.

## Reporting a Vulnerability

**Do not open a public issue for a suspected vulnerability.**

1. Go to the **Security** tab → **Report a vulnerability**
   (GitHub private vulnerability reporting).
2. Include:
   - powpow version (`nimble dump` / tag) + Nim version + OS
   - affected surface: HTTP/1, HTTP/2, WebSocket, multipart, TLS/DTLS,
     static file serving, rate limiter, etc.
   - minimal repro: Nim snippet or raw request bytes + server config
     (`maxBodySize`, timeouts, TLS on/off)
   - impact: crash / hang / memory growth / smuggling / path escape / etc.
   - whether it reproduces on `main`

### What to expect

- Acknowledgement within **72 hours**.
- Triage + severity assessment within **7 days**.
- Fix or mitigation plan for accepted issues; coordinated disclosure
  before any public details.
- If declined, a reason (e.g. out of scope, needs more info, already fixed
  on `main`).

Low-risk bugs (non-exploitable crashes in examples, hardening wishes)
can go as normal public issues instead.

## Scope notes

In-scope: request/response parsers, body limits bypasses, request
smuggling / desync, header injection, path traversal / symlink escape in
`serveStatic`, WS handshake/frame abuse, DoS via unbounded buffering or
slowloris, TLS misconfiguration in shipped examples.

Please call out explicitly if your report needs `io_uring`,
multi-threaded (`SO_REUSEPORT` + threadpool), or DTLS/Unreliable paths, 
repro depends heavily on backend and threading.
