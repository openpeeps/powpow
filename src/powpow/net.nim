# A high-performance, event notification library for Nim.
#
# (c) 2026 George Lemon | MIT License
#          Made by Humans from OpenPeeps
#          https://github.com/openpeeps/powpow

## powpow/net — Non-blocking TCP and UDP transport layer.
##
## Import this module to get TCP server/client and UDP socket support:
##
##   import powpow/net
##
## Or just `import powpow` to get everything.

import ./loop
import ./types

import ./net/common
import ./net/tcp
import ./net/tls
import ./net/udp
when not ntlsEnabled:
  # DTLS is OpenSSL-only; under ntls it stays out of the umbrella so a
  # pure build never links libssl. Import powpow/net/dtls directly to
  # opt back into OpenSSL for DTLS.
  import ./net/dtls
import ./net/dns
import ./stream

export common
export tcp
export tls
export udp
when not ntlsEnabled:
  export dtls
export dns
export stream
export loop
export types
