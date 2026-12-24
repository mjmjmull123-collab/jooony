# jooony-core (هسته جونی)

**License:** `core/` is under the PolyForm Noncommercial License 1.0.0 (see `core/LICENSE`).
Commercial use, resale, or bundling into paid panels requires written permission from the author;
commercial licensing is available on request. `panel/` is NOT covered by this license.

Compact chameleon tunnel core. Independent crate inside this repo; it does not
touch the Go panel under `panel/`.

- Inner security: `snow` Noise_IK_25519_ChaChaPoly_BLAKE2s (keypair + optional PSK bound as prologue). Invalid handshakes are closed silently.
- Multiplexing: framed mux (`src/mux.rs`) — many TCP streams over a few encrypted sessions (`sessions` pool).
- Outer transports: `tcp`, `tls` (tokio-rustls, configurable SNI/ALPN, self-signed fallback), `httpupgrade` (HTTP/1.1 Upgrade), `ws` (WebSocket), `auto` (ordered fallback chain).
- Anti-DPI: profile-driven record padding, optional write fragmentation + jitter, optional idle chaff.

## Directions

| mode | dialer (opens streams, listens fwd_ports) | listener (accepts sessions, forwards to 127.0.0.1:port) |
|---|---|---|
| `direct` | Entry (Iran) | Exit (Foreign) |
| `reverse` | Exit (Foreign) | Entry (Iran) |

## CLI

```
jooony-core genkey            # keypair + psk JSON
jooony-core version           # 0.1.0
jooony-core --list-profiles   # profile specs + min CPU/RAM JSON
jooony-core run -c config.json
```

## Config example (direct, Entry/Iran side)

```json
{
  "role": "entry",
  "mode": "direct",
  "transport": "auto",
  "chain": ["tcp", "tls", "httpupgrade", "ws"],
  "profile": "balanced",
  "listen": "[::]:8443",
  "peer": "203.0.113.10:8443",
  "key": "<this node private key>",
  "peer_key": "<exit public key>",
  "psk": "<shared psk>",
  "fwd_ports": "8080,8000-8005",
  "fwd_listen": "::",
  "sni": "www.microsoft.com",
  "ws_path": "/jooony",
  "alpn": "http/1.1",
  "health_listen": "127.0.0.1:9100"
}
```

`exit` + `direct` (and `entry` + `reverse`) use `"listen": "[::]:8443"` and an
empty `"peer"`. `peer_key` is required on both sides (Noise IK responder needs
the initiator's static key). `tls_cert`/`tls_key` (PEM) are optional; without
them the TLS transport generates a self-signed cert for `sni`. Dialers pin the
peer cert when `tls_cert` is set, otherwise accept any cert (Noise IK is the
real authentication). `fwd_ports`: `"8080"`, `"8080,8443"`, `"8000-8005"`
(max 64 expanded). IPv6 accepted as `[::]:port` / `[addr]:port`; `fwd_listen`
`"::"` is dual-stack.

## Build / test

Local host: do not build here (937 MiB RAM). Push and let
`.github/workflows/build-core.yml` run `cargo test` and build musl binaries
(`jooony-core-linux-amd64`, `jooony-core-linux-arm64`). Tag `core-v*` attaches
them to a GitHub Release without touching the panel's Latest release.
