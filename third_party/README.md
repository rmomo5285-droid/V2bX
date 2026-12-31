# Third-party integrations

## Hysteria2 (`hysteria/`)

`hysteria/` retains `github.com/apernet/hysteria/core/v2 v2.14.1` and its MIT
license (`LICENSE.md`). V2bX adds the optional `AuthenticatedRequestHook`
interface for per-connection and per-datagram policy enforcement before
forwarding, plus a per-QUIC 1024 UDP association cap. Existing upstream
`RequestHook` implementations remain compatible.

See `hysteria/README.v2bx.md` for the patch boundary and root-module test
command.

The former `third_party/sing-box` and `third_party/quic-go` forks have been
removed; `anytls` and `tuic` are now served through `core/xray/` using the
`wyx2685/xray-core` fork.
