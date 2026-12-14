# V2bX Hysteria core patch

Based on `github.com/apernet/hysteria/core/v2 v2.13.0`, preserving the upstream
license and module layout. V2bX adds the optional `AuthenticatedRequestHook`
interface. Existing upstream `RequestHook` implementations remain compatible.

The UDP association hook receives the authenticated connection ID and session ID
after the outbound ACL succeeds. Every reassembled outgoing packet is checked
after address rewriting and before `UDPConn.WriteTo`, including packets after
the initial sniff operation. Rejections drop the offending packet; they do not
disconnect unrelated TCP streams on the QUIC connection.

The patch also checks QUIC source-IP admission, rechecks identity after TCP
sniffing, and accounts replayed bytes. Auth-state reads use the authentication
mutex. Each QUIC connection holds at most 1024 UDP associations, including
sessions waiting for fragment completion; existing associations keep working
at capacity and idle cleanup releases slots.

Validate from the root module with:

```sh
go test github.com/apernet/hysteria/core/v2/server
```
