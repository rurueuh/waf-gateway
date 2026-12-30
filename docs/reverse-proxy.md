# Reverse proxy

`serve` receives the requests, checks them and sends them to one application.

```sh
waf-gateway serve --listen 0.0.0.0:8080 --upstream http://my-app:3000
```

The application gets the request as the client wrote it. Decoding is only done for the check.

Before you use it:

- There is no TLS on either side. Put a proxy with TLS in front, and use an `http://` address for the
  application.
- WebSockets do not work.
- No `X-Forwarded-For` header is added, so the application sees the address of the WAF. The `remote_addr` of
  the rules is the address that opened the connection.
- A body larger than `--max-body` is refused with `413`.
- There is no limit on the number of connections.

If you already have Traefik, nginx or Envoy, use [`authz`](forward-auth.md) instead.

## Errors

| Status | Reason |
|---|---|
| `403` | blocked by a rule |
| `413` | body too large |
| `503` | too many large bodies at the same time |
| `502` | the application cannot be reached |
| `504` | the application did not answer within 60 seconds |

Responses are streamed. If the application stops sending for 60 seconds, the connection is closed.

Every response has an `x-waf-status` header: `pass`, `block` or `reject`.
