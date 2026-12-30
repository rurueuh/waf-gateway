# Behind Traefik, nginx or Envoy

With `authz`, your proxy sends a copy of each request to waf-gateway before it serves it. The answer is `200`
to let it pass or `403` to block it. The proxy keeps doing TLS, WebSockets and the connection to the
application.

```sh
waf-gateway authz /etc/waf/custom --log-format json --max-body 1048576
```

With Traefik:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: app-waf
spec:
  forwardAuth:
    address: http://waf.default.svc.cluster.local:8080/check/enforce
    forwardBody: true
    maxBodySize: 1048576
```

Without `forwardBody`, the rules on the body see nothing.

## Addresses

| Address | Use |
|---|---|
| `/check` | checks a request, blocks unless `--monitor` is set |
| `/check/enforce` | checks and blocks |
| `/check/monitor` | checks, logs, always answers `200` |
| `/healthz` | health check |
| `/metrics` | Prometheus metrics |
| `/rules` | the loaded rules |
| `POST /validate` | checks that new rules compile together with the loaded ones |
| `POST /scan` | tests a request described in JSON |

Only your proxy should be able to reach this port.

`/scan` takes a body like this one. `rules` is optional.

```json
{
  "method": "POST",
  "uri": "/login",
  "host": "app.example",
  "client": "203.0.113.9",
  "headers": {"content-type": "application/x-www-form-urlencoded"},
  "body": "user=alice",
  "rules": ""
}
```

## What it reads

The original request comes from the `X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-Host`,
`X-Forwarded-Proto` and `X-Forwarded-For` headers. The client address is the first one in
`X-Forwarded-For`, so your proxy must not accept these headers from clients. Traefik already removes them by
default.

A body larger than `--max-body` is checked up to that size.

## Memory

At most 32 MiB of bodies are held at once (`--body-budget`), and 60 MiB are used to decode them
(`--decode-budget`). A request that waits for more than 5 seconds gets `503`. A memory limit of 128 MiB is enough
for bodies up to 10 MB with the included rules. Rules with many decoding functions need more: a body that does not
fit in the decode budget is refused with `413`, and a warning at the start gives the largest size.

## Large uploads with Traefik

Traefik answers `401` by itself when a body is larger than `maxBodySize`. To accept large files, use two
routes:

- requests that match ``HeaderRegexp(`Content-Type`, `^multipart/`) || HeaderRegexp(`Content-Length`, `^[0-9]{7,}$`)``,
  with a higher priority and a middleware that has `forwardBody: false`
- all other requests, with `forwardBody: true` and `maxBodySize: 999999`

The address and headers of large uploads are still checked. Their content is not.

## Binary uploads

A photo or an archive can contain bytes that look like an attack by chance. `--allow-binary-uploads` leaves
the content of binary files out of the check. File names, text fields and text files (HTML, SVG, CSV) are
still checked. A form that is written in an unusual way is checked entirely.

A file with one invalid text byte counts as binary, so your application must never run uploaded files or
serve them as HTML.

## Headers for the application

A request that passes gets these headers. Your proxy can copy them to the application
(`authResponseHeaders` in Traefik).

| Header | Value |
|---|---|
| `x-waf-status` | `pass` |
| `x-waf-score` | score of the request |
| `x-waf-flagged` | `true` if it would have been blocked without monitor mode |
| `x-waf-rules` | rules that matched, or `none` |
| `x-waf-request-id` | the ID in the log, or `none` |

## Stopping

On `SIGTERM` it still answers for 5 seconds, then finishes the open requests. This leaves time for the proxy
to use another instance.
