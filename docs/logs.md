# Logs, metrics and block page

## Block page

A blocked browser gets a page with a request ID. A client that asks for JSON gets:

```json
{"blocked":true,"requestId":"7F3A9C21-B4D0E5F6"}
```

The client never sees which rule matched. Search for the ID in the logs to find it.

Use your own page with `--block-page page.html`. `{{REQUEST_ID}}`, `{{HOST}}` and `{{TIME}}` are replaced in
it.

## Logs

`RUST_LOG` sets the level, `info` by default. `--log-format json` writes one JSON object per line.

`authz` and `shared` write a `waf decision` line when at least one rule matches, and a `live connection` line
when a WebSocket or an event stream may open. Other requests are not logged.

| Field | Meaning |
|---|---|
| `event` | `block`, `monitor` (would have been blocked) or `hit` (matched, but allowed) |
| `request_id` | the ID on the block page |
| `host`, `client`, `method`, `uri` | the request, with at most 512 bytes of the address |
| `rule`, `rule_name` | first rule that matched |
| `rules` | all the rules that matched |
| `score`, `mode` | score and mode |
| `project` | `shared` only |

The address contains the query, so it can contain personal data.

A `live connection` line is written when the request is accepted. The gateway does not see the end of the
connection. Compare the line with the access log of your proxy to know which ones are still open.

| Field | Meaning |
|---|---|
| `event` | `live` |
| `kind` | `websocket` or `events` |
| `id` | the `Sec-WebSocket-Key` header, empty for an event stream |
| `host`, `uri` | the request, without the query |
| `server` | the `X-Forwarded-Server` header, the name of the proxy |
| `project` | `shared` only |

`serve` logs blocked requests with the request ID, client, method, path, rules and score. It does not log the
query.

## Metrics

`authz` and `shared` have Prometheus metrics on `/metrics`:

```
waf_requests_total{host,mode,decision}
waf_rule_hits_total{host,rule,name}
waf_tenant_config_ok{project}
```

`decision` is `allow`, `monitor` or `block`. `shared` adds a `project` label, and only `shared`
has `waf_tenant_config_ok`. The first 128 host names get their
own `host` label. The others are counted as `other`.
