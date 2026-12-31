# Coraza instead of the WAF engine

The image also has a second program, `waf-coraza`. It checks requests with
[Coraza](https://github.com/corazawaf/coraza) and the [OWASP Core Rule Set](https://coreruleset.org) (CRS). Use it if
you prefer these rules, or to compare them with the included ones.

It works like [`shared`](shared.md): same addresses, same answers, same logs and metrics, one settings file for
each project.

```sh
docker run --rm -p 8080:8080 -v ./tenants:/tenants --entrypoint waf-coraza ghcr.io/rurueuh/waf-gateway \
    --tenants-dir /tenants
```

Start with `/check/<project>/monitor`. CRS blocks more ordinary requests than the included rules.

## Settings of a project

The file name is `namespace_<project>.configmap_<project>-waf-tenant.coraza.json`. Every field is optional.

```json
{
  "managed": [
    {
      "id": 1000001,
      "name": "private",
      "enabled": true,
      "action": "block",
      "match": "all",
      "conditions": [{"field": "path", "op": "starts_with", "value": "/private"}]
    }
  ],
  "disabled": [942100],
  "exceptions": ["942100=/api/upload"],
  "maxBody": 1048576,
  "binaryUploads": true
}
```

| Field | Values |
|---|---|
| `action` | `block`, `log` or `score` (with a `score`) |
| `match` | `all` or `any` |
| `field` | `path`, `uri`, `query`, `method`, `host`, `user_agent`, `content_type`, `client_ip`, `body`, and `header`, `param`, `cookie` with a `name` |
| `op` | `equals`, `not_equals`, `contains`, `starts_with`, `ends_with`, `matches`, `in`, `len_gt`, `len_lt`, `sqli`, `xss`, `traversal` |

`ignoreCase` and `negate` can be added to a condition. A rule that cannot be used is left out, and the log says why.

The rule numbers are the ones of CRS. They look like the numbers of the included rules, but they are not the same rules.

## Score

CRS blocks from 5 points. These points are multiplied by 20, so a request is blocked from 100 as with the other
engine. The paranoia level is 1.

## Tools

`--tools 0.0.0.0:8081` opens a second port with `/rules`, `/validate` and `/scan`. Projects must not reach it.

## Limits

- CRS needs much more CPU. A page takes 0.5 ms on a recent desktop processor and about 10 ms on an older server, a JSON
  body of 4 KB with 240 values 35 ms and 400 ms, and 128 KB of text 0.5 s and several seconds.
- Only the first 128 KB of a JSON, form or text body are checked. A form with files (`multipart/form-data`) is checked up
  to `maxBody`. The rest of a longer body is not checked.
- Each project has one place for bodies over 16 KB. Pages and small forms do not wait for them. A large body that waits
  more than 20 seconds gets a `503`.
- A body with more than 10000 values is blocked.
- Responses are not checked.
- `serve` and `authz` do not exist for Coraza.
