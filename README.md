# waf-gateway

Puts the [WAF engine](https://github.com/rurueuh/WAF) in front of web applications. It is one program and
one container image, without a database. The rules are included.

It can run in three ways:

| Command | Use |
|---|---|
| `authz` | Traefik, nginx or Envoy asks it if a request may pass |
| `shared` | the same, for several projects that each have their own rules |
| `serve` | reverse proxy in front of one application |

## Try it

```sh
docker run --rm -p 8080:8080 ghcr.io/rurueuh/waf-gateway
curl -i http://localhost:8080/check -H "X-Forwarded-Uri: /search?q=shoes"
```

You get `200` when the request may pass and `403` when it is blocked.

As a reverse proxy:

```sh
docker run --rm -p 8080:8080 ghcr.io/rurueuh/waf-gateway \
    serve --listen 0.0.0.0:8080 --upstream http://my-app:3000
```

Start with `--monitor`. Nothing is blocked, and the log shows what would have been.

## Options

You can add your own rule files or folders at the end of each command.

| Option | Meaning |
|---|---|
| `--monitor` | block nothing, only log |
| `--disable 942106,913200` | leave rules out |
| `--except 942100=/api/upload` | leave a rule out under one path |
| `--threshold` | from which confidence a detector matches (50) |
| `--anomaly` | from which score a request is blocked (100) |
| `--max-body` | how many bytes of the body are checked (131072) |
| `--body-budget`, `--decode-budget` | MiB of memory for the bodies checked at the same time (`authz` and `shared`) |
| `--no-builtin-rules` | use only your own rules |
| `--block-page` | your own HTML page |
| `--log-format json` | logs as JSON |

`waf-gateway <command> --help` shows the rest.

## Documentation

- [Behind Traefik, nginx or Envoy](docs/forward-auth.md)
- [One instance for several projects](docs/shared.md)
- [Reverse proxy](docs/reverse-proxy.md)
- [Coraza instead of the WAF engine](docs/coraza.md)
- [Logs, metrics and block page](docs/logs.md)
- [Tests](docs/tests.md)
- Kubernetes examples: [one application](examples/kubernetes/authz.yaml), [several projects](examples/kubernetes/shared.yaml)
- [How to write rules](https://github.com/rurueuh/WAF/blob/main/docs/rules.md)

## Limits

There is no TLS, no rate limiting and no IP reputation. Use the proxy in front of it for that. Responses are
not checked.

## License

Apache-2.0, see [LICENSE](LICENSE).
