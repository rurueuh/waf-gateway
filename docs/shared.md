# One instance for several projects

`shared` works like [`authz`](forward-auth.md), but each project has its own rules and settings.

```sh
waf-gateway shared --tenants-dir /etc/waf/tenants --log-format json
```

The project is part of the address: `/check/shop/enforce` or `/check/shop/monitor`. Your proxy sets this
address, not the client. Only the proxy should reach the port, because anyone who can reach it can use the
name of any project.

A project without settings gets the included rules. `/rules`, `/validate` and `/scan` are off in this mode, so
a project cannot see the rules of another one.

## Settings of a project

One JSON file for each project. Every field is optional.

```json
{
  "rules": "rule \"private\" { id 1000001 when path startswith \"/private\" { block } }",
  "disabled": [942106],
  "exceptions": ["942100=/api/upload"],
  "maxBody": 1048576,
  "binaryUploads": true
}
```

`maxBody` can be 16 MiB at most. `binaryUploads` is explained in [binary uploads](forward-auth.md#binary-uploads).

The file name is `namespace_<project>.configmap_<project>-waf-tenant.tenant.json`. This is the name that
[k8s-sidecar](https://github.com/kiwigrid/k8s-sidecar) gives to a ConfigMap, see
[the example](../examples/kubernetes/shared.yaml). `--tenant-file` changes the ConfigMap name. The project is
taken from the namespace, so one project cannot change the settings of another.

## Changes

The folder is read again every 2 seconds (`--reload-every`).

| Case | Result |
|---|---|
| a file changes | only this project is reloaded |
| a file has an error | the last good settings stay, and `waf_tenant_config_ok` is 0 |
| a file has an error at start | the included rules are used |
| a file is removed | the included rules are used |

## Memory

All request bodies together can use 128 MiB (`--body-budget`), and one project a quarter of it. A request that
waits for more than 5 seconds gets `503`.
