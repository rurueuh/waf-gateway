# Tests

```sh
cargo test --workspace
./scripts/e2e.sh
```

`e2e.sh` starts a vulnerable test application and puts the WAF in front of it. Then it sends attacks and normal
requests. It needs ports 8080 and 9000.

Never open the test application to a network. It has real security holes on purpose.

| Suite | What it does | Fails when |
|---|---|---|
| `attack` | a few attacks of each type | an attack works through the WAF |
| `sqli` | about 1000 SQL injections | an injection works through the WAF |
| `client` | normal requests | one is blocked |
| `benign` | about 1000 normal requests that look suspicious | one is blocked |

Each attack is also sent directly to the application, to check that it is a real attack.

One miss is accepted: a value that is only a column name, like `?id=id`. Blocking it would also block
`?sort=name`. Accepted misses are listed in `KNOWN_MISSES`.
