# Contributing

| Path | Content |
|---|---|
| `src/main.rs` | command line |
| `src/authz.rs` | forward-auth service |
| `src/shared.rs` | settings of each project |
| `src/proxy.rs`, `src/pipeline.rs` | reverse proxy |
| `src/block.rs`, `src/metrics.rs` | block page and metrics |
| `crates/testbed` | vulnerable application and test suites |

Before a commit:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/e2e.sh
```

- Update `docs/` when the behaviour changes.
- Detectors and rules are in the [engine repository](https://github.com/rurueuh/WAF). After a new version there,
  change the tag in `Cargo.toml`.
- In shared mode, a project must never see or change anything of another project.

To work on the engine at the same time, use `path = "../WAF/crates/..."` for the `waf-*` dependencies.
