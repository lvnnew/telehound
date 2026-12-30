# Contributing

## Requirements

- Go **1.24+** (see `go.mod` / `toolchain`; CI uses the module toolchain). Go 1.27 needs `charlievieth/strcase` ≥ v0.0.6 (pulled transitively).
- `make test` before opening a PR

## Workflow

```bash
git clone https://github.com/lvnnew/telehound.git
cd telehound
make build
make test
make lint   # optional locally; CI runs golangci-lint
```

## Code guidelines

- Keep the **CLI and analysis packages** free of `github.com/gravitational/teleport/lib` imports — use `teleport/api` only where live cluster access is required.
- Match existing package layout: `cmd/`, `internal/cli`, `internal/analyze`, `internal/snapshot`.
- Add tests for RBAC and risk logic changes (`internal/analyze`, `internal/rbac`).

## License

Contributions are licensed under [Apache-2.0](LICENSE).