# FAQ

### Does telehound import AGPL Teleport server code?

No. The CLI links **`github.com/gravitational/teleport/api`** (client stubs) for live `scan` only. Analysis runs on **your JSON snapshots** with no `teleport/lib` import in the audit engine.

### Do I need Teleport Enterprise?

No. telehound targets **Teleport Community Edition** clusters and offline snapshots. It does not replace Teleport Enterprise Identity Security products.

### Can I run fully offline?

Yes. Use `examples/demo.json` or a snapshot from `telehound scan`. Commands like `risks`, `who-can`, `report` never require network access when `--snapshot` is set.

### Which Teleport versions are supported?

`scan` uses the Teleport public API module pinned in [go.mod](../go.mod). Use a proxy/auth version compatible with that API release. Snapshots are version-agnostic JSON; re-scan after major Teleport upgrades if resource shapes change.

### Why false positives?

Common causes:

- **Wildcard rules** flag broad roles that are intentional break-glass policy — use `ignore` or `severity_overrides`.
- **Unused roles** depend on resources present in the snapshot; partial inventory looks like unused access.
- **Dangerous logins** match literal names; wildcard SSH logins are separate (`wildcard-login`).

Tune [examples/telehound.yaml](../examples/telehound.yaml) and see [risk-rules.md](risk-rules.md).

### Which Go versions are supported?

Build with the Go version in [`go.mod`](../go.mod) (`go` / `toolchain` lines). Teleport API pulls `charlievieth/strcase`; v0.0.6+ is required for Go 1.27 (Unicode 17). Older strcase panics at startup on that toolchain.

