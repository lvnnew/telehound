# telehound

Open-source access audit for Teleport Community Edition — who can access what, from offline snapshots or live collection.

[![CI](https://img.shields.io/github/actions/workflow/status/lvnnew/telehound/ci.yml?branch=main)](https://github.com/lvnnew/telehound/actions)
[![Release](https://img.shields.io/github/v/release/lvnnew/telehound)](https://github.com/lvnnew/telehound/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.23+-00ADD8?logo=go)](https://go.dev/)

| CLI demo | HTML report |
|----------|-------------|
| ![Demo](assets/demo.gif) | ![Report](assets/report-dark.png) |

> Screenshots are added as `assets/demo.gif` and `assets/report-dark.png` — see [assets/README.md](assets/README.md).

## Quickstart

```bash
go install github.com/lvnnew/telehound/cmd/telehound@latest
# or download a binary from GitHub Releases

telehound demo
telehound report --snapshot examples/demo.json --html report.html
```

## Connect to your cluster

```bash
telehound scan --identity /path/to/identity.pem --proxy teleport.example.com:443 -o snapshot.json
```

See [docs/auth.md](docs/auth.md) for Machine ID (tbot), tsh profiles, flags, and env vars.

## Commands

| Command | Description |
|---------|-------------|
| `scan` | Collect a cluster snapshot |
| `who-can RESOURCE` | Who can access a resource (`node/name` or name) |
| `what-can USER` | What a user can access |
| `risks` | Security risk rules on a snapshot |
| `orphans` | Hygiene: unused roles, stale bots, etc. |
| `report` | Summary + optional `--html` report |
| `demo` | Run showcase commands on embedded demo data |

Global flags: `--snapshot` / `-s`, `--config` / `-c`, `--format` (table\|json\|csv\|markdown), `--verbose`, `--no-color`.

## Docs

- [Authentication](docs/auth.md)
- [Configuration](docs/configuration.md)
- [Risk rules](docs/risk-rules.md)
- [FAQ](docs/faq.md)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## vs Teleport Enterprise Identity Security

telehound is a **portable CLI** for snapshot-based RBAC audit and hygiene checks on **Community Edition** clusters — no Teleport Enterprise license required for core workflows.

## Roadmap

- **v0.2** — dormant access detection, snapshot diff / alerts
- Prometheus metrics exporter
- Helm chart for scheduled scans + report delivery

## License

Apache License 2.0 — see [LICENSE](LICENSE).

telehound is an independent open-source project and is **not affiliated with Gravitational, Teleport, or their trademarks**.