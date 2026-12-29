# telehound

Open-source access audit for Teleport Community Edition — who can access what, from offline snapshots or live collection.

[![CI](https://img.shields.io/github/actions/workflow/status/lvnnew/telehound/ci.yml?branch=main)](https://github.com/lvnnew/telehound/actions)
[![Release](https://img.shields.io/github/v/release/lvnnew/telehound)](https://github.com/lvnnew/telehound/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.23+-00ADD8?logo=go)](https://go.dev/)

![Demo](assets/demo.gif)

| Terminal | TUI | HTML report |
|----------|-----|-------------|
| ![CLI](assets/demo.png) | ![UI](assets/ui.png) | ![Report](assets/report-dark.png) |

## Quickstart

```bash
go install github.com/lvnnew/telehound/cmd/telehound@latest

telehound demo          # CLI showcase
telehound demo --ui     # interactive explorer
telehound report --snapshot examples/demo.json --html report.html
```

## Connect

```bash
telehound scan --identity ./identity.pem --proxy teleport.example.com:443 -o snapshot.json
telehound risks --snapshot snapshot.json --fail-on high
```

Auth & role YAML: [docs/auth.md](docs/auth.md) · [deploy/telehound-reader.yaml](deploy/telehound-reader.yaml)

## Commands

| Command | Description |
|---------|-------------|
| `scan` | Collect a cluster snapshot |
| `who-can RESOURCE` | Who can access a resource (tree by default) |
| `what-can USER` | What a user can access (tree by default) |
| `risks` | Security findings with severity pills |
| `orphans` | Unused roles, stale bots, expired tokens |
| `report` | Summary + optional `--html` |
| `ui` | Interactive TUI (Users / Resources / Risks / Orphans) |
| `demo` | Showcase; `--ui` opens the explorer on demo data |

Flags: `--snapshot/-s`, `--config/-c`, `--format auto\|tree\|table\|json\|csv\|markdown`, `--fail-on`, `--no-color` / `NO_COLOR`.

## Docs

- [Authentication](docs/auth.md) · [Configuration](docs/configuration.md) · [CI gating](docs/ci-gating.md)
- [Risk rules](docs/risk-rules.md) · [FAQ](docs/faq.md) · [e2e differential](test/e2e/README.md)

## vs Enterprise Identity Security

Portable CLI for Community (and Enterprise/Cloud) snapshots — no Enterprise license required for core audit.

## License

Apache-2.0. **Not affiliated with Gravitational/Teleport.**
