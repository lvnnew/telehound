# telehound

Open-source access audit for Teleport Community Edition — who can access what, from offline snapshots or live collection.

**Site:** [lvnnew.github.io/telehound](https://lvnnew.github.io/telehound/)

[![CI](https://img.shields.io/github/actions/workflow/status/lvnnew/telehound/ci.yml?branch=main)](https://github.com/lvnnew/telehound/actions)
[![Release](https://img.shields.io/github/v/release/lvnnew/telehound)](https://github.com/lvnnew/telehound/releases)
[![Site](https://img.shields.io/badge/site-lvnnew.github.io-2dd4bf)](https://lvnnew.github.io/telehound/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go)](https://go.dev/)

![Demo](assets/demo.gif)

## Install

```bash
# Go
go install github.com/lvnnew/telehound/cmd/telehound@latest

# Binary (Linux amd64) — VERSION resolves the latest GitHub release
VERSION=$(curl -sL -o /dev/null -w '%{url_effective}' https://github.com/lvnnew/telehound/releases/latest | sed 's#.*/v##')
curl -sL "https://github.com/lvnnew/telehound/releases/download/v${VERSION}/telehound_${VERSION}_linux_amd64.tar.gz" | tar xz
./telehound version

# Docker
docker run --rm ghcr.io/lvnnew/telehound:latest demo
```

Windows: prefer a terminal (PowerShell / cmd). Double-clicking `telehound.exe` in Explorer shows a short guide and can open the interactive demo.

## Quickstart

```bash
telehound demo
telehound demo --ui
telehound demo --diff
telehound report --snapshot examples/demo.json --html report.html
telehound report --snapshot examples/demo.json -o report.html
telehound risks --snapshot examples/demo.json --fail-on high
```

## Connect

```bash
telehound scan --identity ./identity.pem --proxy teleport.example.com:443 -o snapshot.json
telehound scan --identity ./identity.pem --activity 90d -o snapshot.json   # + audit aggregates
telehound scan --identity ./identity.pem --snapshot-dir ./snapshots --keep 14
telehound risks --snapshot snapshot.json --fail-on high
telehound dormant --snapshot snapshot.json
telehound diff --latest ./snapshots --notify slack --notify-on privileged
```

Auth & role YAML: [docs/auth.md](docs/auth.md) · [deploy/telehound-reader.yaml](deploy/telehound-reader.yaml)

## Commands

| Command | Description |
|---------|-------------|
| `scan` | Collect a cluster snapshot (`--activity 90d`; `--snapshot-dir` for cron) |
| `who-can RESOURCE` | Who can access a resource (compact by default; `--full` for tree) |
| `what-can USER` | What a user can access (compact by default; `--full` for tree) |
| `risks` | Security findings with severity pills |
| `orphans` | Unused roles, stale bots, expired tokens |
| `dormant` | Unused grants from audit activity (separate from risks) |
| `diff` | Compare two snapshots (access changes, inventory, findings) |
| `notify test` | Verify Telegram / Slack / webhook delivery |
| `report` | Summary + optional `--html` / `-o` |
| `ui` | Interactive TUI |
| `demo` | Showcase; `--ui` explorer; `--diff` snapshot diff |
| `version` | Print version, commit, and build date |

Persistent flags: `--snapshot/-s`, `--config/-c`, `--format auto|compact|tree|table|json|csv|markdown`, `--fail-on`, `--wide`, `--no-color` / `NO_COLOR`, `--verbose/-v`.

Command flags: `who-can` / `what-can` — `--full`, `--kind`, `--match`, `--by` (`who-can` also `--login`); `risks` — `--summary`, `--rule`, `--subject`; `dormant` — `--summary`, `--user`, `--role`, `--kind`, `--full`, `--include-bots`, `--by`, `--fail-on-dormant`; `diff` — `--latest`, `--privileged-only`, `--html` / `-o`, `--exit-code`, `--fail-on-privileged`, `--notify`; `scan` — `--activity`, `--max-events`, `--snapshot-dir`, `--keep`; `report` — `--html` / `-o`; `demo` / `ui` as above. `who-can` and `what-can` default to compact summaries.

## Docs

- [Site](https://lvnnew.github.io/telehound/) · [Authentication](docs/auth.md) · [Configuration](docs/configuration.md) · [CI gating](docs/ci-gating.md)
- [Risk rules](docs/risk-rules.md) · [Dormant access](docs/dormant.md) · [Snapshot diff](docs/diff.md) · [Notifications](docs/notifications.md) · [FAQ](docs/faq.md) · [Changelog](CHANGELOG.md)

## License

Apache-2.0. **Not affiliated with Gravitational/Teleport.**
