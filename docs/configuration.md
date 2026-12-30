# Configuration

## Snapshot input

```bash
telehound risks --snapshot examples/demo.json
# or
export TELEHOUND_SNAPSHOT=examples/demo.json
telehound who-can node/prod-db-01
```

Create snapshots with `telehound scan` (see [auth.md](auth.md)) or use checked-in sample data under `examples/`.

## Risk analysis config

```bash
telehound risks --config examples/telehound.yaml --snapshot examples/demo.json
```

YAML shape:

```yaml
risks:
  dangerous_logins: [root, Administrator, "*"]
  dangerous_kube_groups: [system:masters]
  disabled_rules: [wildcard-login]
  ignore_presets: false
  ignore:
    - id: dangerous-login
      role: break-glass
  severity_overrides:
    wildcard-labels: medium
```

`telehound risks --summary` / `--rule` / `--subject` filter the table. Full rule reference: [risk-rules.md](risk-rules.md).

Optional dormant section:

```yaml
dormant:
  window: 90d
  exclude_users: []
  exclude_roles: []
```

See [dormant.md](dormant.md).

## Diff & notifications

```bash
telehound diff old.json new.json --html diff.html
telehound diff --latest ./snapshots --notify slack --notify-on privileged
```

Notification secrets are environment variables only (`TELEHOUND_SLACK_WEBHOOK`, `TELEHOUND_TELEGRAM_*`, `TELEHOUND_WEBHOOK_URL`). See [diff.md](diff.md) and [notifications.md](notifications.md).

## Output format

```bash
telehound what-can bob -s examples/demo.json          # compact summary (auto)
telehound what-can bob -s examples/demo.json --full   # full grant tree
telehound what-can bob -s examples/demo.json --kind node --match 'prod-*'
telehound who-can node/prod-db-01 -s examples/demo.json
telehound risks -s examples/demo.json --format json
```

| `--format` | Use case |
|------------|----------|
| `auto` | Compact summary for who-can/what-can; bordered table elsewhere |
| `tree` | Full access grant tree with *why* (`--full` on what-can/who-can) |
| `table` | Bordered lipgloss table + severity pills |
| `json` / `csv` / `markdown` | Machine formats (no summary cards) |

`--no-color` and `NO_COLOR` disable ANSI. `--fail-on high` exits 2 for CI — see [ci-gating.md](ci-gating.md).

## HTML report

```bash
telehound report --snapshot examples/demo.json --html report.html
telehound report --snapshot examples/demo.json -o report.html
```

Self-contained HTML dashboard (Overview, Risks, Broadest roles, Users, Resources, Roles, Orphans, Dormant). Grants are embedded once as JSON and rendered client-side; the page does not dump every access edge as a table row. Open a section with a hash (`report.html#risks`). The header shows **Scanned by** (snapshot tool version) and **Report by** (the binary that wrote the HTML).

When `--html` / `-o` is set, stdout is a single line (`✓ HTML report written to … (size)`). Without `-o`, `report` still prints the terminal summary.

Summary cards show **risk** severity counts plus separate **HYGIENE** (orphans) and **DORMANT** counts. Table Evidence truncates to the terminal width (fallback 120); pass `--wide` for full text.