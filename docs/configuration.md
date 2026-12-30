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

## Output format

```bash
telehound what-can bob -s examples/demo.json          # tree (auto)
telehound what-can bob -s examples/demo.json --format table
telehound risks -s examples/demo.json --format json
```

| `--format` | Use case |
|------------|----------|
| `auto` | Tree for who-can/what-can; bordered table elsewhere |
| `tree` | Access grant tree with *why* |
| `table` | Bordered lipgloss table + severity pills |
| `json` / `csv` / `markdown` | Machine formats (no summary cards) |

`--no-color` and `NO_COLOR` disable ANSI. `--fail-on high` exits 2 for CI — see [ci-gating.md](ci-gating.md).

## HTML report

```bash
telehound report --snapshot examples/demo.json --html report.html
```

Self-contained HTML with risk summary, hygiene findings, and access matrix.