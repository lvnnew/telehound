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
  ignore:
    - id: dangerous-login
      role: break-glass
  severity_overrides:
    wildcard-labels: medium
```

Full rule reference: [risk-rules.md](risk-rules.md).

## Output format

```bash
telehound report --snapshot examples/demo.json --format json
telehound risks -s examples/demo.json --format csv
telehound orphans -s examples/demo.json --format markdown
```

| `--format` | Use case |
|------------|----------|
| `table` | Default, colorized TTY output |
| `json` | Automation / CI |
| `csv` | Spreadsheets |
| `markdown` | Docs and PR comments |

`--no-color` disables ANSI styling. `--verbose` adds stderr detail on `scan`.

## HTML report

```bash
telehound report --snapshot examples/demo.json --html report.html
```

Self-contained HTML with risk summary, hygiene findings, and access matrix.