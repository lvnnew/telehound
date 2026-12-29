# CI gating with `--fail-on`

Exit **2** when findings meet or exceed a severity threshold (order: `critical` > `high` > `medium` > `low`).

```bash
telehound scan --identity "$TELEHOUND_IDENTITY" --proxy "$TELEHOUND_PROXY" -o snapshot.json
telehound risks --snapshot snapshot.json --fail-on high --format json
telehound orphans --snapshot snapshot.json --fail-on medium --format json
```

## GitHub Actions example

```yaml
- name: Access audit gate
  env:
    TELEHOUND_IDENTITY: ${{ secrets.TELEHOUND_IDENTITY_PATH }}
    TELEHOUND_PROXY: teleport.example.com:443
  run: |
    telehound scan -o snapshot.json
    telehound risks --snapshot snapshot.json --fail-on high --format json
```

Use `--format json|csv` in CI so output stays machine-readable (no summary cards).
