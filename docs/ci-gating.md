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

## Diff gating

One-shot (preferred for cron / distroless CronJob — first run stores a baseline and exits 0):

```bash
telehound scan --snapshot-dir ./snapshots --keep 14 --diff --fail-on-privileged
```

Or scan then diff separately:

```bash
telehound scan --snapshot-dir ./snapshots --keep 14
telehound diff --latest ./snapshots --exit-code              # exit 1 on any change
telehound diff --latest ./snapshots --fail-on-privileged    # exit 2 on privileged gains
telehound diff --latest ./snapshots --fail-on high          # exit 2 on high+ severity changes
```
