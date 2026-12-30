# Snapshot diff

Compare two Teleport cluster snapshots and see what effective access changed.

```bash
telehound diff old.json new.json
telehound diff old.json new.json --privileged-only
telehound diff old.json new.json --html diff.html
telehound diff --latest ./snapshots --exit-code
```

## What it reports

- **Effective access** (core): per-user gains/losses of resources, logins, kube groups, and DB users, with the role and cause when known (`role_assigned`, `role_changed`, `resource_added`, `labels_changed`, `traits_changed`, …).
- Inventory: users / roles / resources / bots added, removed, or changed (roles include readable field-level deltas for allow/deny/rules/request/review).
- Risk findings new or resolved.
- Privileged gains (root, `system:masters`, privilege-escalation rules) sorted first and highlighted.

At scale, changes are **grouped by cause**. A new app reachable by 30 users is one line, not 30. A role assignment is one line with counts and examples.

Nodes recreated with a new UUID but the same hostname are treated as the same node. Ordering, `captured_at`, tool version, and activity data are ignored. Output is deterministic.

Snapshots from different clusters are refused unless `--force`. A warning is printed if OLD is newer than NEW. Schema version `1` snapshots load as usual.

## Flags

| Flag | Meaning |
|------|---------|
| `--user` / `--role` / `--kind` | Filter |
| `--summary` | Headline counts only |
| `--full` | Field-level / per-user details |
| `--privileged-only` | Privileged gains (and related findings) only |
| `--format text\|json\|markdown\|csv` | Output (`auto` → text) |
| `-o` / `--html` | Standalone HTML diff report |
| `--latest DIR` | Diff the two newest `telehound-YYYYMMDD-HHMMSS.json` files |
| `--exit-code` | Exit **1** when any changes exist |
| `--fail-on <severity>` | Exit **2** when a change meets the severity |
| `--fail-on-privileged` | Exit **2** on privileged gains |
| `--notify …` | See [notifications.md](notifications.md) |

Flags are validated before snapshots load.

## Cron-friendly snapshot dirs

```bash
# Collect a timestamped snapshot; keep 14 newest managed files
telehound scan --identity "$TELEHOUND_IDENTITY" --proxy "$TELEHOUND_PROXY" \
  --snapshot-dir /var/lib/telehound/snapshots --keep 14

# Diff the two newest and fail CI on privileged gains
telehound diff --latest /var/lib/telehound/snapshots --fail-on-privileged
```

Only files matching `telehound-YYYYMMDD-HHMMSS.json` are listed or pruned; other files in the directory are left alone.

### cron

```cron
15 6 * * * telehound scan --identity /etc/telehound/identity.pem --proxy teleport.example.com:443 --snapshot-dir /var/lib/telehound/snapshots --keep 30 && telehound diff --latest /var/lib/telehound/snapshots --notify slack --notify-on privileged
```

### Kubernetes CronJob

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: telehound-diff
spec:
  schedule: "15 6 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: OnFailure
          containers:
            - name: telehound
              image: ghcr.io/lvnnew/telehound:latest
              env:
                - name: TELEHOUND_IDENTITY
                  value: /var/run/secrets/telehound/identity
                - name: TELEHOUND_PROXY
                  value: teleport.example.com:443
                - name: TELEHOUND_SLACK_WEBHOOK
                  valueFrom:
                    secretKeyRef:
                      name: telehound-notify
                      key: slack_webhook
              command:
                - /bin/sh
                - -c
                - |
                  telehound scan --snapshot-dir /data/snapshots --keep 14
                  telehound diff --latest /data/snapshots --notify slack --notify-on privileged --fail-on-privileged
              volumeMounts:
                - name: data
                  mountPath: /data
                - name: identity
                  mountPath: /var/run/secrets/telehound
                  readOnly: true
          volumes:
            - name: data
              persistentVolumeClaim:
                claimName: telehound-snapshots
            - name: identity
              secret:
                secretName: telehound-identity
```

## Demo

```bash
telehound demo --diff
```

Compares `examples/demo-before.json` → `examples/demo.json` and prints a dry-run webhook notification.
