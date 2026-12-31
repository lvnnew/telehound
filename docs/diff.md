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
- Inventory: users / roles / resources / bots / **locks** added, removed, or changed (roles include readable field-level deltas for allow/deny/rules/request/review/labels expressions).
- Risk findings new, changed (severity↑ / new holders), or resolved — matched by stable identity (rule + subject + login/kind), not evidence text.
- Privileged gains (root, `system:masters`, privilege-escalation rules, requestable privileged roles, impersonate, deny removals that widen privilege) sorted first.

At scale, changes are **grouped by cause** (humanized in text/HTML). A new app reachable via several roles is one line. A role assignment is one line with counts and examples. Header counts are disjoint: **privileged gains** are not double-counted under **access gains**. Ordinary (non-privileged) bot role assignments count as access gains.

Nodes recreated with a new UUID but the same hostname are treated as the same node. Ordering, `captured_at`, tool version, activity data, and volatile labels are ignored. Output is deterministic. Older snapshot fields are normalized; differing tool versions warn. Diffing a pre-`labels_expression` or pre-locks snapshot against a new one suppresses expression-only and lock-only churn (compat warnings) so upgrades do not flood false role/access/lock changes.

Snapshots from different clusters are refused unless `--force`. A warning is printed if OLD is newer than NEW.

## Flags

| Flag | Meaning |
|------|---------|
| `--user` / `--role` / `--kind` | Filter |
| `--summary` | Headline counts only |
| `--full` | Field-level / per-user details |
| `--privileged-only` | Privileged gains only |
| `--format text\|json\|markdown\|csv` | Output (`auto` → text); respects `NO_COLOR` / non-TTY |
| `-o` / `--html` | Standalone HTML diff report |
| `--latest DIR` | Diff the two newest managed snapshots |
| `--exit-code` | Exit **1** when any changes exist |
| `--fail-on <severity>` | Exit **2** when a change meets the severity |
| `--fail-on-privileged` | Exit **2** on privileged gains |
| `--notify …` | See [notifications.md](notifications.md) |

Flags and notifier env are validated before work starts. If gating and a notification both fail, exit keeps the gating code (2/1) and reports both.

## Cron-friendly one-shot

`scan --snapshot-dir` writes `telehound-YYYYMMDD-HHMMSS.json` (atomic, `0600`, no same-second overwrite). With `--diff`, it compares against the previous managed snapshot. **First run stores a baseline and exits 0** (nothing notified). If scan fails, nothing is sent.

`TELEHOUND_IDENTITY` and `TELEHOUND_PROXY` are honored when `--identity` / `--proxy` are omitted.

```bash
telehound scan --snapshot-dir /var/lib/telehound/snapshots --keep 14 \
  --diff --notify slack --notify-on privileged --fail-on-privileged
```

### cron

```cron
15 6 * * * telehound scan --snapshot-dir /var/lib/telehound/snapshots --keep 30 --diff --notify slack --notify-on privileged
```

### Kubernetes CronJob

Distroless image — **no shell**. One argv list. Do **not** pass `--fail-on-privileged` here: exit 2 makes Kubernetes retry the Job.

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: telehound-diff
spec:
  schedule: "15 6 * * *"
  concurrencyPolicy: Forbid
  jobTemplate:
    spec:
      backoffLimit: 1
      template:
        spec:
          restartPolicy: Never
          securityContext:
            fsGroup: 65532 # nonroot; allow writes to the PVC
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
                - /telehound
                - scan
                - --snapshot-dir=/data/snapshots
                - --keep=14
                - --diff
                - --notify=slack
                - --notify-on=privileged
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

Use a tbot-issued identity in the secret (see [auth.md](auth.md)). Gate in CI with `--fail-on-privileged` (see [ci-gating.md](ci-gating.md)), not in the CronJob.

## Demo

```bash
telehound demo --diff
```
