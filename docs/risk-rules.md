# Risk rules

Rules run against a **snapshot** (see [configuration.md](configuration.md)). Configure via `examples/telehound.yaml`.

## Security risks

| Rule ID | Default severity | Meaning |
|---------|------------------|---------|
| `dangerous-login` | critical | User may SSH/RDP using a configured dangerous login (default: `root`, `Administrator`, `*`) |
| `system-masters` | critical | Role grants Kubernetes group `system:masters` |
| `dangerous-kube-group` | critical | Role grants another configured dangerous k8s group |
| `priv-escalation` | critical | Role allow rule can create/update/delete Teleport access resources |
| `impersonate` | critical | Role may impersonate users or roles |
| `self-approval` | high | Role can both request and approve the same target roles |
| `wildcard-labels` | high* | `*:*` label selector on nodes, kube, db, or apps |
| `wildcard-db-users` | high | Role allows database user `*` |
| `wildcard-login` | high | Role allows SSH or Windows login `*` |

\*Default `wildcard_labels_severity` is `high`; override in config.

## Hygiene (orphans)

| Rule ID | Default severity | Meaning |
|---------|------------------|---------|
| `orphan-role` | low | Role not assigned to any principal |
| `unused-role` | medium | Role assigned but labels match no resources in snapshot |
| `roleless-user` | medium | Interactive user has no roles |
| `stale-bot` | medium | Bot user marked inactive/disabled |
| `expired-token` | high | Bot or token past expiry in snapshot metadata |

## Ignore, disable, override

**Disable a rule category:**

```yaml
risks:
  disabled_rules:
    - wildcard-login
```

**Suppress specific findings** (fields must match when set):

```yaml
risks:
  ignore:
    - id: priv-escalation
      role: terraform-automation
```

**Change severity:**

```yaml
risks:
  severity_overrides:
    wildcard-labels: medium
```

**Tune detection lists:** `dangerous_logins`, `dangerous_kube_groups`, `escalation_resources`, `escalation_verbs` — see [examples/telehound.yaml](../examples/telehound.yaml).