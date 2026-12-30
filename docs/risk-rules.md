# Risk rules

Rules run against a **snapshot** (see [configuration.md](configuration.md)). Configure via `examples/telehound.yaml`.

CLI: `telehound risks` prints one finding per **(rule, subject)** with an **Evidence** summary and a **Fix** hint. Grouped by severity → rule. Useful flags: `--summary`, `--rule`, `--subject`. Full detail is in `--format json` and the HTML report.

## Security risks

| Rule ID | Default severity | Meaning |
|---------|------------------|---------|
| `dangerous-login` | critical | Dangerous login (default: `root`, `Administrator`, `*`) — one row per **(role, login)** with user count and hostnames |
| `system-masters` | critical | Role grants Kubernetes group `system:masters` |
| `dangerous-kube-group` | critical | Role grants another configured dangerous k8s group |
| `priv-escalation` | critical | Role can create/update/delete/upsert access-granting resources (never list/read-only). One row per role |
| `impersonate` | critical | Role may impersonate users or roles. Machine ID `bot-*` roles are skipped when impersonation stays within the bot’s configured roles |
| `self-approval` | high | Role can both request and approve the same target roles |
| `wildcard-labels` | high* / info | `*:*` label selector. HIGH only when the role also grants logins, k8s groups/users, or db users. List/read-only and Teleport **presets** are INFO. `telehound-reader` is ignored by default |
| `wildcard-db-users` | high | Role allows database user `*` |
| `wildcard-login` | high | Role allows SSH or Windows login `*` |
| `shadowed-roles` | medium | Role B is redundant for N users because role A already grants everything B does. `[preset]` tags only the shadowed role when it is itself a Teleport preset |
| `broad-privileged-grant` | high | Role grants a privileged login or k8s group (`root`, `admins`, `system:masters`, …) on **all** resources of a kind; evidence includes holder count |

\*Default `wildcard_labels_severity` is `high` for interactive grants; override in config.

### Presets and tags

Teleport preset roles (`access`, `editor`, `auditor`, `requester`, `reviewer`, `list-access-request-resources`, `terraform-provider`, …) are tagged `preset`. They are still reported (e.g. `editor` priv-escalation stays CRITICAL, one row) but wildcards are INFO. Set `ignore_presets: true` to drop all preset-tagged findings. Bot-generated roles may carry a `bot` tag.

## Hygiene (orphans)

| Rule ID | Default severity | Meaning |
|---------|------------------|---------|
| `orphan-role` | low | Role not assigned to any principal |
| `unused-role` | medium | Role has resource label selectors that match zero resources. Skips presets, `bot-*`, and roles with no selectors (list/read, request-only) |
| `roleless-user` | medium | Interactive user has no roles |
| `stale-bot` | medium | Bot user marked inactive/disabled |
| `expired-token` | low | Bot or token past expiry in snapshot metadata |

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

**Drop Teleport presets:**

```yaml
risks:
  ignore_presets: true
```

**Change severity:**

```yaml
risks:
  severity_overrides:
    wildcard-labels: medium
```

**Tune detection lists:** `dangerous_logins`, `dangerous_kube_groups`, `escalation_resources`, `escalation_verbs` — see [examples/telehound.yaml](../examples/telehound.yaml).
