# Risk rules

Rules run against a **snapshot** (see [configuration.md](configuration.md)). Configure via `examples/telehound.yaml`.

CLI: `telehound risks` prints one finding per **(rule, subject)** with an **Evidence** summary and a **Fix** hint. Grouped by severity → rule. Useful flags: `--summary`, `--rule`, `--subject`. Full detail is in `--format json` and the HTML report.

## Security risks

| Rule ID | Default severity | Meaning |
|---------|------------------|---------|
| `dangerous-login` | critical | Dangerous login (default: `root`, `Administrator`, `*`) — one row per **(role, login)** with user count and hostnames. Overlapping `broad-privileged-grant` for the same role+login+kind is folded into this finding (higher severity wins) |
| `system-masters` | critical | Role grants Kubernetes group `system:masters` |
| `dangerous-kube-group` | critical | Role grants another configured dangerous k8s group |
| `priv-escalation` | critical | Role can create/update/delete/upsert access-granting resources (never list/read-only). One row per role. Verbs cancelled by the same role’s **unconditional** deny rules are subtracted; denies with `where` do **not** cancel the finding |
| `impersonate` | critical | Role may impersonate users or roles. Machine ID `bot-*` roles are skipped when impersonation stays within the bot’s configured roles |
| `self-approval` | high | Role can both request and approve the same target roles |
| `wildcard-labels` | high* / info | `*:*` label selector. HIGH only when the role also grants logins, k8s groups/users, or db users. List/read-only and Teleport **presets** are INFO. `telehound-reader` is ignored by default |
| `wildcard-db-users` | high | Role allows database user `*` |
| `wildcard-login` | high | Role allows SSH or Windows login `*` |
| `shadowed-roles` | medium | Role B is redundant for N users because role A already grants everything B does. `[preset]` tags only the shadowed role when it is itself a Teleport preset |
| `broad-privileged-grant` | high | Role grants a privileged login or k8s group (`root`, `admins`, `system:masters`, …) on **all** resources of a kind; evidence includes holder count. Login overlaps with `dangerous-login` are merged into that CRITICAL finding |

\*Default `wildcard_labels_severity` is `high` for interactive grants; override in config.

### Presets and tags

A role is a Teleport **preset** when it has label `teleport.internal/resource-type=preset` **or** its name is in the built-in list (Community + common Cloud presets such as `access`, `editor`, `auditor`, `requester`, `reviewer`, `terraform-provider`, `access-plugin`, `device-admin`, `mcp-user`, `okta-requester`, `automatic-access-approver`, `wildcard-workload-identity-issuer`, …). Findings for presets carry a `preset` tag (`[preset]` in HTML/TUI). Unassigned presets are not reported as `orphan-role`. Set `ignore_presets: true` to drop all preset-tagged findings. Bot-generated roles may carry a `bot` tag.

### Deny subtraction

The access evaluator mirrors Teleport deny **OR** semantics: a matching deny label selector or `*_labels_expression` fully blocks the resource (even when deny logins/`db_users`/kube principals are also listed). Deny logins, Windows logins, `db_users`/`db_names`, and kube groups/users are subtracted globally from grants; empty grants are dropped. Unevaluable deny expressions emit a loud warning and fail closed. Allow expressions are collected and evaluated the same way (fail open on parse error). In-force locks annotate matching grants as locked. Rules that walk the access matrix (`dangerous-login`, `shadowed-roles`, `broad-privileged-grant`) therefore see post-deny grants. For **rule-based** checks such as `priv-escalation`, verbs cancelled by the same role’s **unconditional** deny rules (no `where`) are subtracted; conditional denies do not cancel the finding. `system-masters` / `dangerous-kube-group` subtract the same role’s deny `kubernetes_groups` before flagging (mirroring grant subtraction). `wildcard-login` still inspects allow fields only.

### Unassigned roles

Rule-based risks on **unassigned presets** (not assigned to any user/bot and not requestable) drop to **INFO** and get an `unassigned` tag. Custom roles keep their severity (SSO mappings are not visible in the snapshot) and get `unassigned` only when clearly not assigned and not requestable. A role that is not assigned to any user, bot, GitHub team mapping, token, or request rule is `orphan-role` (hygiene) — except presets, which are never orphan-role. Assigned roles with selectors that match nothing are `unused-role`.

## Hygiene (orphans)

| Rule ID | Default severity | Meaning |
|---------|------------------|---------|
| `orphan-role` | low | Role not assigned to any principal |
| `unused-role` | medium | Assigned role has resource label selectors that match zero resources. Evidence names the empty selector, e.g. `no nodes match env=dev, tier=web`. Skips presets, `bot-*`, and roles with no selectors (list/read, request-only). Roles referenced only via request rules are not orphans |
| `roleless-user` | medium | Interactive user has no roles |
| `stale-bot` | medium / low | Expired bot identity is **medium**. Status `inactive` / `disabled` / `stopped` / `suspended` is **low**. Live Teleport Bot APIs do not expose a lifecycle status today, so collector fills `user_name` (and expires when present) and leaves `status` empty — inactive stale-bot is only available when a snapshot already carries a real status. Old snapshots that stored the bot user name in `status` are migrated to `user_name` on load |
| `expired-token` | low | Join or provisioning token past expiry in snapshot metadata |

## Dormant access (separate from risks)

Requires snapshot `activity` from `scan --activity` (see [dormant.md](dormant.md)). Findings use a **DORMANT** card and do not change security `--fail-on` on other commands.

| Rule ID | Default severity | Meaning |
|---------|------------------|---------|
| `dormant-role` | low (info if coverage partial/short) | Role unused by N of M **active** holders (fully dormant users are only `dormant-user`) |
| `dormant-user` | low (info if coverage partial/short) | Principal with grants and no activity in the window (bots excluded by default) |
| `dormant-privilege` | low (info if coverage partial/short) | Aggregated by role+privilege: unused privileged login on that role’s resources, or privileged kube access to a cluster never used |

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

### Bots

Snapshot bots use `user_name` for the Teleport user principal (fallback `bot-<name>`). `what-can` / `who-can` / HTML / TUI evaluate the bot’s configured roles via impersonation for that principal and mark grants accordingly. Risk findings still key off user-assigned roles so bot impersonation does not create duplicate noise.

