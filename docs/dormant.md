# Dormant access

Find grants that exist but were not used in a lookback window, using Teleport audit-log aggregates (not raw events).

## Collect activity

Activity is **opt-in** so default scans stay fast:

```bash
telehound scan --identity ./identity.pem --activity 90d -o snapshot.json
```

Windows: `30d`, `12w`, `720h` (and similar `Nd` / `Nw` / `Nh`).

Live analysis without a snapshot collects automatically (default **90d**, or `dormant.window` in config):

```bash
telehound dormant --identity ./identity.pem
telehound dormant --identity ./identity.pem --activity 30d
```

Requires `event` **list/read** on the reader role (see [deploy/telehound-reader.yaml](../deploy/telehound-reader.yaml)). Missing permission fails the scan with a clear message.

### What is stored

Only aggregates: per user+resource last seen / count / logins & kube groups used; per user last login; window metadata. No raw events, IPs, commands, queries, or URLs.

Large clusters: stream aggregation, `--max-events` cap (marks **partial**), progress on stderr when a TTY is appropriate. Short audit retention vs the requested window is recorded as **short coverage** and lowers confidence.

## Analyze

```bash
telehound dormant --snapshot snapshot.json
telehound dormant -s snapshot.json --summary
telehound dormant -s snapshot.json --by role --user carol
telehound dormant -s snapshot.json --format json
```

| Finding | Meaning |
|---------|---------|
| `dormant-role` | Primary unit: role unused by N of M holders |
| `dormant-user` | Principal with grants and zero activity in the window |
| `dormant-privilege` | Privileged login/group granted but never seen in events (active users only) |

Skipped: users created inside the window, roles with no resource grants (admin/rules-only, request-only), list/read inventory roles, the collector identity, and config exclusions.

Dormancy is a separate **DORMANT** card — it does not change security risk counts or `--fail-on` on `risks` / `orphans` / `report`. Use `--fail-on-dormant` on `dormant` when gating on these findings.

Old snapshots without `activity` still load; `dormant` explains how to collect.

## Config (`telehound.yaml`)

```yaml
dormant:
  window: 90d
  exclude_users: []
  exclude_roles: []
```

Risk `dangerous_logins` / `dangerous_kube_groups` drive privilege dormancy.

## HTML / TUI / what-can

HTML report: **Dormant** page (headlines, chart, filterable table, coverage). TUI: Dormant view. `what-can` / `who-can` show **last used** when activity is present.
