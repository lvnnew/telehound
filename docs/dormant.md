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

### How collection works

- Streams `SearchEvents` **newest-first** (descending) so `--max-events` keeps the most recent usage.
- Paginates until the next key is empty; short/empty pages still continue (DynamoDB/Athena/Firestore). Repeated keys stop the loop.
- Separate budget for noisy `kube.request` events so they cannot starve SSH/DB/app streams.
- Overall **time budget** (default 2m): on exceed, marks **partial** and returns aggregates instead of failing the scan.
- **Coverage probe**: one ascending `limit 1` query from well before the window to find when the audit log actually starts. A quiet start of the window does **not** mark short coverage — only when the log itself begins meaningfully after the window start.
- Success filters use typed `Status.Success` (login/db/desktop), HTTP codes for kube, exit codes / event-code suffixes (`…E` / `…F`) elsewhere.
- Databases key off **`db_service` only** (never `db_name`).
- App usage comes from **`app.session.start`** (certificate issuance for the app). That is not a guarantee the user hit every app URL — only that an app session cert was issued.

### What is stored

Only aggregates: per user+resource last seen / count / logins used; per user last login; window metadata (`log_available_from`, partial, coverage note). No raw events, IPs, commands, queries, URLs, or kube groups (identity group sets in events are not proof a group was used).

## Analyze

```bash
telehound dormant --snapshot snapshot.json
telehound dormant -s snapshot.json --summary
telehound dormant -s snapshot.json --by role --user carol
telehound dormant -s snapshot.json --kind node --full
telehound dormant -s snapshot.json --include-bots
telehound dormant -s snapshot.json --format json
```

| Finding | Meaning |
|---------|---------|
| `dormant-role` | Primary unit: role unused by N of M **active** holders (holder names listed; fully dormant users are only in `dormant-user`) |
| `dormant-user` | Principal with grants and zero activity in the window |
| `dormant-privilege` | Aggregated by **role + privilege**: unused privileged SSH/desktop login on resources that role covers; or privileged kube access to cluster X never used (not “unused kube group” — events cannot prove group use) |

Skipped by default:

- Users created inside the window
- Roles with no resource grants (admin/rules-only, request-only), list/read inventory roles, collector identity, config exclusions
- **Bots** (often API-only with no session events) — pass `--include-bots` or set `dormant.include_bots: true`

Dormancy is a separate **DORMANT** card — it does not change security risk counts or `--fail-on` on `risks` / `orphans` / `report`. Use `--fail-on-dormant` on `dormant` when gating on these findings. Text `report` includes a compact dormant section when activity exists.

Old snapshots without `activity` still load; `dormant` explains how to collect.

## Config (`telehound.yaml`)

```yaml
dormant:
  window: 90d
  exclude_users: []
  exclude_roles: []
  include_bots: false
```

Risk `dangerous_logins` / `dangerous_kube_groups` drive privilege dormancy (logins scoped to the granting role’s resources; kube reframed per cluster).

## HTML / TUI / what-can

HTML report: **Dormant** page (headlines, chart, filterable table with full holder lists, coverage). TUI: Dormant view. `what-can` / `who-can` show **last used** when activity is present, or **never in \<window\>** when activity was collected but none seen for that principal/resource.
