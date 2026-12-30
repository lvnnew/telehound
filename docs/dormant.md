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

- Streams `SearchEvents` **newest-first** (descending) so `--max-events` keeps the most recent usage. **All fetched events** count toward the cap (not only successful ones).
- Paginates until the next key is empty; short/empty pages still continue (DynamoDB/Athena/Firestore). A **repeated next key** marks that stream **partial**.
- Separate event + time budget for noisy `kube.request` so core SSH/DB/app streams cannot starve kube (and vice versa). `--activity-timeout` (default `2m`) is the wall-clock budget; each `SearchEvents` call is deadline-bounded.
- Permission denied on the **first page** fails with an actionable message. Other search errors record the real reason as partial (not “time budget exceeded”). Context cancel aborts.
- **Coverage probe** runs **after** collection (skipped when collected events already reach near the window start): cheap ascending `limit 1` in `[from-7d, from+1d]` with a ~10s timeout; if empty, oldest event inside the window only. A quiet start of the window does **not** mark short coverage.
- Success filters: typed `Status.Success` (login/db/desktop/port); kube counts 2xx/3xx and **404** (not 401/403); `exec`/`sftp`/`scp` count unless the Teleport event code is `…E`/`…F` (nonzero exit alone is still usage). `port` (port forwarding) counts as user activity; this API often lacks server metadata so it may not attribute a node.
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
| `dormant-user` | Principal with grants and zero activity in the window |
| `dormant-role` | Role unused by N of M **active** holders (holder names listed; fully dormant users are only in `dormant-user`) |
| `dormant-privilege` | Title **Unused privileged access**. Login rows by role+login; kube collapsed **one row per role** (`unused on N clusters by M holders`; cluster list with `--full`). Skips `(user, role)` already in `dormant-role`. Partial kube collection → INFO for kube rows |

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
