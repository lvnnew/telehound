# Changelog

All notable changes to telehound are documented in this file.

## [0.3.0] — unreleased

### Access evaluation (QA fixes)

- Deny blocks match Teleport **OR** semantics: matching deny labels/expression fully blocks the resource even when deny logins/db_users/kube principals are also set; those attribute lists still apply globally and are subtracted from grants (empty grant dropped)
- Collect and evaluate `*_labels_expression` (allow and deny) with an Apache-2.0 predicate subset; unevaluable **deny** expressions warn loudly and mark access `[uncertain]` (shown separately from confirmed Effective access)
- `unused-role` expands trait-templated selectors and evaluates trait-dependent expressions per holder (no false positive on `{{external.team}}` / `email.local(traits)`)
- Collect Teleport locks into the snapshot; show in inventory/diff/HTML; mark affected grants `[locked]`; missing `list` on `lock` is a soft warning; `telehound-reader` includes `lock`
- AccessMatrix hot path: per-user effective-role cache + name indexes (benchmark `BenchmarkAccessMatrix_500x2000`)
- Diff leftovers: humanized causes/kinds, distinct badge colors, ordinary bot role counts as access gain, read-only rules not labeled “admin rules”, demo HTML writes to `--output-dir` (cwd default) not `/tmp`
- Old snapshots still load; diffing a pre-expression / pre-locks snapshot against a new one suppresses expression-only and lock-only churn (compat warnings)
- `*_labels_expression` evaluator supports Teleport CE 17/18 predicate surface verified live: `contains`, `contains_any`, `contains_all`, `regexp.match`, `regexp.replace`, `labels_matching`, `email.local`, `strings.upper`/`lower`, `user.spec.traits`, `labels`, `==`/`!=`/`&&`/`||`/`!`. Teleport-rejected forms (`equals`, `hasPrefix`, `is_subset`, `set`, `exists`, `split`, `user.metadata.name`, trait indexing) stay unevaluable.
- Expression warnings are one per role/side/kind (scan, CLI, JSON, HTML); what-can/who-can text prints relevant warnings; what-can JSON scopes warnings to that user’s roles; unevaluable deny is marked `[uncertain]` in who-can/HTML/diff; those roles are not flagged unused-role
- `system-masters` / `dangerous-kube-group` account for the same role’s deny `kubernetes_groups`
- Access matrix shares evaluation across users with identical effective roles; `what-can` avoids building the full cluster matrix; summary edge counts use a cheap path
- Diff reuses shared per-role-set evaluation and skips principals whose roles/traits/role-defs and resource set are unchanged (identical large snapshots finish in seconds)
- `report --html` avoids per-edge label maps and uses fingerprint-shared display grants to cut peak memory

### Snapshot diff & notifications

- `telehound diff OLD.json NEW.json`: effective access gains/losses (resources, logins, kube groups, DB users) with role + cause; users/roles/resources/bots inventory; risk findings new/resolved
- Low-noise grouping by cause (new app → one line with user count; role assignment → one line); privileged gains first; nodes matched by hostname across UUID recreation
- Flags: `--user` / `--role` / `--kind` / `--summary` / `--full` / `--privileged-only` / `--format text|json|markdown|csv` / `-o|--html`; `--exit-code`, `--fail-on`, `--fail-on-privileged` (flags validated first)
- `scan --snapshot-dir DIR [--keep N] [--diff] [--notify …]`: one distroless-safe command (scan → store → diff previous → notify); first run baseline exit 0; atomic `0600` writes, no same-second overwrite; `TELEHOUND_IDENTITY` / `TELEHOUND_PROXY` honored
- `diff --latest DIR` compares the two newest managed snapshots
- Findings matched by stable identity; material severity/holder changes as `finding_changed`; header counts disjoint (privileged ≠ access); fold redundant user/resource lines
- Assigning rules-only admin roles (priv-esc / impersonate / request+review of privileged roles, e.g. `editor`) is a privileged/access gain, not a bare user change; same for bots
- Cross-version normalize (bot status/name, created_at, role labels); tool-version warn; ignore volatile labels; deny widen / request / impersonate → privileged
- Snapshot same-second names sort by `(timestamp, numeric suffix)`; next suffix = max+1
- `--notify telegram,slack,webhook` with secrets from env only; validate webhook URLs up front (no echo); redact URLs/secrets in errors; one channel fail continues others; gating exit kept if notify also fails
- `--notify-on` / `--notify-empty` / `--dry-run`; `telehound notify test`; webhook JSON schema v1 + optional HMAC; `NO_COLOR` / non-TTY for diff
- Demo: `examples/demo-before.json` + `telehound demo --diff` (writes HTML); docs: [docs/diff.md](docs/diff.md), [docs/notifications.md](docs/notifications.md)

### Dormant access

- `scan --activity 90d` (also `30d` / `12w` / `720h`): SearchEvents aggregates only — last seen, counts, logins; no raw events/IPs/commands/URLs; app usage from `app.session.start`; DB keyed by `db_service` only
- Collection: newest-first (all fetched events count toward `--max-events`), separate `kube.request` event+time share, `--activity-timeout` (default 2m) with per-call deadlines → **partial**; cheap post-scan coverage probe; first-page permission denied fails clearly; repeated next key → partial
- Usage filters: exec/sftp/scp count unless event code `…E`/`…F`; kube 404 counts; `port` contributes user activity
- `telehound dormant`: order user→role→privilege; dormant-role holder names (exclude fully dormant users); dormant-privilege “Unused privileged access” with proper plurals, kube collapsed per role (`--full` lists clusters), skips pairs already in dormant-role; `--kind`, `--full`, `--include-bots`; separate **DORMANT** card; `--fail-on-dormant`; live default 90d
- Bots excluded from dormancy by default (API-only often emits no session events)
- Coverage: partial / short audit log availability → low confidence (INFO); clear messages for missing `event` permission
- `what-can` / `who-can` show last used or **never in \<window\>** when activity exists; text `report` includes compact dormant section; HTML Dormant page + TUI view; summary cards wrap to terminal width
- Config: `dormant.window` / `exclude_users` / `exclude_roles` / `include_bots` in `telehound.yaml`
- Demo/scale fixtures include realistic activity; docs: [docs/dormant.md](docs/dormant.md)

## [0.2.2] — 2026-12-30

### Polish

- Terminal: `orphans` and text `report` use the same grouped layout as `risks`; default text `report` is summary + risks + orphans (grant tree only with `--full`)
- Safer truncation (word/list boundaries, `+N more` / `…`); hide zero kind counts and uninformative `matching:` reasons in what-can/who-can
- Correct singular/plural (`1 user`, `1 resource`) in CLI/TUI/HTML helpers
- Trees and `--full` prefer hostnames; UUID is fallback/secondary
- Invalid `--kind` / `--by` / `--rule` / `--format` / `--fail-on` exit non-zero with valid values (kind aliases accepted); flags validated before load
- Informational messages (e.g. `scan --verbose`) go to stdout; stderr stays for errors/warnings
- Presets via label `teleport.internal/resource-type=preset` or extended name list; `[preset]` / `unassigned` tags; unassigned presets are not orphan-role
- Rule-based checks subtract unconditional deny verbs; conditional `where` denies do not cancel findings
- `dangerous-login` absorbs overlapping login `broad-privileged-grant`; unused-role evidence names the empty selector
- Bots: `user_name` field (legacy `status` user-name migrated); bot roles evaluated via impersonation for what-can/who-can
- HTML report header shows **Scanned by** (snapshot tool version) and **Report by** (current binary); one value when they match
- Top 5 lists at most one row per rule, ordered by severity, skips INFO; multi-finding rules summarize (`5 roles` / `N findings`) and open the filtered Risks view
- Hash routing: `report.html#risks` (and other views) open that section; nav and cards update the hash; back/forward works
- Roles page counts principals the role is assigned to, including assignments with no grants
- Orphans rows keep long role names readable; heatmap labels use more width when space allows
- Narrow screens (~480px): nav wraps so items are not clipped; theme button shows the current theme
- TUI finding detail shows **Fix** and tags (`[preset]`, `[unassigned]`)
- README install example resolves the latest release; flag list matches the CLI (`--wide`, compact, `--full`, …)
- `docs/risk-rules.md` aligned with current rule behavior
- HTML/TUI include bot impersonation grants (risk matrix stays assigned-only); who-can marks only bot principals
- CLI tables show `[unassigned]`; dangerous-login evidence leads with `N/M` coverage; what-can/who-can examples fit terminal width
- Bump `charlievieth/strcase` to v0.0.6 for Go 1.27 Unicode 17
- Demo and scale fixtures use generic names

## [0.2.1] — 2026-12-30

### Bug Fixes

- `risks` evidence uses node/desktop **hostnames** (fallback to name); no more raw UUIDs in dangerous-login examples
- `shadowed-roles`: `[preset]` only when the shadowed role itself is a Teleport preset (not when the covering role is)
- `unused-role`: only roles with label selectors that match zero resources; skip presets, `bot-*`, and rules/request-only roles; Fix column filled for hygiene findings
- `report -o` / `--html` prints one stdout line with size (no terminal matrix dump; avoids PowerShell NativeCommandError on stderr)
- Terminal tables truncate Evidence to terminal width (fallback 120); `--wide` keeps full text
- **Broadest roles** omit list/read-only inventory roles (e.g. `telehound-reader`)
- Summary cards: severity counts are **risks only**; separate **HYGIENE** card for orphans (terminal + HTML)
- `dangerous-login` collapsed by **(role, login)** with user counts; HTML Top 5 picks at most one entry per rule+role and prefers distinct fixes

## [0.2.0] — 2026-12-30

### Features

- Windows: friendly welcome screen when double-clicking `telehound.exe` in Explorer (Enter launches `demo --ui`)
- `risks`: aggregate one finding per (rule, subject) with concrete **Evidence** summaries, **Fix** hints, JSON `count`/`examples`/`tags`
- `risks --summary`, `--rule`, `--subject`; table grouped by severity → rule; terminal-width truncation
- Teleport preset tagging (`preset`), Machine ID bot impersonation scope, `ignore_presets` config
- Built-in ignore: `wildcard-labels` on `telehound-reader`; escalation defaults include `bot`, `access_list`, `upsert`
- `what-can` / `who-can`: compact per-role summaries, **Effective access** block, `--full`, `--kind`, `--match`, `--by`; JSON/CSV unchanged
- Node display uses hostname; `who-can node/<hostname|uuid>` accepts either
- Rules `shadowed-roles` (medium) and `broad-privileged-grant` (high); HTML report **Broadest roles** section
- `report -o` / `--out` alias for `--html`
- HTML report redesigned as a dense security dashboard: sticky nav, compact risk rows, JSON payload, heatmap instead of a full access-matrix dump, hostnames for nodes

### Bug Fixes

- Release notes Docker example now uses the published tag (`{{ .Version }}`, e.g. `0.1.0`) instead of a non-existent `:v…` tag
- `risks` noise: duplicate rows without evidence; HIGH `wildcard-labels` on list/read and presets; false `impersonate` on in-scope `bot-*` roles; `priv-escalation` never fires on list/read-only rules
- Summary cards matched across commands (superseded in 0.2.1 by risks + HYGIENE split)
- Docs: `report` writes HTML with `--html` (or `-o`); `what-can` default is compact, not a 1000-line tree

## [v0.1.0] — 2026-12-29

First public release: offline and live Teleport access audit for Community Edition.

### Features

- **Scan** live clusters via tbot identity or tsh profile into portable JSON snapshots
- **who-can / what-can** with grant trees (`user → role → resource → logins/k8s groups`) and table/json/csv/markdown formats
- **risks** and **orphans** with severity-aware findings and `--fail-on` CI gating (exit 2)
- **report** — self-contained dark/light HTML access report
- **ui** — interactive TUI (Users / Resources / Risks / Orphans); `telehound demo --ui`
- Premium CLI output: summary cards, severity pills, bordered tables, `NO_COLOR` / `--no-color`
- Embedded demo snapshot (~30 users, 15 roles, multi-env resources, misconfigs that exercise risk and orphan rules)
- Read-only collector role YAML with inventory label selectors (`deploy/telehound-reader.yaml`)

### Packaging

- Multi-platform binaries (linux/darwin/windows × amd64/arm64)
- Multi-arch container image on `ghcr.io/lvnnew/telehound`
- Project site: https://lvnnew.github.io/telehound/

### Notes

Not affiliated with Gravitational/Teleport. Apache-2.0.
