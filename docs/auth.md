# Authentication

telehound talks to Teleport through the official **public API client** (`teleport/api`). You only need credentials that can **list/read** RBAC and inventory — not cluster admin.

## Machine ID (recommended for automation)

```bash
# After applying deploy/telehound-reader.yaml and configuring tbot:
export TELEHOUND_IDENTITY=/var/lib/telehound/identity/identity
export TELEHOUND_PROXY=teleport.example.com:443

telehound scan -o snapshot.json
```

Example tbot config: [deploy/tbot.yaml.example](../deploy/tbot.yaml.example).  
Read-only role: [deploy/telehound-reader.yaml](../deploy/telehound-reader.yaml) (includes `*:*` inventory labels — required so Teleport returns resources on list — plus `lock` list/read).

If scan connects but nodes/apps are empty, the identity role is missing label selectors; add them as in the shipped YAML.

Missing permission to list a soft-collect resource (bots, tokens, **locks**, …) is a **warning** on the snapshot, not a hard failure. For dormant access (`scan --activity` / `dormant` live), the role must allow `event` **list** and **read**. Missing `event` permission fails with an actionable error — see [dormant.md](dormant.md).

Self-signed / lab clusters: `--insecure` (or connect with `--auth-server host:3025 --insecure`).

## tsh profile (interactive)

```bash
tsh login --proxy=teleport.example.com:443

telehound scan --profile my-cluster --proxy teleport.example.com:443 -o snapshot.json
```

## Flags

| Flag | Env | Description |
|------|-----|-------------|
| `--identity` | `TELEHOUND_IDENTITY` | PEM identity from tbot or `tctl auth sign` |
| `--proxy` | `TELEHOUND_PROXY` | Proxy address (`host:443`) |
| `--auth-server` | `TELEHOUND_AUTH_SERVER` | Auth server (optional if proxy serves discovery) |
| `--profile` | `TELEHOUND_PROFILE` | tsh profile name |
| `--profile-dir` | `TELEHOUND_PROFILE_DIR` | tsh config dir (default `~/.tsh`) |
| `--insecure` | — | Skip TLS verification for address discovery |

**Precedence:** `--identity` wins over tsh profile when both are set.

## Offline analysis

No cluster connection needed — point at a snapshot file:

```bash
export TELEHOUND_SNAPSHOT=examples/demo.json
telehound risks
```

See [configuration.md](configuration.md) for `--config` and output formats.