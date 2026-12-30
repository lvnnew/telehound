# Notifications

Send a concise summary of `telehound diff` to Telegram, Slack, or a generic webhook.

```bash
telehound diff old.json new.json --notify slack --notify-on privileged
telehound diff --latest ./snapshots --notify telegram,webhook --dry-run
telehound notify test --notify slack
```

Nothing is sent when there are no changes (unless `--notify-empty`). Use `--dry-run` to print the payload without sending.

## Secrets (env only)

| Variable | Channel |
|----------|---------|
| `TELEHOUND_TELEGRAM_TOKEN` | Telegram bot token |
| `TELEHOUND_TELEGRAM_CHAT_ID` | Telegram chat id |
| `TELEHOUND_SLACK_WEBHOOK` | Slack incoming webhook URL |
| `TELEHOUND_WEBHOOK_URL` | Generic HTTPS endpoint |
| `TELEHOUND_WEBHOOK_SECRET` | Optional HMAC-SHA256 secret |

Never pass tokens in flags. Values are never printed in logs or errors; URLs that embed tokens are scrubbed from `net/http` error text.

YAML config may reference the same env names; secrets still come from the environment.

## Flags

| Flag | Meaning |
|------|---------|
| `--notify telegram,slack,webhook` | Channels (comma-separated) |
| `--notify-on all\|privileged\|<severity>` | When to notify (default `all`) |
| `--notify-empty` | Notify even if the diff is empty |
| `--dry-run` | Print the message / JSON instead of sending |

## Message shape

Cluster, time range, headline counts, top privileged changes, then `+N more`. Markup is escaped for Telegram HTML and Slack mrkdwn. Bodies are truncated to Telegram’s 4096-character limit and a similar Slack budget.

Delivery uses short HTTP timeouts and limited retries on **429** / **5xx**.

## Webhook JSON

`POST` with `Content-Type: application/json` and schema version `"1"`:

```json
{
  "version": "1",
  "event": "snapshot.diff",
  "cluster": "demo.telehound.local",
  "old_captured_at": "2025-12-01T12:00:00Z",
  "new_captured_at": "2025-12-28T15:30:00Z",
  "summary": { "total": 11, "privileged_gained": 3, "access_gained": 3 },
  "text": "telehound diff · …",
  "changes": [ { "kind": "access_gained", "title": "…", "privileged": true } ],
  "sent_at": "2026-12-30T19:00:00Z"
}
```

When `TELEHOUND_WEBHOOK_SECRET` is set, requests include:

```http
X-Telehound-Signature: sha256=<hex(hmac_sha256(secret, body))>
```

## Verify delivery

```bash
export TELEHOUND_SLACK_WEBHOOK='https://hooks.slack.com/services/…'
telehound notify test --notify slack
```

## See also

- [Snapshot diff](diff.md) — cron / CronJob examples that call `--notify`
