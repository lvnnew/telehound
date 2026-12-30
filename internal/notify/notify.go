package notify

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/diff"
)

// Channel identifiers.
const (
	ChannelTelegram = "telegram"
	ChannelSlack    = "slack"
	ChannelWebhook  = "webhook"
)

// Env var names (never accepted via flags).
const (
	EnvTelegramToken  = "TELEHOUND_TELEGRAM_TOKEN"
	EnvTelegramChatID = "TELEHOUND_TELEGRAM_CHAT_ID"
	EnvSlackWebhook   = "TELEHOUND_SLACK_WEBHOOK"
	EnvWebhookURL     = "TELEHOUND_WEBHOOK_URL"
	EnvWebhookSecret  = "TELEHOUND_WEBHOOK_SECRET" // optional HMAC
)

// Options control delivery.
type Options struct {
	Channels    []string // telegram, slack, webhook
	On          string   // all|privileged|<severity>
	NotifyEmpty bool
	DryRun      bool
	HTTPClient  *http.Client
}

// DefaultHTTPClient returns a client with a short timeout.
func DefaultHTTPClient() *http.Client {
	return &http.Client{Timeout: 15 * time.Second}
}

// ParseChannels splits a comma-separated channel list.
func ParseChannels(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty --notify channel list")
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		switch p {
		case ChannelTelegram, ChannelSlack, ChannelWebhook:
			out = append(out, p)
		case "":
			continue
		default:
			return nil, fmt.Errorf("invalid notify channel %q; valid: telegram, slack, webhook", p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty --notify channel list")
	}
	return out, nil
}

// ShouldSend reports whether the diff result warrants a notification.
func ShouldSend(res diff.Result, opts Options) bool {
	if res.HasChange {
		return matchesOn(res, opts.On)
	}
	return opts.NotifyEmpty
}

func matchesOn(res diff.Result, on string) bool {
	on = strings.ToLower(strings.TrimSpace(on))
	if on == "" || on == "all" {
		return true
	}
	if on == "privileged" {
		for _, c := range res.Changes {
			if c.Privileged {
				return true
			}
		}
		return res.Summary.PrivilegedGained > 0
	}
	sev, ok := analyze.ParseSeverityThreshold(on)
	if !ok {
		return true
	}
	for _, c := range res.Changes {
		if c.Severity == "" {
			continue
		}
		cs, ok := analyze.ParseSeverityThreshold(c.Severity)
		if !ok {
			continue
		}
		if analyze.ExceedsSeverity([]analyze.Finding{{Severity: cs}}, sev) {
			return true
		}
	}
	return false
}

// Send delivers the notification to configured channels.
func Send(ctx context.Context, res diff.Result, opts Options) ([]string, error) {
	if !ShouldSend(res, opts) {
		return nil, nil
	}
	msg := BuildMessage(res, 8)
	client := opts.HTTPClient
	if client == nil {
		client = DefaultHTTPClient()
	}

	var logs []string
	var errs []string
	for _, ch := range opts.Channels {
		switch ch {
		case ChannelTelegram:
			if opts.DryRun {
				logs = append(logs, "[dry-run telegram]\n"+msg.TelegramHTML())
				continue
			}
			if err := sendTelegram(ctx, client, msg); err != nil {
				errs = append(errs, "telegram: "+ScrubError(err))
			} else {
				logs = append(logs, "telegram: sent")
			}
		case ChannelSlack:
			if opts.DryRun {
				logs = append(logs, "[dry-run slack]\n"+msg.SlackMrkdwn())
				continue
			}
			if err := sendSlack(ctx, client, msg); err != nil {
				errs = append(errs, "slack: "+ScrubError(err))
			} else {
				logs = append(logs, "slack: sent")
			}
		case ChannelWebhook:
			if opts.DryRun {
				body, _ := webhookJSON(msg, res)
				logs = append(logs, "[dry-run webhook]\n"+string(body))
				continue
			}
			if err := sendWebhook(ctx, client, msg, res); err != nil {
				errs = append(errs, "webhook: "+ScrubError(err))
			} else {
				logs = append(logs, "webhook: sent")
			}
		}
	}
	if len(errs) > 0 {
		return logs, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return logs, nil
}

// ResolveCreds checks that required env vars exist for channels (without logging values).
func ResolveCreds(channels []string) error {
	var missing []string
	for _, ch := range channels {
		switch ch {
		case ChannelTelegram:
			if os.Getenv(EnvTelegramToken) == "" {
				missing = append(missing, EnvTelegramToken)
			}
			if os.Getenv(EnvTelegramChatID) == "" {
				missing = append(missing, EnvTelegramChatID)
			}
		case ChannelSlack:
			if os.Getenv(EnvSlackWebhook) == "" {
				missing = append(missing, EnvSlackWebhook)
			} else if err := validateNotifyURL(os.Getenv(EnvSlackWebhook), EnvSlackWebhook); err != nil {
				return err
			}
		case ChannelWebhook:
			if os.Getenv(EnvWebhookURL) == "" {
				missing = append(missing, EnvWebhookURL)
			} else if err := validateNotifyURL(os.Getenv(EnvWebhookURL), EnvWebhookURL); err != nil {
				return err
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing env for notify: %s", strings.Join(missing, ", "))
	}
	return nil
}

// validateNotifyURL checks scheme+host without echoing the URL (secrets stay out of errors).
func validateNotifyURL(raw, envName string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%s is not a valid http(s) URL", envName)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return nil
	default:
		return fmt.Errorf("%s must use http or https", envName)
	}
}

// TestMessage returns a fixed probe message for `notify test`.
func TestMessage() Message {
	return Message{
		Cluster: "notify-test",
		OldTime: time.Now().UTC().Add(-24 * time.Hour),
		NewTime: time.Now().UTC(),
		Summary: diff.Summary{Total: 1, AccessGained: 1},
		Lines:   []string{"telehound notify test — delivery OK"},
	}
}
