package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/lvnnew/telehound/internal/diff"
)

const WebhookSchemaVersion = "1"

type webhookPayload struct {
	Version string       `json:"version"`
	Event   string       `json:"event"`
	Cluster string       `json:"cluster"`
	OldTime time.Time    `json:"old_captured_at"`
	NewTime time.Time    `json:"new_captured_at"`
	Summary diff.Summary `json:"summary"`
	Text    string       `json:"text"`
	Changes []webChange  `json:"changes,omitempty"`
	SentAt  time.Time    `json:"sent_at"`
}

type webChange struct {
	Kind       string `json:"kind"`
	Cause      string `json:"cause,omitempty"`
	Privileged bool   `json:"privileged,omitempty"`
	Severity   string `json:"severity,omitempty"`
	Title      string `json:"title"`
	Role       string `json:"role,omitempty"`
	Resource   string `json:"resource,omitempty"`
	Count      int    `json:"count,omitempty"`
}

func webhookJSON(msg Message, res diff.Result) ([]byte, error) {
	p := webhookPayload{
		Version: WebhookSchemaVersion,
		Event:   "snapshot.diff",
		Cluster: msg.Cluster,
		OldTime: msg.OldTime,
		NewTime: msg.NewTime,
		Summary: msg.Summary,
		Text:    msg.PlainText(),
		SentAt:  time.Now().UTC(),
	}
	const max = 25
	for i, c := range res.Changes {
		if i >= max {
			break
		}
		p.Changes = append(p.Changes, webChange{
			Kind: c.Kind, Cause: c.Cause, Privileged: c.Privileged,
			Severity: c.Severity, Title: c.Title, Role: c.Role,
			Resource: c.Resource, Count: c.Count,
		})
	}
	return json.Marshal(p)
}

func sendWebhook(ctx context.Context, client *http.Client, msg Message, res diff.Result) error {
	url := os.Getenv(EnvWebhookURL)
	if url == "" {
		return fmt.Errorf("TELEHOUND_WEBHOOK_URL required")
	}
	body, err := webhookJSON(msg, res)
	if err != nil {
		return err
	}
	headers := map[string]string{
		"User-Agent": "telehound-notify/1",
	}
	if secret := os.Getenv(EnvWebhookSecret); secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(body)
		headers["X-Telehound-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return doWithRetry(ctx, client, http.MethodPost, url, body, "application/json", headers)
}
