package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
)

func sendSlack(ctx context.Context, client *http.Client, msg Message) error {
	hook := os.Getenv(EnvSlackWebhook)
	if hook == "" {
		return fmt.Errorf("TELEHOUND_SLACK_WEBHOOK required")
	}
	body, _ := json.Marshal(map[string]any{
		"text": msg.SlackMrkdwn(),
	})
	return doWithRetry(ctx, client, http.MethodPost, hook, body, "application/json", nil)
}
