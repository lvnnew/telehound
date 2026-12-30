package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

func sendTelegram(ctx context.Context, client *http.Client, msg Message) error {
	token := os.Getenv(EnvTelegramToken)
	chatID := os.Getenv(EnvTelegramChatID)
	if token == "" || chatID == "" {
		return fmt.Errorf("TELEHOUND_TELEGRAM_TOKEN and TELEHOUND_TELEGRAM_CHAT_ID required")
	}
	apiURL := "https://api.telegram.org/bot" + token + "/sendMessage"
	body, _ := json.Marshal(map[string]any{
		"chat_id":                  chatID,
		"text":                     msg.TelegramHTML(),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	return doWithRetry(ctx, client, http.MethodPost, apiURL, body, "application/json", nil)
}

func doWithRetry(ctx context.Context, client *http.Client, method, rawURL string, body []byte, contentType string, headers map[string]string) error {
	safe := SafeURL(rawURL)
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("%s: %s", safe, ScrubError(err))
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			last = fmt.Errorf("%s: %s", safe, ScrubError(err))
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		bodySnippet := ScrubString(truncate(string(respBody), 200))
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			last = fmt.Errorf("%s: HTTP %d: %s", safe, resp.StatusCode, bodySnippet)
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("%s: HTTP %d: %s", safe, resp.StatusCode, bodySnippet)
		}
		return nil
	}
	if last == nil {
		last = fmt.Errorf("%s: request failed", safe)
	}
	return last
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
