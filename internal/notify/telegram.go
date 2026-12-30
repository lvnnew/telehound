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

func doWithRetry(ctx context.Context, client *http.Client, method, url string, body []byte, contentType string, headers map[string]string) error {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			last = err
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			last = fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(string(respBody), 200))
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(string(respBody), 200))
		}
		return nil
	}
	if last == nil {
		last = fmt.Errorf("request failed")
	}
	return last
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
