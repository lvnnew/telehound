package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lvnnew/telehound/internal/diff"
)

func TestScrubString(t *testing.T) {
	s := ScrubString(`Post "https://api.telegram.org/bot123456:AASecretTokenHereXXXX/sendMessage": 401`)
	if strings.Contains(s, "AASecret") || strings.Contains(s, "123456:AA") {
		t.Fatalf("token leaked: %s", s)
	}
	if !strings.Contains(s, "[REDACTED]") && !strings.Contains(s, "/bot[REDACTED]") {
		t.Fatalf("expected redaction: %s", s)
	}
}

func TestShouldSend(t *testing.T) {
	empty := diff.Result{}
	if ShouldSend(empty, Options{}) {
		t.Fatal("empty should not send")
	}
	if !ShouldSend(empty, Options{NotifyEmpty: true}) {
		t.Fatal("notify-empty should send")
	}
	with := diff.Result{HasChange: true, Summary: diff.Summary{Total: 1, PrivilegedGained: 1}, Changes: []diff.Change{{Privileged: true, Kind: diff.KindAccessGained}}}
	if !ShouldSend(with, Options{On: "privileged"}) {
		t.Fatal("privileged should match")
	}
	plain := diff.Result{HasChange: true, Summary: diff.Summary{Total: 1}, Changes: []diff.Change{{Kind: diff.KindUserAdded}}}
	if ShouldSend(plain, Options{On: "privileged"}) {
		t.Fatal("non-privileged should not match")
	}
}

func TestTelegramSend(t *testing.T) {
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "/sendMessage") {
			t.Fatalf("path %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	t.Setenv(EnvTelegramToken, "999:TESTTOKEN")
	t.Setenv(EnvTelegramChatID, "42")
	// Patch via custom client that rewrites URL — call sendTelegram against rewritten endpoint by temporarily replacing.
	// Instead exercise doWithRetry directly with our server.
	msg := BuildMessage(diff.Result{
		Cluster:   "demo.telehound.local",
		HasChange: true,
		Summary:   diff.Summary{Total: 2, PrivilegedGained: 1, AccessGained: 1},
		Changes: []diff.Change{
			{Privileged: true, Title: "role sre assigned to 1 user: bob [login root]", Kind: diff.KindAccessGained},
			{Title: "app grafana added", Kind: diff.KindResourceAdded},
		},
	}, 8)
	body, _ := json.Marshal(map[string]any{
		"chat_id": "42", "text": msg.TelegramHTML(), "parse_mode": "HTML",
	})
	err := doWithRetry(context.Background(), srv.Client(), http.MethodPost, srv.URL+"/bot999:TESTTOKEN/sendMessage", body, "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
}

func TestSlackAndWebhook(t *testing.T) {
	var slackBody, hookBody []byte
	var hookSig string
	mux := http.NewServeMux()
	mux.HandleFunc("/slack", func(w http.ResponseWriter, r *http.Request) {
		slackBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	})
	mux.HandleFunc("/hook", func(w http.ResponseWriter, r *http.Request) {
		hookBody, _ = io.ReadAll(r.Body)
		hookSig = r.Header.Get("X-Telehound-Signature")
		w.WriteHeader(204)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	t.Setenv(EnvSlackWebhook, srv.URL+"/slack")
	t.Setenv(EnvWebhookURL, srv.URL+"/hook")
	t.Setenv(EnvWebhookSecret, "s3cret")

	res := diff.Result{
		Cluster: "demo.telehound.local", HasChange: true,
		OldTime: time.Date(2025, 12, 1, 0, 0, 0, 0, time.UTC),
		NewTime: time.Date(2025, 12, 28, 0, 0, 0, 0, time.UTC),
		Summary: diff.Summary{Total: 1, AccessGained: 1, PrivilegedGained: 1},
		Changes: []diff.Change{{Kind: diff.KindAccessGained, Privileged: true, Title: "login root gained by bob"}},
	}
	msg := BuildMessage(res, 8)
	if err := sendSlack(context.Background(), srv.Client(), msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(slackBody), "telehound diff") {
		t.Fatalf("slack body: %s", slackBody)
	}
	if err := sendWebhook(context.Background(), srv.Client(), msg, res); err != nil {
		t.Fatal(err)
	}
	var payload webhookPayload
	if err := json.Unmarshal(hookBody, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Version != WebhookSchemaVersion || payload.Event != "snapshot.diff" {
		t.Fatalf("payload %+v", payload)
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	_, _ = mac.Write(hookBody)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if hookSig != want {
		t.Fatalf("sig got %s want %s", hookSig, want)
	}
}

func TestRetry429(t *testing.T) {
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if n < 2 {
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	err := doWithRetry(context.Background(), srv.Client(), http.MethodPost, srv.URL, []byte(`{}`), "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("attempts %d", n)
	}
}

func TestResolveCreds(t *testing.T) {
	t.Setenv(EnvTelegramToken, "")
	t.Setenv(EnvTelegramChatID, "")
	_ = os.Unsetenv(EnvTelegramToken)
	_ = os.Unsetenv(EnvTelegramChatID)
	if err := ResolveCreds([]string{ChannelTelegram}); err == nil {
		t.Fatal("expected missing env")
	}
}

func TestMessageLimits(t *testing.T) {
	long := strings.Repeat("x", 5000)
	m := Message{Cluster: "c", Lines: []string{long}}
	tg := m.TelegramHTML()
	if len([]rune(tg)) > telegramLimit {
		t.Fatalf("telegram too long: %d", len([]rune(tg)))
	}
}
