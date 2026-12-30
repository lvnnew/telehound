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

func TestScrubStringRedactsPaths(t *testing.T) {
	cases := []struct {
		in   string
		bad  []string
		need string
	}{
		{
			in:   `Post "https://api.telegram.org/bot123456:AASecretTokenHereXXXX/sendMessage": 401`,
			bad:  []string{"AASecret", "123456:AA", "/bot123456"},
			need: "https://api.telegram.org",
		},
		{
			in:   `Post "https://hooks.slack.com/services/T00/B00/secretxxx": dial tcp`,
			bad:  []string{"/services/", "secretxxx"},
			need: "https://hooks.slack.com",
		},
		{
			in:   `Post "https://hooks.example.com/hook?token=supersecret&x=1": 500`,
			bad:  []string{"supersecret", "token=", "/hook?"},
			need: "https://hooks.example.com",
		},
	}
	for _, tc := range cases {
		got := ScrubString(tc.in)
		for _, b := range tc.bad {
			if strings.Contains(got, b) {
				t.Fatalf("leaked %q in %q (from %q)", b, got, tc.in)
			}
		}
		if !strings.Contains(got, tc.need) {
			t.Fatalf("expected host %q in %q", tc.need, got)
		}
	}
}

func TestDoWithRetryScrubsURLOnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", 401)
	}))
	defer srv.Close()
	secretURL := srv.URL + "/services/T00/B00/verysecret"
	err := doWithRetry(context.Background(), srv.Client(), http.MethodPost, secretURL, []byte(`{}`), "application/json", nil)
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if strings.Contains(msg, "verysecret") || strings.Contains(msg, "/services/") {
		t.Fatalf("secret leaked: %s", msg)
	}
	if !strings.Contains(msg, "http://127.0.0.1") && !strings.Contains(msg, "http://localhost") {
		// httptest host varies
		if !strings.Contains(ScrubString(msg), "://") {
			t.Fatalf("expected scrubbed host: %s", msg)
		}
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
		Summary: diff.Summary{Total: 1, PrivilegedGained: 1},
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
	_ = os.Unsetenv(EnvTelegramToken)
	_ = os.Unsetenv(EnvTelegramChatID)
	if err := ResolveCreds([]string{ChannelTelegram}); err == nil {
		t.Fatal("expected missing env")
	}
}

func TestResolveCredsValidatesWebhookURL(t *testing.T) {
	t.Setenv(EnvWebhookURL, "not-a-url")
	err := ResolveCreds([]string{ChannelWebhook})
	if err == nil {
		t.Fatal("expected invalid URL error")
	}
	if strings.Contains(err.Error(), "not-a-url") {
		t.Fatalf("must not echo URL: %v", err)
	}
	t.Setenv(EnvWebhookURL, "https://hooks.example.com/path?token=secret")
	if err := ResolveCreds([]string{ChannelWebhook}); err != nil {
		t.Fatal(err)
	}
}

func TestScrubResponseBodySecrets(t *testing.T) {
	in := `HTTP 500: {"token":"supersecret","ok":false} token=also-secret`
	got := ScrubString(in)
	if strings.Contains(got, "supersecret") || strings.Contains(got, "also-secret") {
		t.Fatalf("leaked: %q", got)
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

func TestSendContinuesAfterOneChannelFails(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("fail"))
	}))
	defer bad.Close()

	t.Setenv(EnvSlackWebhook, bad.URL+"/services/T/B/secret")
	t.Setenv(EnvWebhookURL, ok.URL+"/hook")

	res := diff.Result{HasChange: true, Cluster: "c", Summary: diff.Summary{Total: 1, AccessGained: 1},
		Changes: []diff.Change{{Kind: diff.KindAccessGained, Title: "x"}}}
	logs, err := Send(context.Background(), res, Options{Channels: []string{ChannelSlack, ChannelWebhook}})
	if err == nil {
		t.Fatal("expected slack error")
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "/services/") {
		t.Fatalf("leaked: %v", err)
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "webhook: sent") {
		t.Fatalf("webhook should still succeed: %v / %v", logs, err)
	}
}
