package notify

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	urlInText = regexp.MustCompile(`(?i)https?://[^\s"'<>]+`)
	bearerRe  = regexp.MustCompile(`(?i)(authorization:\s*bearer\s+)\S+`)
	botPathRe = regexp.MustCompile(`(?i)/bot[^/\s"']+`)
	// Secrets commonly echoed in webhook/Slack/Telegram error response bodies.
	jsonSecretRe = regexp.MustCompile(`(?i)("(?:token|secret|password|api_key|apikey|access_token|webhook)"\s*:\s*")[^"]*(")`)
	formSecretRe = regexp.MustCompile(`(?i)\b(token|secret|password|api_key|access_token)=([^\s&"'<>]+)`)
)

// ScrubError returns err text with secrets/tokens redacted for safe logging.
func ScrubError(err error) string {
	if err == nil {
		return ""
	}
	return ScrubString(err.Error())
}

// ScrubString redacts credentials from s. Any http(s) URL is reduced to
// scheme://host (path and query stripped) so Slack/webhook secrets never leak.
func ScrubString(s string) string {
	s = bearerRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = botPathRe.ReplaceAllString(s, "/bot[REDACTED]")
	s = jsonSecretRe.ReplaceAllString(s, "${1}[REDACTED]${2}")
	s = formSecretRe.ReplaceAllString(s, "${1}=[REDACTED]")
	s = urlInText.ReplaceAllStringFunc(s, redactURL)
	return s
}

// redactURL keeps scheme+host only.
func redactURL(raw string) string {
	// Trim trailing punctuation commonly glued onto URLs in error text.
	trim := strings.TrimRight(raw, ".,;:)")
	suffix := raw[len(trim):]
	u, err := url.Parse(trim)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[REDACTED_URL]" + suffix
	}
	return u.Scheme + "://" + u.Host + suffix
}

// SafeURL returns scheme://host for logging (empty if unparseable).
func SafeURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[REDACTED_URL]"
	}
	return u.Scheme + "://" + u.Host
}
