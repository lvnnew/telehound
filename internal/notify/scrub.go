package notify

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	tokenInURL = regexp.MustCompile(`(?i)(bot\d+:[A-Za-z0-9_-]{20,}|token=[^&\s]+|api_key=[^&\s]+)`)
	bearerRe   = regexp.MustCompile(`(?i)(authorization:\s*bearer\s+)\S+`)
)

// ScrubError returns err text with secrets/tokens redacted for safe logging.
func ScrubError(err error) string {
	if err == nil {
		return ""
	}
	return ScrubString(err.Error())
}

// ScrubString redacts tokens and credentials from s.
func ScrubString(s string) string {
	s = tokenInURL.ReplaceAllString(s, "[REDACTED]")
	s = bearerRe.ReplaceAllString(s, "${1}[REDACTED]")
	// Scrub URL userinfo and sensitive query params
	if u, err := url.Parse(s); err == nil && u.Scheme != "" {
		if u.User != nil {
			u.User = url.UserPassword("[REDACTED]", "")
		}
		q := u.Query()
		for _, k := range []string{"token", "api_key", "access_token", "key"} {
			if q.Has(k) {
				q.Set(k, "[REDACTED]")
			}
		}
		u.RawQuery = q.Encode()
		// Only replace if the whole string was a URL; otherwise do path-level scrub below
		if strings.HasPrefix(s, u.Scheme+"://") || strings.Contains(s, "://") {
			s = tokenInURL.ReplaceAllString(s, "[REDACTED]")
		}
	}
	// Generic: hide telegram bot path segments
	s = regexp.MustCompile(`(?i)/bot[^/\s]+`).ReplaceAllString(s, "/bot[REDACTED]")
	return s
}
