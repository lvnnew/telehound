package notify

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lvnnew/telehound/internal/diff"
	"github.com/lvnnew/telehound/internal/output"
)

const (
	telegramLimit = 4096
	slackLimit    = 3500
)

// Message is a channel-agnostic notification body.
type Message struct {
	Cluster   string
	OldTime   time.Time
	NewTime   time.Time
	Summary   diff.Summary
	Lines     []string // top privileged / notable changes
	Empty     bool
	Truncated bool
}

// BuildMessage creates a concise notification from a diff result.
func BuildMessage(res diff.Result, maxLines int) Message {
	if maxLines <= 0 {
		maxLines = 8
	}
	m := Message{
		Cluster: res.Cluster,
		OldTime: res.OldTime,
		NewTime: res.NewTime,
		Summary: res.Summary,
		Empty:   !res.HasChange,
	}
	if m.Empty {
		return m
	}
	var privileged, other []string
	for _, c := range res.Changes {
		line := c.Title
		if c.Privileged {
			privileged = append(privileged, "⚠ "+line)
		} else {
			other = append(other, line)
		}
	}
	lines := append(privileged, other...)
	if len(lines) > maxLines {
		m.Truncated = true
		more := len(lines) - maxLines
		lines = lines[:maxLines]
		lines = append(lines, fmt.Sprintf("+%d more", more))
	}
	m.Lines = lines
	return m
}

// PlainText renders a plain notification (webhook / dry-run).
func (m Message) PlainText() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("telehound diff · %s\n", m.Cluster))
	b.WriteString(fmt.Sprintf("%s → %s\n", fmtTime(m.OldTime), fmtTime(m.NewTime)))
	if m.Empty {
		b.WriteString("No changes.\n")
		return b.String()
	}
	b.WriteString(summaryBits(m.Summary) + "\n")
	for _, line := range m.Lines {
		b.WriteString("· " + line + "\n")
	}
	return b.String()
}

// TelegramHTML renders Telegram HTML-mode text, truncated to 4096 runes.
func (m Message) TelegramHTML() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("<b>telehound diff</b> · %s\n", escapeTelegram(m.Cluster)))
	b.WriteString(fmt.Sprintf("%s → %s\n", fmtTime(m.OldTime), fmtTime(m.NewTime)))
	if m.Empty {
		b.WriteString("No changes.\n")
		return truncateRunes(b.String(), telegramLimit)
	}
	b.WriteString(escapeTelegram(summaryBits(m.Summary)) + "\n")
	for _, line := range m.Lines {
		b.WriteString("· " + escapeTelegram(line) + "\n")
	}
	return truncateRunes(b.String(), telegramLimit)
}

// SlackMrkdwn renders Slack mrkdwn, truncated.
func (m Message) SlackMrkdwn() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("*telehound diff* · %s\n", escapeSlack(m.Cluster)))
	b.WriteString(fmt.Sprintf("%s → %s\n", fmtTime(m.OldTime), fmtTime(m.NewTime)))
	if m.Empty {
		b.WriteString("No changes.\n")
		return truncateRunes(b.String(), slackLimit)
	}
	b.WriteString(escapeSlack(summaryBits(m.Summary)) + "\n")
	for _, line := range m.Lines {
		b.WriteString("• " + escapeSlack(line) + "\n")
	}
	return truncateRunes(b.String(), slackLimit)
}

func summaryBits(s diff.Summary) string {
	parts := []string{}
	if s.PrivilegedGained > 0 {
		parts = append(parts, output.Plural(s.PrivilegedGained, "privileged gain", "privileged gains"))
	}
	if s.AccessGained > 0 {
		parts = append(parts, output.Plural(s.AccessGained, "access gain", "access gains"))
	}
	if s.AccessLost > 0 {
		parts = append(parts, output.Plural(s.AccessLost, "access loss", "access losses"))
	}
	if s.FindingsNew > 0 {
		parts = append(parts, output.Plural(s.FindingsNew, "new finding", "new findings"))
	}
	if s.FindingsChanged > 0 {
		parts = append(parts, output.Plural(s.FindingsChanged, "finding changed", "findings changed"))
	}
	if s.FindingsResolved > 0 {
		parts = append(parts, output.Plural(s.FindingsResolved, "finding resolved", "findings resolved"))
	}
	if len(parts) == 0 {
		return output.Plural(s.Total, "change", "changes")
	}
	return strings.Join(parts, " · ") + fmt.Sprintf(" (%d total)", s.Total)
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "?"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func escapeTelegram(s string) string {
	r := strings.NewReplacer("<", "&lt;", ">", "&gt;", "&", "&amp;")
	return r.Replace(s)
}

func escapeSlack(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func truncateRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	runes := []rune(s)
	if limit < 20 {
		return string(runes[:limit])
	}
	return string(runes[:limit-15]) + "\n…(truncated)"
}
