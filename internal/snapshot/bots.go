package snapshot

import "strings"

// Known lifecycle values that may appear in Bot.Status on hand-written or
// demo snapshots. Live Teleport BotStatus has no such field.
var knownBotStatuses = map[string]struct{}{
	"active":    {},
	"inactive":  {},
	"disabled":  {},
	"stopped":   {},
	"suspended": {},
	"expired":   {},
	"healthy":   {},
	"unknown":   {},
}

// IsKnownBotStatus reports whether status is a lifecycle value, not a user name.
func IsKnownBotStatus(status string) bool {
	_, ok := knownBotStatuses[strings.ToLower(strings.TrimSpace(status))]
	return ok
}

// EffectiveUserName returns the bot's Teleport user name.
// Old snapshots stored that name in Status; known lifecycle values are ignored.
func (b Bot) EffectiveUserName() string {
	if n := strings.TrimSpace(b.UserName); n != "" {
		return n
	}
	st := strings.TrimSpace(b.Status)
	if st != "" && !IsKnownBotStatus(st) {
		return st
	}
	return ""
}

// PrincipalName is the identity used for RBAC queries: UserName, else bot-<name>.
func (b Bot) PrincipalName() string {
	if n := b.EffectiveUserName(); n != "" {
		return n
	}
	if b.Name == "" {
		return ""
	}
	return "bot-" + b.Name
}

// NormalizeBot migrates old snapshots where Status held the bot user name.
func NormalizeBot(b Bot) Bot {
	if strings.TrimSpace(b.UserName) == "" {
		st := strings.TrimSpace(b.Status)
		if st != "" && !IsKnownBotStatus(st) {
			b.UserName = st
			b.Status = ""
		}
	}
	return b
}

// NormalizeBots applies NormalizeBot to every bot in the snapshot.
func (s *Snapshot) NormalizeBots() {
	if s == nil {
		return
	}
	for i := range s.Bots {
		s.Bots[i] = NormalizeBot(s.Bots[i])
	}
}

// LookupBot finds a bot by resource name, user name, or bot-<name>.
func (s *Snapshot) LookupBot(query string) (Bot, bool) {
	if s == nil || query == "" {
		return Bot{}, false
	}
	for _, b := range s.Bots {
		if b.Name == query || b.PrincipalName() == query || b.EffectiveUserName() == query {
			return b, true
		}
		if b.Name != "" && "bot-"+b.Name == query {
			return b, true
		}
	}
	return Bot{}, false
}

// HasPrincipal reports whether name is a user or a bot principal in the snapshot.
func (s *Snapshot) HasPrincipal(name string) bool {
	if s == nil || name == "" {
		return false
	}
	for _, u := range s.Users {
		if u.Name == name {
			return true
		}
	}
	_, ok := s.LookupBot(name)
	return ok
}
