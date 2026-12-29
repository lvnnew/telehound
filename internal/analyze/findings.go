package analyze

import (
	"sort"
	"strings"
)

// Severity classifies finding impact.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Finding is a single audit result.
type Finding struct {
	ID           string
	Severity     Severity
	Title        string
	Description  string
	User         string            `json:",omitempty"`
	Role         string            `json:",omitempty"`
	Resource     string            `json:",omitempty"`
	ResourceKind string            `json:",omitempty"`
	Evidence     map[string]string `json:",omitempty"`
}

var severityRank = map[Severity]int{
	SeverityCritical: 0,
	SeverityHigh:     1,
	SeverityMedium:   2,
	SeverityLow:      3,
	SeverityInfo:     4,
}

// SortFindings orders findings by severity (critical first) then ID.
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		ri, rj := severityRank[findings[i].Severity], severityRank[findings[j].Severity]
		if ri != rj {
			return ri < rj
		}
		if findings[i].ID != findings[j].ID {
			return findings[i].ID < findings[j].ID
		}
		if findings[i].User != findings[j].User {
			return findings[i].User < findings[j].User
		}
		if findings[i].Role != findings[j].Role {
			return findings[i].Role < findings[j].Role
		}
		return findings[i].Title < findings[j].Title
	})
}

func parseSeverity(s string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical, true
	case "high":
		return SeverityHigh, true
	case "medium":
		return SeverityMedium, true
	case "low":
		return SeverityLow, true
	case "info":
		return SeverityInfo, true
	default:
		return "", false
	}
}
