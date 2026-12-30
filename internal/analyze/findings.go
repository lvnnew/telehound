package analyze

import (
	"sort"
	"strconv"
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

// Finding tags.
const (
	TagPreset     = "preset"
	TagBot        = "bot"
	TagUnassigned = "unassigned"
)

// Finding is a single audit result.
type Finding struct {
	ID              string
	Severity        Severity
	Title           string
	Description     string
	User            string            `json:",omitempty"`
	Role            string            `json:",omitempty"`
	Resource        string            `json:",omitempty"`
	ResourceKind    string            `json:",omitempty"`
	Evidence        map[string]string `json:",omitempty"`
	EvidenceSummary string            `json:",omitempty"`
	Fix             string            `json:",omitempty"`
	Tags            []string          `json:",omitempty"`
	Count           int               `json:",omitempty"`
	Examples        []string          `json:",omitempty"`
}

var severityRank = map[Severity]int{
	SeverityCritical: 0,
	SeverityHigh:     1,
	SeverityMedium:   2,
	SeverityLow:      3,
	SeverityInfo:     4,
}

// HasTag reports whether f carries tag.
func (f Finding) HasTag(tag string) bool {
	for _, t := range f.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// Subject returns the primary subject for display (user, else role, else resource).
func (f Finding) Subject() string {
	if f.User != "" {
		return f.User
	}
	if f.Role != "" {
		return f.Role
	}
	return f.Resource
}

// DisplayEvidence returns the concrete why for tables (summary, else description).
func (f Finding) DisplayEvidence() string {
	if f.EvidenceSummary != "" {
		return f.EvidenceSummary
	}
	return f.Description
}

// SortFindings orders by severity, rule id, most impactful first (affected
// resources/users), then subject name. Remaining fields keep the order stable.
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank[findings[i].Severity], severityRank[findings[j].Severity]
		if ri != rj {
			return ri < rj
		}
		if findings[i].ID != findings[j].ID {
			return findings[i].ID < findings[j].ID
		}
		ii, ij := findingImpact(findings[i]), findingImpact(findings[j])
		if ii != ij {
			return ii > ij
		}
		si, sj := findings[i].Subject(), findings[j].Subject()
		if si != sj {
			return si < sj
		}
		if findings[i].ResourceKind != findings[j].ResourceKind {
			return findings[i].ResourceKind < findings[j].ResourceKind
		}
		if findings[i].EvidenceSummary != findings[j].EvidenceSummary {
			return findings[i].EvidenceSummary < findings[j].EvidenceSummary
		}
		if findings[i].Title != findings[j].Title {
			return findings[i].Title < findings[j].Title
		}
		if findings[i].Role != findings[j].Role {
			return findings[i].Role < findings[j].Role
		}
		return findings[i].User < findings[j].User
	})
}

func findingImpact(f Finding) int {
	n := f.Count
	if n == 0 {
		n = len(f.Examples)
	}
	if f.Evidence != nil {
		if c, err := strconv.Atoi(f.Evidence["covered"]); err == nil && c > n {
			n = c
		}
		if c, err := strconv.Atoi(f.Evidence["count"]); err == nil && c > n {
			n = c
		}
	}
	return n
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
