package analyze

// ParseSeverityThreshold parses a fail-on / threshold severity name.
func ParseSeverityThreshold(s string) (Severity, bool) {
	return parseSeverity(s)
}

// ExceedsSeverity reports whether any finding is at or above threshold
// (critical is highest; info is lowest).
func ExceedsSeverity(findings []Finding, threshold Severity) bool {
	th, ok := severityRank[threshold]
	if !ok {
		return false
	}
	for _, f := range findings {
		r, ok := severityRank[f.Severity]
		if !ok {
			continue
		}
		if r <= th {
			return true
		}
	}
	return false
}
