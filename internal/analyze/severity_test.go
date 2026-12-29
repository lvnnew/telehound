package analyze

import "testing"

func TestExceedsSeverity(t *testing.T) {
	findings := []Finding{
		{Severity: SeverityLow},
		{Severity: SeverityInfo},
	}
	if !ExceedsSeverity(findings, SeverityLow) {
		t.Fatal("expected low to match")
	}
	if ExceedsSeverity(findings, SeverityMedium) {
		t.Fatal("medium should not match low/info")
	}
	if !ExceedsSeverity([]Finding{{Severity: SeverityCritical}}, SeverityHigh) {
		t.Fatal("critical exceeds high threshold")
	}
}

func TestParseSeverityThreshold(t *testing.T) {
	if _, ok := ParseSeverityThreshold("HIGH"); !ok {
		t.Fatal("expected high")
	}
	if _, ok := ParseSeverityThreshold("bogus"); ok {
		t.Fatal("expected invalid")
	}
}
