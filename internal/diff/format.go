package diff

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/lvnnew/telehound/internal/output"
)

// RenderText writes a compact human-readable diff.
func RenderText(w io.Writer, res Result, opts Options, noColor bool) error {
	_, _ = fmt.Fprintf(w, "DIFF  %s\n", res.Cluster)
	_, _ = fmt.Fprintf(w, "  %s  →  %s\n", formatTime(res.OldTime), formatTime(res.NewTime))
	for _, warn := range res.Warnings {
		_, _ = fmt.Fprintf(w, "  warning: %s\n", warn)
	}
	s := res.Summary
	_, _ = fmt.Fprintf(w, "  %s", summaryLine(s))
	_, _ = fmt.Fprintln(w)

	if opts.Summary {
		return nil
	}
	if !res.HasChange {
		_, _ = fmt.Fprintln(w, "No changes.")
		return nil
	}

	groups := groupForDisplay(res.Changes)
	for _, g := range groups {
		_, _ = fmt.Fprintf(w, "\n%s\n", g.title)
		for _, c := range g.changes {
			prefix := "  · "
			if c.Privileged {
				if noColor {
					prefix = "  ! "
				} else {
					prefix = "  \033[1;31m!\033[0m "
				}
			}
			_, _ = fmt.Fprintf(w, "%s%s\n", prefix, c.Title)
			if opts.Full && c.Detail != "" {
				for _, line := range strings.Split(c.Detail, "\n") {
					_, _ = fmt.Fprintf(w, "      %s\n", line)
				}
			}
		}
	}
	return nil
}

// RenderMarkdown writes a markdown diff report.
func RenderMarkdown(w io.Writer, res Result, opts Options) error {
	_, _ = fmt.Fprintf(w, "# Diff: %s\n\n", res.Cluster)
	_, _ = fmt.Fprintf(w, "%s → %s\n\n", formatTime(res.OldTime), formatTime(res.NewTime))
	for _, warn := range res.Warnings {
		_, _ = fmt.Fprintf(w, "> warning: %s\n\n", warn)
	}
	_, _ = fmt.Fprintf(w, "%s\n\n", summaryLine(res.Summary))
	if opts.Summary || !res.HasChange {
		if !res.HasChange {
			_, _ = fmt.Fprintln(w, "No changes.")
		}
		return nil
	}
	groups := groupForDisplay(res.Changes)
	for _, g := range groups {
		_, _ = fmt.Fprintf(w, "## %s\n\n", g.title)
		for _, c := range g.changes {
			mark := "-"
			if c.Privileged {
				mark = "- **!**"
			}
			_, _ = fmt.Fprintf(w, "%s %s\n", mark, c.Title)
			if opts.Full && c.Detail != "" {
				_, _ = fmt.Fprintf(w, "\n  ```\n  %s\n  ```\n", c.Detail)
			}
		}
		_, _ = fmt.Fprintln(w)
	}
	return nil
}

// RenderJSON writes the full Result as JSON.
func RenderJSON(w io.Writer, res Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

// RenderCSV writes a flat CSV of changes.
func RenderCSV(w io.Writer, res Result) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"kind", "cause", "privileged", "severity", "title", "user", "role", "resource_kind", "resource", "count"})
	for _, c := range res.Changes {
		priv := "false"
		if c.Privileged {
			priv = "true"
		}
		_ = cw.Write([]string{
			c.Kind, c.Cause, priv, c.Severity, c.Title,
			c.User, c.Role, c.ResourceKind, c.Resource, fmt.Sprintf("%d", c.Count),
		})
	}
	cw.Flush()
	return cw.Error()
}

// HumanizeCause turns internal cause codes into short user-facing phrases.
func HumanizeCause(cause string) string {
	switch cause {
	case "":
		return ""
	case CauseRoleAssigned:
		return "Role assigned"
	case CauseRoleRemoved:
		return "Role removed"
	case CauseRoleChanged:
		return "Role changed"
	case CauseResourceAdded:
		return "Resource added"
	case CauseResourceRemoved:
		return "Resource removed"
	case CauseLabelsChanged:
		return "Labels changed"
	case CauseTraitsChanged:
		return "Traits changed"
	case CauseUnknown:
		return "Unknown cause"
	default:
		return humanizeSnake(cause)
	}
}

// HumanizeKind turns internal change kind codes into user-facing labels.
func HumanizeKind(kind string) string {
	switch kind {
	case "":
		return ""
	case KindUserAdded:
		return "User added"
	case KindUserRemoved:
		return "User removed"
	case KindUserChanged:
		return "User changed"
	case KindRoleAdded:
		return "Role added"
	case KindRoleRemoved:
		return "Role removed"
	case KindRoleChanged:
		return "Role changed"
	case KindResourceAdded:
		return "Resource added"
	case KindResourceRemoved:
		return "Resource removed"
	case KindBotAdded:
		return "Bot added"
	case KindBotRemoved:
		return "Bot removed"
	case KindBotChanged:
		return "Bot changed"
	case KindAccessGained:
		return "Access gained"
	case KindAccessLost:
		return "Access lost"
	case KindFindingNew:
		return "New finding"
	case KindFindingChanged:
		return "Finding changed"
	case KindFindingResolved:
		return "Finding resolved"
	case KindLockAdded:
		return "Lock added"
	case KindLockRemoved:
		return "Lock removed"
	case KindLockChanged:
		return "Lock changed"
	default:
		return humanizeSnake(kind)
	}
}

func humanizeSnake(s string) string {
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "_")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, " ")
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "(unknown)"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func summaryLine(s Summary) string {
	// PrivilegedGained and AccessGained are disjoint (privileged access counted only under privileged).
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
	if s.UsersAdded > 0 || s.UsersRemoved > 0 || s.UsersChanged > 0 {
		if s.UsersChanged > 0 {
			parts = append(parts, fmt.Sprintf("users +%d/−%d/~%d", s.UsersAdded, s.UsersRemoved, s.UsersChanged))
		} else {
			parts = append(parts, fmt.Sprintf("users +%d/−%d", s.UsersAdded, s.UsersRemoved))
		}
	}
	if s.RolesAdded > 0 || s.RolesRemoved > 0 || s.RolesChanged > 0 {
		parts = append(parts, fmt.Sprintf("roles +%d/−%d/~%d", s.RolesAdded, s.RolesRemoved, s.RolesChanged))
	}
	if s.ResourcesAdded > 0 || s.ResourcesRemoved > 0 {
		parts = append(parts, fmt.Sprintf("resources +%d/−%d", s.ResourcesAdded, s.ResourcesRemoved))
	}
	if s.BotsAdded > 0 || s.BotsRemoved > 0 || s.BotsChanged > 0 {
		if s.BotsChanged > 0 {
			parts = append(parts, fmt.Sprintf("bots +%d/−%d/~%d", s.BotsAdded, s.BotsRemoved, s.BotsChanged))
		} else {
			parts = append(parts, fmt.Sprintf("bots +%d/−%d", s.BotsAdded, s.BotsRemoved))
		}
	}
	if s.LocksAdded > 0 || s.LocksRemoved > 0 || s.LocksChanged > 0 {
		if s.LocksChanged > 0 {
			parts = append(parts, fmt.Sprintf("locks +%d/−%d/~%d", s.LocksAdded, s.LocksRemoved, s.LocksChanged))
		} else {
			parts = append(parts, fmt.Sprintf("locks +%d/−%d", s.LocksAdded, s.LocksRemoved))
		}
	}
	if s.FindingsNew > 0 || s.FindingsChanged > 0 || s.FindingsResolved > 0 {
		if s.FindingsChanged > 0 && s.FindingsNew == 0 && s.FindingsResolved == 0 {
			parts = append(parts, output.Plural(s.FindingsChanged, "finding changed", "findings changed"))
		} else if s.FindingsChanged > 0 {
			parts = append(parts, fmt.Sprintf("findings +%d/~%d/−%d", s.FindingsNew, s.FindingsChanged, s.FindingsResolved))
		} else {
			parts = append(parts, fmt.Sprintf("findings +%d/−%d", s.FindingsNew, s.FindingsResolved))
		}
	}
	if len(parts) == 0 {
		if s.Total == 0 {
			return "no changes"
		}
		return output.Plural(s.Total, "change", "changes")
	}
	return strings.Join(parts, " · ") + fmt.Sprintf("  (%d total)", s.Total)
}

type displayGroup struct {
	title   string
	changes []Change
}

func groupForDisplay(changes []Change) []displayGroup {
	order := []struct {
		title string
		match func(Change) bool
	}{
		{"Privileged gains", func(c Change) bool {
			return c.Privileged && (c.Kind == KindAccessGained || c.Kind == KindRoleAdded || c.Kind == KindRoleChanged ||
				c.Kind == KindFindingNew || c.Kind == KindBotAdded || c.Kind == KindBotChanged ||
				c.Kind == KindUserAdded || c.Kind == KindUserChanged)
		}},
		{"Access gained", func(c Change) bool { return c.Kind == KindAccessGained && !c.Privileged }},
		{"Access lost", func(c Change) bool { return c.Kind == KindAccessLost }},
		{"Users", func(c Change) bool {
			return !c.Privileged && (c.Kind == KindUserAdded || c.Kind == KindUserRemoved || c.Kind == KindUserChanged)
		}},
		{"Roles", func(c Change) bool {
			return (c.Kind == KindRoleAdded || c.Kind == KindRoleRemoved || c.Kind == KindRoleChanged) && !c.Privileged
		}},
		{"Resources", func(c Change) bool {
			return c.Kind == KindResourceAdded || c.Kind == KindResourceRemoved
		}},
		{"Bots", func(c Change) bool {
			return !c.Privileged && (c.Kind == KindBotAdded || c.Kind == KindBotRemoved || c.Kind == KindBotChanged)
		}},
		{"Locks", func(c Change) bool {
			return c.Kind == KindLockAdded || c.Kind == KindLockRemoved || c.Kind == KindLockChanged
		}},
		{"Findings", func(c Change) bool {
			return (c.Kind == KindFindingNew || c.Kind == KindFindingChanged || c.Kind == KindFindingResolved) && !c.Privileged
		}},
	}
	seen := make([]bool, len(changes))
	var groups []displayGroup
	for _, o := range order {
		var list []Change
		for i, c := range changes {
			if seen[i] {
				continue
			}
			if o.match(c) {
				list = append(list, c)
				seen[i] = true
			}
		}
		if len(list) > 0 {
			groups = append(groups, displayGroup{title: o.title, changes: list})
		}
	}
	var rest []Change
	for i, c := range changes {
		if !seen[i] {
			rest = append(rest, c)
		}
	}
	if len(rest) > 0 {
		groups = append(groups, displayGroup{title: "Other", changes: rest})
	}
	return groups
}
