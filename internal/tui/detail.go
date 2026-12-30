package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

func renderUserDetail(snap *snapshot.Snapshot, eval *rbac.Evaluator, user string) string {
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "%s\n\n", detailTitleStyle.Render("User: "+user))

	var u *snapshot.User
	for i := range snap.Users {
		if snap.Users[i].Name == user {
			u = &snap.Users[i]
			break
		}
	}
	if u != nil {
		_, _ = fmt.Fprintf(&b, "Roles: %s\n", strings.Join(u.Roles, ", "))
		if u.Bot {
			b.WriteString("Type: machine user (bot)\n")
		}
	}
	if last := userLastUsed(snap, user); last != "" {
		_, _ = fmt.Fprintf(&b, "Last used: %s\n", last)
	}
	if u != nil {
		if len(u.Traits) > 0 {
			b.WriteString("\nTraits:\n")
			keys := sortedKeys(u.Traits)
			for _, k := range keys {
				_, _ = fmt.Fprintf(&b, "  %s: %s\n", k, strings.Join(u.Traits[k], ", "))
			}
		}
	}

	grants := eval.WhatCan(user)
	b.WriteString("\n")
	b.WriteString(detailTitleStyle.Render(fmt.Sprintf("Access grants (%d)", len(grants))))
	b.WriteString("\n\n")
	if len(grants) == 0 {
		b.WriteString("(no resource access)\n")
		return b.String()
	}

	byKind := map[string][]rbac.Grant{}
	for _, g := range grants {
		key := string(g.ResourceKind)
		byKind[key] = append(byKind[key], g)
	}
	kinds := sortedStrings(keysOfGrants(byKind))
	for _, kind := range kinds {
		_, _ = fmt.Fprintf(&b, "%s\n", titleStyle.Render(kind))
		for _, g := range byKind[kind] {
			via := ""
			if strings.Contains(g.Via, "via bot impersonation") {
				via = "  via bot impersonation"
			}
			_, _ = fmt.Fprintf(&b, "  • %s  role=%s  %s%s\n", snap.DisplayNameFor(string(g.ResourceKind), g.ResourceName), g.Role, grantAccessSummary(g), via)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func renderResourceDetail(eval *rbac.Evaluator, kind rbac.ResourceKind, name string) string {
	var b strings.Builder
	shown := name
	if eval != nil && eval.Snap != nil {
		shown = eval.Snap.DisplayNameFor(string(kind), name)
	}
	_, _ = fmt.Fprintf(&b, "%s\n\n", detailTitleStyle.Render(fmt.Sprintf("Resource: %s/%s", kind, shown)))

	grants := eval.WhoCan(kind, name)
	if eval != nil && eval.Snap != nil {
		if last := resourceLastUsed(eval.Snap, string(kind), name); last != "" {
			_, _ = fmt.Fprintf(&b, "Last used: %s\n\n", last)
		}
	}

	_, _ = fmt.Fprintf(&b, "%s\n\n", detailTitleStyle.Render(fmt.Sprintf("Who can access (%d)", len(grants))))
	if len(grants) == 0 {
		b.WriteString("(no matching grants)\n")
		return b.String()
	}

	sort.Slice(grants, func(i, j int) bool {
		if grants[i].User != grants[j].User {
			return grants[i].User < grants[j].User
		}
		return grants[i].Role < grants[j].Role
	})

	for _, g := range grants {
		user := g.User
		if strings.Contains(g.Via, "via bot impersonation") {
			user += " (bot)"
		}
		_, _ = fmt.Fprintf(&b, "• %s  role=%s  %s\n", user, g.Role, grantAccessSummary(g))
	}
	return b.String()
}

func renderDormantDetail(res analyze.DormantResult, f *analyze.Finding) string {
	var b strings.Builder
	if note := dormantCoverageNote(res); note != "" && (res.Partial || res.CoverageShort || !res.HasActivity) {
		_, _ = fmt.Fprintf(&b, "%s\n\n", note)
	} else if res.HasActivity && res.Window != "" {
		_, _ = fmt.Fprintf(&b, "activity window %s\n\n", res.Window)
	}
	if f == nil {
		if !res.HasActivity {
			b.WriteString("Collect activity with: telehound scan --activity 90d\n")
		} else if len(res.Findings) == 0 {
			b.WriteString("No dormant findings in this window.\n")
		}
		return b.String()
	}
	b.WriteString(renderFindingDetail(f))
	return b.String()
}

func userLastUsed(snap *snapshot.Snapshot, user string) string {
	if snap == nil || snap.Activity == nil {
		return ""
	}
	idx := snapshot.IndexActivity(snap.Activity)
	if u, ok := idx.Users[user]; ok {
		if u.LastSeen != nil {
			return u.LastSeen.UTC().Format(time.RFC3339)
		}
		if u.LastLogin != nil {
			return u.LastLogin.UTC().Format(time.RFC3339)
		}
	}
	var max time.Time
	for _, r := range snap.Activity.Resources {
		if r.User == user && r.LastSeen.After(max) {
			max = r.LastSeen
		}
	}
	if max.IsZero() {
		return "unused in window"
	}
	return max.UTC().Format(time.RFC3339)
}

func resourceLastUsed(snap *snapshot.Snapshot, kind, name string) string {
	if snap == nil || snap.Activity == nil {
		return ""
	}
	host := ""
	if res, ok := snap.ResourceByKindName(kind, name); ok {
		host = res.Hostname
	}
	var max time.Time
	for _, r := range snap.Activity.Resources {
		if r.Kind != kind {
			continue
		}
		if r.Name != name && (host == "" || !strings.EqualFold(r.Hostname, host)) && !strings.EqualFold(r.Name, host) {
			continue
		}
		if r.LastSeen.After(max) {
			max = r.LastSeen
		}
	}
	if max.IsZero() {
		return "unused in window"
	}
	return max.UTC().Format(time.RFC3339)
}

func renderFindingDetail(f *analyze.Finding) string {
	if f == nil {
		return ""
	}
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "%s %s\n\n", severityBadge(string(f.Severity)), detailTitleStyle.Render(f.Title))
	_, _ = fmt.Fprintf(&b, "ID: %s\n", f.ID)
	if f.EvidenceSummary != "" {
		_, _ = fmt.Fprintf(&b, "\n%s\n", f.EvidenceSummary)
	} else if f.Description != "" {
		_, _ = fmt.Fprintf(&b, "\n%s\n", f.Description)
	}
	subj := findingSubject(*f)
	if subj != "" {
		_, _ = fmt.Fprintf(&b, "\nSubject: %s\n", subj)
	}
	if tags := formatFindingTags(f.Tags); tags != "" {
		_, _ = fmt.Fprintf(&b, "Tags: %s\n", tags)
	}
	if f.Fix != "" {
		_, _ = fmt.Fprintf(&b, "\nFix: %s\n", f.Fix)
	}
	if len(f.Evidence) > 0 {
		b.WriteString("\nEvidence:\n")
		for _, k := range sortedStrings(mapKeys(f.Evidence)) {
			_, _ = fmt.Fprintf(&b, "  %s: %s\n", k, f.Evidence[k])
		}
	}
	return b.String()
}

func formatFindingTags(tags []string) string {
	if len(tags) == 0 {
		return ""
	}
	parts := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			parts = append(parts, t)
			continue
		}
		parts = append(parts, "["+t+"]")
	}
	return strings.Join(parts, " ")
}

func grantAccessSummary(g rbac.Grant) string {
	var parts []string
	if len(g.Logins) > 0 {
		parts = append(parts, "logins:"+strings.Join(g.Logins, ","))
	}
	if len(g.KubernetesGroups) > 0 {
		parts = append(parts, "k8s_groups:"+strings.Join(g.KubernetesGroups, ","))
	}
	if len(g.KubernetesUsers) > 0 {
		parts = append(parts, "k8s_users:"+strings.Join(g.KubernetesUsers, ","))
	}
	if len(g.DatabaseUsers) > 0 {
		parts = append(parts, "db_users:"+strings.Join(g.DatabaseUsers, ","))
	}
	if len(g.DatabaseNames) > 0 {
		parts = append(parts, "db_names:"+strings.Join(g.DatabaseNames, ","))
	}
	if len(parts) == 0 {
		return "allowed"
	}
	return strings.Join(parts, "; ")
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStrings(ss []string) []string {
	out := append([]string(nil), ss...)
	sort.Strings(out)
	return out
}

func keysOfGrants(m map[string][]rbac.Grant) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func mapKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
