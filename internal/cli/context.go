package cli

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/config"
	"github.com/lvnnew/telehound/internal/output"
	"github.com/lvnnew/telehound/internal/rbac"
	"github.com/lvnnew/telehound/internal/snapshot"
)

// Globals set by root persistent flags.
var (
	flagSnapshot string
	flagConfig   string
	flagFormat   string
	flagWide     bool
	flagFailOn   string
	flagNoColor  bool
	flagVerbose  bool
)

func resetCLIFlags() {
	flagSnapshot = ""
	flagConfig = ""
	flagFormat = "auto"
	flagFailOn = ""
	flagNoColor = false
	flagWide = false
	flagVerbose = false
}

func outputOpts() output.Options {
	return output.Options{
		Format:  output.Format(flagFormat),
		NoColor: flagNoColor,
		Wide:    flagWide,
	}
}

func loadSnapshot(required bool) (*snapshot.Snapshot, error) {
	path := flagSnapshot
	if path == "" {
		path = os.Getenv("TELEHOUND_SNAPSHOT")
	}
	if path == "" {
		if required {
			return nil, fmt.Errorf("no snapshot provided; pass --snapshot/-s or set TELEHOUND_SNAPSHOT (e.g. --snapshot examples/demo.json) or run `telehound scan` first")
		}
		return nil, nil
	}
	s, err := snapshot.Load(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("snapshot file not found: %q; did you mean --snapshot examples/demo.json?", path)
		}
		return nil, fmt.Errorf("load snapshot %q: %w", path, err)
	}
	return s, nil
}

func loadRiskConfig() (config.Config, error) {
	if flagConfig == "" {
		return config.DefaultConfig(), nil
	}
	cfg, err := config.Load(flagConfig)
	if err != nil {
		if os.IsNotExist(err) {
			return config.Config{}, fmt.Errorf("config file not found: %q", flagConfig)
		}
		return config.Config{}, fmt.Errorf("load config: %w", err)
	}
	return cfg, nil
}

func newEvaluator(snap *snapshot.Snapshot) *rbac.Evaluator {
	return &rbac.Evaluator{Snap: snap}
}

// mergeEvalWarnings appends evaluator warnings into the snapshot and stderr
// so unevaluable deny expressions are never silent. One entry per
// role/side/kind; newer wording replaces stale snapshot text.
func mergeEvalWarnings(snap *snapshot.Snapshot, eval *rbac.Evaluator) {
	if snap == nil || eval == nil || len(eval.Warnings) == 0 {
		return
	}
	byKey := map[string]int{}
	for i, w := range snap.Warnings {
		if k := rbac.ExpressionWarningKey(w); k != "" {
			byKey[k] = i
		} else {
			byKey[w] = i
		}
	}
	for _, w := range eval.Warnings {
		key := rbac.ExpressionWarningKey(w)
		if key == "" {
			key = w
		}
		if i, ok := byKey[key]; ok {
			if snap.Warnings[i] != w {
				snap.Warnings[i] = w
			}
			continue
		}
		byKey[key] = len(snap.Warnings)
		snap.Warnings = append(snap.Warnings, w)
		_, _ = fmt.Fprintf(os.Stderr, "warning: %s\n", w)
	}
}

func resourceCount(snap *snapshot.Snapshot) int {
	return len(snap.Nodes) + len(snap.KubeClusters) + len(snap.Databases) +
		len(snap.Apps) + len(snap.WindowsDesktops)
}

func clusterFindings(snap *snapshot.Snapshot, eval *rbac.Evaluator) ([]analyze.Finding, error) {
	cfg, err := loadRiskConfig()
	if err != nil {
		return nil, err
	}
	risks := analyze.FindRisks(snap, cfg.Risks, eval)
	orphans := analyze.FindOrphans(snap, eval)
	all := append(append([]analyze.Finding{}, risks...), orphans...)
	analyze.SortFindings(all)
	return all, nil
}

// printSummary prints inventory cards plus risk-only severity counts and a Hygiene card.
// Severity numbers match `risks`; Hygiene is the orphan/hygiene finding count.
func printSummary(snap *snapshot.Snapshot, eval *rbac.Evaluator, findings []analyze.Finding) {
	printSummaryWithDormantFindings(snap, eval, findings, -1)
}

func printSummaryWithDormant(snap *snapshot.Snapshot, eval *rbac.Evaluator, dormantCount int) {
	printSummaryWithDormantFindings(snap, eval, nil, dormantCount)
}

func printSummaryWithDormantFindings(snap *snapshot.Snapshot, eval *rbac.Evaluator, precomputed []analyze.Finding, dormantCount int) {
	o := outputOpts()
	var risks, orphans []analyze.Finding
	if precomputed != nil {
		for _, f := range precomputed {
			if analyze.IsHygieneFinding(f.ID) {
				orphans = append(orphans, f)
			} else {
				risks = append(risks, f)
			}
		}
	} else if cfg, err := loadRiskConfig(); err == nil {
		risks = analyze.FindRisks(snap, cfg.Risks, eval)
		orphans = analyze.FindOrphans(snap, eval)
	}
	edges := eval.AccessEdgeCount()
	mergeEvalWarnings(snap, eval)
	if dormantCount >= 0 {
		output.SummaryCards(
			o,
			len(snap.Users),
			len(snap.Roles),
			resourceCount(snap),
			edges,
			output.CountSeverities(risks),
			len(orphans),
			dormantCount,
		)
		return
	}
	output.SummaryCards(
		o,
		len(snap.Users),
		len(snap.Roles),
		resourceCount(snap),
		edges,
		output.CountSeverities(risks),
		len(orphans),
	)
}

func checkFailOn(findings []analyze.Finding) error {
	if flagFailOn == "" {
		return nil
	}
	th, ok := analyze.ParseSeverityThreshold(flagFailOn)
	if !ok {
		return fmt.Errorf("invalid --fail-on %q; use critical, high, medium, or low", flagFailOn)
	}
	if analyze.ExceedsSeverity(findings, th) {
		return &ExitCodeError{
			Code: 2,
			Msg:  fmt.Sprintf("findings at or above %s severity (severity order: critical > high > medium > low > info)", flagFailOn),
		}
	}
	return nil
}

// ParseResourceArg resolves RESOURCE for who-can: kind/name or name search.
func ParseResourceArg(arg string) (rbac.ResourceKind, string, bool, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return "", "", false, fmt.Errorf("resource name is required")
	}
	if i := strings.Index(arg, "/"); i >= 0 {
		prefix, name := arg[:i], arg[i+1:]
		if prefix == "" || name == "" {
			return "", "", false, fmt.Errorf("invalid resource %q; use kind/name (e.g. node/prod-db-01)", arg)
		}
		kind, ok := lookupKind(prefix)
		if !ok {
			return "", "", false, fmt.Errorf("invalid resource kind %q in %q; %s", prefix, arg, validKinds)
		}
		return kind, name, false, nil
	}
	return "", arg, true, nil
}

var kindAliases = map[string]rbac.ResourceKind{
	"node": rbac.ResourceNode, "nodes": rbac.ResourceNode,
	"kube": rbac.ResourceKubeCluster, "kube_cluster": rbac.ResourceKubeCluster,
	"kubernetes": rbac.ResourceKubeCluster, "k8s": rbac.ResourceKubeCluster,
	"db": rbac.ResourceDB, "database": rbac.ResourceDB,
	"app": rbac.ResourceApp, "application": rbac.ResourceApp,
	"desktop": rbac.ResourceWindowsDesktop, "windows": rbac.ResourceWindowsDesktop,
	"windows_desktop": rbac.ResourceWindowsDesktop, "win": rbac.ResourceWindowsDesktop,
}

const validKinds = "valid values: node, kube, app, db, desktop " +
	"(aliases: nodes, k8s, kubernetes, kube_cluster, database, application, windows, windows_desktop, win)"

func lookupKind(s string) (rbac.ResourceKind, bool) {
	k, ok := kindAliases[strings.ToLower(strings.TrimSpace(s))]
	return k, ok
}

// normalizeKind maps aliases to the canonical kind and passes other values through.
func normalizeKind(s string) rbac.ResourceKind {
	if k, ok := lookupKind(s); ok {
		return k
	}
	return rbac.ResourceKind(s)
}

func findResourcesByName(snap *snapshot.Snapshot, name string) []snapshot.Resource {
	return snap.LookupResources("", name)
}

func findResourcesByKindName(snap *snapshot.Snapshot, kind rbac.ResourceKind, name string) []snapshot.Resource {
	return snap.LookupResources(string(kind), name)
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
	if g.Uncertain || g.Denied {
		parts = append(parts, "uncertain")
	}
	if len(parts) == 0 {
		return "allowed"
	}
	return strings.Join(parts, "; ")
}

func filterGrantsByLogin(grants []rbac.Grant, login string) []rbac.Grant {
	if login == "" {
		return grants
	}
	var out []rbac.Grant
	for _, g := range grants {
		for _, l := range g.Logins {
			if l == login || strings.EqualFold(l, login) {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

func filterGrantsByKind(grants []rbac.Grant, kind rbac.ResourceKind) []rbac.Grant {
	if kind == "" {
		return grants
	}
	var out []rbac.Grant
	for _, g := range grants {
		if g.ResourceKind == kind {
			out = append(out, g)
		}
	}
	return out
}

type findingJSON struct {
	ID              string            `json:"id"`
	Severity        string            `json:"severity"`
	Title           string            `json:"title"`
	Description     string            `json:"description"`
	User            string            `json:"user,omitempty"`
	Role            string            `json:"role,omitempty"`
	Resource        string            `json:"resource,omitempty"`
	ResourceKind    string            `json:"resource_kind,omitempty"`
	Evidence        map[string]string `json:"evidence,omitempty"`
	EvidenceSummary string            `json:"evidence_summary,omitempty"`
	Fix             string            `json:"fix,omitempty"`
	Tags            []string          `json:"tags,omitempty"`
	Count           int               `json:"count,omitempty"`
	Examples        []string          `json:"examples,omitempty"`
}

func findingsToJSON(findings []analyze.Finding) []findingJSON {
	out := make([]findingJSON, len(findings))
	for i, f := range findings {
		out[i] = findingJSON{
			ID:              f.ID,
			Severity:        string(f.Severity),
			Title:           f.Title,
			Description:     f.Description,
			User:            f.User,
			Role:            f.Role,
			Resource:        f.Resource,
			ResourceKind:    f.ResourceKind,
			Evidence:        f.Evidence,
			EvidenceSummary: f.EvidenceSummary,
			Fix:             f.Fix,
			Tags:            f.Tags,
			Count:           f.Count,
			Examples:        f.Examples,
		}
	}
	return out
}

type grantJSON struct {
	User         string `json:"user"`
	Role         string `json:"role"`
	ResourceKind string `json:"resource_kind"`
	ResourceName string `json:"resource_name"`
	Access       string `json:"access"`
	Via          string `json:"via,omitempty"`
	Denied       bool   `json:"denied,omitempty"`
	Uncertain    bool   `json:"uncertain,omitempty"`
	DenyReason   string `json:"deny_reason,omitempty"`
}

func grantsToJSON(grants []rbac.Grant) []grantJSON {
	out := make([]grantJSON, len(grants))
	for i, g := range grants {
		out[i] = grantJSON{
			User:         g.User,
			Role:         g.Role,
			ResourceKind: string(g.ResourceKind),
			ResourceName: g.ResourceName,
			Access:       grantAccessSummary(g),
			Via:          g.Via,
			Denied:       g.Denied,
			Uncertain:    g.Uncertain,
			DenyReason:   g.DenyReason,
		}
	}
	return out
}

func emitFindings(findings []analyze.Finding, title string) error {
	o := outputOpts()
	w := os.Stdout
	switch o.Format {
	case output.FormatJSON:
		return output.WriteJSON(w, map[string]any{"title": title, "findings": findingsToJSON(findings)})
	case output.FormatCSV:
		rows := make([][]string, len(findings))
		for i, f := range findings {
			rows[i] = output.FindingRow(f, false, false)
		}
		return output.WriteCSV(w, []string{"severity", "id", "title", "subject", "evidence", "fix"}, rows)
	case output.FormatMarkdown:
		rows := make([][]string, len(findings))
		for i, f := range findings {
			rows[i] = output.FindingRow(f, false, false)
		}
		_, _ = fmt.Fprintf(w, "### %s\n\n", title)
		return output.WriteMarkdownTable(w, []string{"Severity", "ID", "Title", "Subject", "Evidence", "Fix"}, rows)
	default:
		eff := output.EffectiveFindingsFormat(o.Format)
		if eff != output.FormatTable {
			return fmt.Errorf("unsupported format %q for findings", o.Format)
		}
		printGroupedFindings(o, title, findings)
		return nil
	}
}

func emitGrants(snap *snapshot.Snapshot, grants []rbac.Grant, title string) error {
	return emitGrantOutput(snap, grants, title, true, "", "", "role", false, "")
}

func emitWhatCan(snap *snapshot.Snapshot, grants []rbac.Grant, title string, full bool, kind, match, by, user string) error {
	return emitGrantOutput(snap, grants, title, full, kind, match, by, false, user)
}

func emitWhoCan(snap *snapshot.Snapshot, grants []rbac.Grant, title string, full bool, kind, match, by string) error {
	return emitGrantOutput(snap, grants, title, full, kind, match, by, true, "")
}

func emitGrantOutput(snap *snapshot.Snapshot, grants []rbac.Grant, title string, full bool, kind, match, by string, who bool, scopeUser string) error {
	o := outputOpts()
	w := os.Stdout
	warns := relevantGrantWarnings(snap, grants, scopeUser, who, kind)
	// json/csv stay complete and keep internal resource names.
	switch o.Format {
	case output.FormatJSON:
		payload := map[string]any{"title": title, "grants": grantsToJSON(grants)}
		if len(warns) > 0 {
			payload["warnings"] = warns
		}
		return output.WriteJSON(w, payload)
	case output.FormatCSV:
		rows := grantTableRows(grants)
		return output.WriteCSV(w, []string{"user", "role", "kind", "resource", "access"}, rows)
	}

	filtered := grants
	if snap != nil {
		k := rbac.ResourceKind("")
		if kind != "" {
			k = normalizeKind(kind)
		}
		filtered = output.FilterGrants(snap, grants, k, match)
	}

	switch o.Format {
	case output.FormatMarkdown:
		_, _ = fmt.Fprintf(w, "### %s\n\n", title)
		return output.WriteMarkdownTable(w, []string{"User", "Role", "Kind", "Resource", "Access"}, grantTableRows(filtered))
	}

	eff := output.EffectiveGrantFormat(o.Format)
	if full || o.Format == output.FormatTree {
		eff = output.FormatTree
	}
	display := func(kind, name string) string {
		if snap == nil {
			return name
		}
		return snap.DisplayNameFor(kind, name)
	}
	printGrantWarnings(w, warns)
	switch eff {
	case output.FormatTree:
		output.PrintGrantTreeDisplay(o, filtered, title, display, full)
		return nil
	case output.FormatTable:
		_, _ = fmt.Fprintf(w, "\n%s\n\n", title)
		output.PrintBorderedTable(o, []string{"User", "Role", "Kind", "Resource", "Access"}, grantTableRowsDisplay(snap, filtered))
		return nil
	case output.FormatCompact:
		q := output.GrantQuery{Match: match, By: by, WhoCan: who, Snap: snap}
		if kind != "" {
			q.Kind = normalizeKind(kind)
		}
		if who {
			output.PrintWhoCanCompact(o, q, filtered, title)
		} else {
			output.PrintWhatCanCompact(o, q, "", filtered, title)
		}
		return nil
	default:
		return fmt.Errorf("unsupported format %q for grants", o.Format)
	}
}

func printGrantWarnings(w io.Writer, warns []string) {
	if len(warns) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w, "Warnings")
	for _, msg := range warns {
		_, _ = fmt.Fprintf(w, "  · %s\n", msg)
	}
	_, _ = fmt.Fprintln(w)
}

// relevantGrantWarnings returns expression warnings tied to roles in grants
// (who-can) or to scopeUser's assigned roles (what-can).
func relevantGrantWarnings(snap *snapshot.Snapshot, grants []rbac.Grant, scopeUser string, who bool, kindHint string) []string {
	if snap == nil || len(snap.Warnings) == 0 {
		return nil
	}
	roles := map[string]struct{}{}
	if !who && scopeUser != "" {
		addPrincipalRoles(snap, scopeUser, roles)
	} else {
		for _, g := range grants {
			roles[g.Role] = struct{}{}
		}
	}
	kindNeedle := ""
	if kindHint != "" {
		kindNeedle = string(normalizeKind(kindHint)) + "_labels_expression"
	}
	var out []string
	for _, w := range snap.Warnings {
		if len(roles) > 0 {
			hit := false
			for r := range roles {
				if strings.Contains(w, `role "`+r+`"`) {
					hit = true
					break
				}
			}
			if !hit {
				// who-can with zero grants (unevaluable allow): keep warnings for
				// the queried resource kind when the role is assigned to someone.
				if !who || kindNeedle == "" || !strings.Contains(w, kindNeedle) {
					continue
				}
				if !warningRoleAssigned(snap, w) {
					continue
				}
			}
		} else if who && kindNeedle != "" {
			if !strings.Contains(w, kindNeedle) || !warningRoleAssigned(snap, w) {
				continue
			}
		} else {
			continue
		}
		out = append(out, w)
	}
	return out
}

func addPrincipalRoles(snap *snapshot.Snapshot, name string, roles map[string]struct{}) {
	if snap == nil || name == "" {
		return
	}
	for _, u := range snap.Users {
		if u.Name == name {
			for _, r := range u.Roles {
				roles[r] = struct{}{}
			}
			break
		}
	}
	if b, ok := snap.LookupBot(name); ok {
		for _, r := range b.Roles {
			roles[r] = struct{}{}
		}
	}
}

func warningRoleAssigned(snap *snapshot.Snapshot, warning string) bool {
	const marker = `role "`
	i := strings.Index(warning, marker)
	if i < 0 {
		return false
	}
	rest := warning[i+len(marker):]
	j := strings.Index(rest, `"`)
	if j <= 0 {
		return false
	}
	role := rest[:j]
	for _, u := range snap.Users {
		for _, r := range u.Roles {
			if r == role {
				return true
			}
		}
	}
	for _, b := range snap.Bots {
		for _, r := range b.Roles {
			if r == role {
				return true
			}
		}
	}
	return false
}

func grantTableRowsDisplay(snap *snapshot.Snapshot, grants []rbac.Grant) [][]string {
	rows := make([][]string, len(grants))
	for i, g := range grants {
		name := g.ResourceName
		if snap != nil {
			name = snap.DisplayNameFor(string(g.ResourceKind), g.ResourceName)
		}
		rows[i] = []string{g.User, g.Role, string(g.ResourceKind), name, grantAccessSummary(g)}
	}
	return rows
}

func grantTableRows(grants []rbac.Grant) [][]string {
	rows := make([][]string, len(grants))
	for i, g := range grants {
		rows[i] = []string{
			g.User,
			g.Role,
			string(g.ResourceKind),
			g.ResourceName,
			grantAccessSummary(g),
		}
	}
	return rows
}
