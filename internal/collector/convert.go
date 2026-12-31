package collector

import (
	"strings"
	"time"

	machineidv1 "github.com/gravitational/teleport/api/gen/proto/go/teleport/machineid/v1"
	"github.com/gravitational/teleport/api/types"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// sshPortForwardingEnabled reports whether SSH port forwarding is allowed.
// Nil means the role did not set the option (Teleport defaults to allowed).
func sshPortForwardingEnabled(opts types.RoleOptions) *bool {
	pf := opts.SSHPortForwarding
	if pf == nil {
		return nil
	}
	localOn := pf.Local == nil || pf.Local.Enabled == nil || pf.Local.Enabled.Value
	remoteOn := pf.Remote == nil || pf.Remote.Enabled == nil || pf.Remote.Enabled.Value
	v := localOn || remoteOn
	return &v
}

func labelsToSnapshot(labels types.Labels) map[string][]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string][]string, len(labels))
	for k, v := range labels {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func stringifyLabels(labels map[string]string) map[string]string {
	if len(labels) == 0 {
		return nil
	}
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		out[k] = v
	}
	return out
}

func convertRole(r types.Role) snapshot.Role {
	allow := convertRoleConditions(r, types.Allow)
	deny := convertRoleConditions(r, types.Deny)
	opts := r.GetOptions()

	portFwd := sshPortForwardingEnabled(opts)

	return snapshot.Role{
		Name:    r.GetName(),
		Version: r.GetVersion(),
		Labels:  stringifyLabels(r.GetStaticLabels()),
		Allow:   allow,
		Deny:    deny,
		Options: snapshot.RoleOptions{
			MaxSessionTTL:  time.Duration(opts.MaxSessionTTL).String(),
			PortForwarding: portFwd,
			ForwardAgent:   bool(opts.ForwardAgent),
		},
	}
}

func convertRoleConditions(r types.Role, rct types.RoleConditionType) snapshot.RoleConditions {
	rc := r.GetRoleConditions(rct)
	imp := r.GetImpersonateConditions(rct)
	req := r.GetAccessRequestConditions(rct)
	rev := r.GetAccessReviewConditions(rct)

	var impersonate *snapshot.ImpersonateConditions
	if len(imp.Users) > 0 || len(imp.Roles) > 0 || imp.Where != "" {
		impersonate = &snapshot.ImpersonateConditions{
			Users: append([]string(nil), imp.Users...),
			Roles: append([]string(nil), imp.Roles...),
		}
	}

	rules := make([]snapshot.Rule, 0, len(rc.Rules))
	for _, rule := range rc.Rules {
		rules = append(rules, snapshot.Rule{
			Resources: append([]string(nil), rule.Resources...),
			Verbs:     append([]string(nil), rule.Verbs...),
			Where:     rule.Where,
		})
	}

	claims := make([]snapshot.ClaimMapping, 0, len(req.ClaimsToRoles))
	for _, c := range req.ClaimsToRoles {
		claims = append(claims, snapshot.ClaimMapping{
			Claim: c.Claim,
			Value: c.Value,
			Roles: append([]string(nil), c.Roles...),
		})
	}

	return snapshot.RoleConditions{
		Logins:                         append([]string(nil), rc.Logins...),
		NodeLabels:                     labelsToSnapshot(r.GetNodeLabels(rct)),
		KubernetesLabels:               labelsToSnapshot(r.GetKubernetesLabels(rct)),
		DatabaseLabels:                 labelsToSnapshot(r.GetDatabaseLabels(rct)),
		AppLabels:                      labelsToSnapshot(r.GetAppLabels(rct)),
		WindowsDesktopLabels:           labelsToSnapshot(r.GetWindowsDesktopLabels(rct)),
		ClusterLabels:                  labelsToSnapshot(r.GetClusterLabels(rct)),
		NodeLabelsExpression:           labelExpression(r, rct, types.KindNode),
		KubernetesLabelsExpression:     labelExpression(r, rct, types.KindKubernetesCluster),
		DatabaseLabelsExpression:       labelExpression(r, rct, types.KindDatabase),
		AppLabelsExpression:            labelExpression(r, rct, types.KindApp),
		WindowsDesktopLabelsExpression: labelExpression(r, rct, types.KindWindowsDesktop),
		ClusterLabelsExpression:        labelExpression(r, rct, types.KindRemoteCluster),
		KubernetesGroups:               append([]string(nil), r.GetKubeGroups(rct)...),
		KubernetesUsers:                append([]string(nil), r.GetKubeUsers(rct)...),
		DatabaseUsers:                  append([]string(nil), r.GetDatabaseUsers(rct)...),
		DatabaseNames:                  append([]string(nil), r.GetDatabaseNames(rct)...),
		WindowsDesktopLogins:           append([]string(nil), rc.WindowsDesktopLogins...),
		Rules:                          rules,
		Request: snapshot.RequestConditions{
			Roles:         append([]string(nil), req.Roles...),
			ClaimsToRoles: claims,
		},
		ReviewRequests: snapshot.ReviewConditions{
			Roles: append([]string(nil), rev.Roles...),
			Where: rev.Where,
		},
		Impersonate: impersonate,
	}
}

func labelExpression(r types.Role, rct types.RoleConditionType, kind string) string {
	lm, err := r.GetLabelMatchers(rct, kind)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(lm.Expression)
}

func convertUser(u types.User) snapshot.User {
	var expires *time.Time
	if exp, err := types.GetExpiry(u); err == nil && !exp.IsZero() {
		t := exp.UTC()
		expires = &t
	}
	created := u.GetCreatedBy()
	var createdAt *time.Time
	if !created.Time.IsZero() {
		t := created.Time.UTC()
		createdAt = &t
	}
	return snapshot.User{
		Name:      u.GetName(),
		Roles:     append([]string(nil), u.GetRoles()...),
		Traits:    copyTraitMap(u.GetTraits()),
		Bot:       u.IsBot(),
		Expires:   expires,
		CreatedBy: created.User.Name,
		CreatedAt: createdAt,
	}
}

func copyTraitMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func convertNode(s types.Server) snapshot.Resource {
	return snapshot.Resource{
		Kind:     "node",
		Name:     s.GetName(),
		Labels:   stringifyLabels(s.GetAllLabels()),
		Hostname: s.GetHostname(),
	}
}

func convertKubeCluster(name string, labels map[string]string) snapshot.Resource {
	return snapshot.Resource{
		Kind:   "kube_cluster",
		Name:   name,
		Labels: stringifyLabels(labels),
	}
}

func convertDatabase(db types.Database) snapshot.Resource {
	return snapshot.Resource{
		Kind:        "db",
		Name:        db.GetName(),
		Labels:      stringifyLabels(db.GetAllLabels()),
		Description: db.GetDescription(),
		Protocol:    db.GetProtocol(),
		URI:         db.GetURI(),
	}
}

func convertApp(app types.Application) snapshot.Resource {
	return snapshot.Resource{
		Kind:        "app",
		Name:        app.GetName(),
		Labels:      stringifyLabels(app.GetAllLabels()),
		Description: app.GetDescription(),
		URI:         app.GetURI(),
	}
}

func convertWindowsDesktop(d types.WindowsDesktop) snapshot.Resource {
	return snapshot.Resource{
		Kind:     "windows_desktop",
		Name:     d.GetName(),
		Labels:   stringifyLabels(d.GetAllLabels()),
		Hostname: d.GetAddr(),
	}
}

func convertGitHubConnector(c types.GithubConnector) snapshot.GitHubConnector {
	mappings := c.GetTeamsToRoles()
	out := make([]snapshot.TeamMapping, 0, len(mappings))
	for _, m := range mappings {
		out = append(out, snapshot.TeamMapping{
			Organization: m.Organization,
			Team:         m.Team,
			Roles:        append([]string(nil), m.Roles...),
		})
	}
	return snapshot.GitHubConnector{
		Name:         c.GetName(),
		TeamsToRoles: out,
	}
}

// convertBot maps a Machine ID Bot into the snapshot.
// BotStatus only exposes user_name and role_name — there is no lifecycle
// status on the live API — so Status is left empty. Expires is taken from
// resource metadata when the cluster sets it. stale-bot therefore cannot
// detect inactive/disabled bots from a live scan; it can still flag expiry
// when metadata.expires is present.
func convertBot(b *machineidv1.Bot) snapshot.Bot {
	if b == nil {
		return snapshot.Bot{}
	}
	bot := snapshot.Bot{
		Name:     b.GetMetadata().GetName(),
		Roles:    append([]string(nil), b.GetSpec().GetRoles()...),
		UserName: b.GetStatus().GetUserName(),
	}
	if exp := b.GetMetadata().GetExpires(); exp != nil {
		t := exp.AsTime().UTC()
		if !t.IsZero() {
			bot.Expires = &t
		}
	}
	return bot
}

func convertToken(t types.ProvisionToken) snapshot.Token {
	var expiry *time.Time
	if exp := t.Expiry(); !exp.IsZero() {
		u := exp.UTC()
		expiry = &u
	}
	roles := t.GetRoles().StringSlice()
	return snapshot.Token{
		Name:       t.GetName(),
		Roles:      roles,
		Expiry:     expiry,
		JoinMethod: string(t.GetJoinMethod()),
		BotName:    t.GetBotName(),
	}
}

func convertLock(l types.Lock) snapshot.Lock {
	if l == nil {
		return snapshot.Lock{}
	}
	t := l.Target()
	out := snapshot.Lock{
		Name:    l.GetName(),
		Message: l.Message(),
		Targets: snapshot.LockTarget{
			User:           t.User,
			Role:           t.Role,
			Login:          t.Login,
			Node:           t.Node,
			MFADevice:      t.MFADevice,
			WindowsDesktop: t.WindowsDesktop,
			AccessRequest:  t.AccessRequest,
			Device:         t.Device,
			ServerID:       t.ServerID,
		},
	}
	if exp := l.LockExpiry(); exp != nil && !exp.IsZero() {
		u := exp.UTC()
		out.Expires = &u
	}
	return out
}
