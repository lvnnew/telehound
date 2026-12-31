package output

import (
	"fmt"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/lvnnew/telehound/internal/rbac"
)

var treeMutedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
var treeUserStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("86"))

type grantResKey struct {
	kind string
	name string
	id   string
}

type grantResNode struct {
	key    grantResKey
	access string
	via    string
}

type grantRoleNode struct {
	role      string
	resources []grantResNode
}

type grantUserNode struct {
	user  string
	roles []grantRoleNode
}

// PrintGrantTree renders grants grouped by user → role → resource.
func PrintGrantTree(o Options, grants []rbac.Grant, title string) {
	PrintGrantTreeDisplay(o, grants, title, nil, true)
}

// PrintGrantTreeDisplay is like PrintGrantTree but can rewrite resource names,
// e.g. node UUIDs to hostnames. When full is set, a rewritten name keeps the
// original one in parentheses.
func PrintGrantTreeDisplay(o Options, grants []rbac.Grant, title string, display func(kind, name string) string, full bool) {
	w := o.writer()
	color := o.ColorEnabled()
	if title != "" {
		_, _ = fmt.Fprintf(w, "\n%s\n\n", title)
	}
	if len(grants) == 0 {
		_, _ = fmt.Fprintln(w, "(no access grants)")
		return
	}

	// user -> role -> resource key -> merged grant lines
	userMap := make(map[string]map[string]map[grantResKey]*grantResNode)
	for _, g := range grants {
		if userMap[g.User] == nil {
			userMap[g.User] = make(map[string]map[grantResKey]*grantResNode)
		}
		if userMap[g.User][g.Role] == nil {
			userMap[g.User][g.Role] = make(map[grantResKey]*grantResNode)
		}
		name := g.ResourceName
		if display != nil {
			name = display(string(g.ResourceKind), g.ResourceName)
			if full && name != g.ResourceName {
				name += " (" + g.ResourceName + ")"
			}
		}
		k := grantResKey{kind: string(g.ResourceKind), name: name, id: g.ResourceName}
		acc := formatGrantAccess(g)
		via := strings.TrimSpace(g.Via)
		if existing, ok := userMap[g.User][g.Role][k]; ok {
			if via != "" && existing.via == "" {
				existing.via = via
			}
			if acc != "" && existing.access != acc {
				existing.access = existing.access + "; " + acc
			}
			continue
		}
		userMap[g.User][g.Role][k] = &grantResNode{key: k, access: acc, via: via}
	}

	users := make([]grantUserNode, 0, len(userMap))
	for u, roles := range userMap {
		un := grantUserNode{user: u}
		roleNames := make([]string, 0, len(roles))
		for rname := range roles {
			roleNames = append(roleNames, rname)
		}
		sort.Strings(roleNames)
		for _, rname := range roleNames {
			rn := grantRoleNode{role: rname}
			resMap := roles[rname]
			resKeys := make([]grantResKey, 0, len(resMap))
			for k := range resMap {
				resKeys = append(resKeys, k)
			}
			sort.Slice(resKeys, func(i, j int) bool {
				if resKeys[i].kind != resKeys[j].kind {
					return resKeys[i].kind < resKeys[j].kind
				}
				if resKeys[i].name != resKeys[j].name {
					return resKeys[i].name < resKeys[j].name
				}
				return resKeys[i].id < resKeys[j].id
			})
			for _, k := range resKeys {
				rn.resources = append(rn.resources, *resMap[k])
			}
			un.roles = append(un.roles, rn)
		}
		users = append(users, un)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].user < users[j].user })

	lines := treeLines(users, color)
	for _, ln := range lines {
		_, _ = fmt.Fprintln(w, ln)
	}
}

func treeLines(users []grantUserNode, color bool) []string {
	var out []string
	for ui, u := range users {
		userLabel := u.user
		if color {
			userLabel = treeUserStyle.Render(u.user)
		}
		out = append(out, userLabel)
		for ri, rn := range u.roles {
			isLastRole := ri == len(u.roles)-1
			rolePrefix := "├── "
			if isLastRole {
				rolePrefix = "└── "
			}
			userContinuation := "│   "
			if isLastRole {
				userContinuation = "    "
			}
			roleLabel := "role:" + rn.role
			out = append(out, rolePrefix+roleLabel)

			for resi, res := range rn.resources {
				isLastRes := resi == len(rn.resources)-1
				resBranch := "├── "
				resCont := "│   "
				if isLastRes {
					resBranch = "└── "
					resCont = "    "
				}
				resPath := res.key.kind + "/" + res.key.name
				out = append(out, userContinuation+resBranch+resPath)

				accPrefix := userContinuation + resCont + "└── "
				accLine := res.access
				if accLine == "" {
					accLine = "allowed"
				}
				if color {
					accLine = treeMutedStyle.Render(accLine)
				}
				out = append(out, accPrefix+accLine)
				if res.via != "" {
					viaPrefix := userContinuation + resCont + "    "
					viaLine := "via: " + res.via
					if color {
						viaLine = treeMutedStyle.Render(viaLine)
					}
					out = append(out, viaPrefix+viaLine)
				}
			}
		}
		if ui < len(users)-1 {
			out = append(out, "")
		}
	}
	return out
}

func formatGrantAccess(g rbac.Grant) string {
	var parts []string
	if g.Locked {
		parts = append(parts, "LOCKED:"+strings.Join(g.LockNames, ","))
	}
	if len(g.Logins) > 0 {
		parts = append(parts, "logins: "+strings.Join(g.Logins, ", "))
	}
	if len(g.KubernetesGroups) > 0 {
		parts = append(parts, "k8s_groups: "+strings.Join(g.KubernetesGroups, ", "))
	}
	if len(g.KubernetesUsers) > 0 {
		parts = append(parts, "k8s_users: "+strings.Join(g.KubernetesUsers, ", "))
	}
	if len(g.DatabaseUsers) > 0 {
		parts = append(parts, "db_users: "+strings.Join(g.DatabaseUsers, ", "))
	}
	if len(g.DatabaseNames) > 0 {
		parts = append(parts, "db_names: "+strings.Join(g.DatabaseNames, ", "))
	}
	return strings.Join(parts, "; ")
}
