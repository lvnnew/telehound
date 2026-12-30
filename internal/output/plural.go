package output

import (
	"fmt"

	"github.com/lvnnew/telehound/internal/rbac"
)

// Plural formats n with the matching noun form: "1 user", "2 users".
func Plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func kindCount(kind rbac.ResourceKind, n int) string {
	switch kind {
	case rbac.ResourceNode:
		return Plural(n, "node", "nodes")
	case rbac.ResourceKubeCluster:
		return Plural(n, "kube cluster", "kube clusters")
	case rbac.ResourceDB:
		return Plural(n, "database", "databases")
	case rbac.ResourceApp:
		return Plural(n, "app", "apps")
	case rbac.ResourceWindowsDesktop:
		return Plural(n, "desktop", "desktops")
	default:
		return Plural(n, string(kind), string(kind)+"s")
	}
}
