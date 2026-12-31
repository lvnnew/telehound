package rbac

// ResourceKind identifies a Teleport resource type for access evaluation.
type ResourceKind string

const (
	ResourceNode           ResourceKind = "node"
	ResourceKubeCluster    ResourceKind = "kube_cluster"
	ResourceDB             ResourceKind = "db"
	ResourceApp            ResourceKind = "app"
	ResourceWindowsDesktop ResourceKind = "windows_desktop"
)

// Grant describes how a user may access a resource via a role.
type Grant struct {
	User             string
	ResourceKind     ResourceKind
	ResourceName     string
	ResourceLabels   map[string]string
	Role             string
	Logins           []string
	KubernetesGroups []string
	KubernetesUsers  []string
	DatabaseUsers    []string
	DatabaseNames    []string
	Via              string
	Denied           bool
	DenyReason       string
	Locked           bool
	LockNames        []string
	// Uncertain is set when an unevaluable deny expression blocked a would-be
	// allow (access is shown but not counted as confirmed Effective access).
	Uncertain bool
}

// AccessResult is the outcome of CanAccess for one user and resource.
type AccessResult struct {
	Allowed   bool
	Uncertain bool
	Grants    []Grant
	DeniedBy  []string
	Locked    bool
	LockNames []string
}
