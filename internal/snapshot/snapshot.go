package snapshot

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

const SchemaVersion = "1"

type Snapshot struct {
	Version          string            `json:"version"`
	Meta             Meta              `json:"meta"`
	Users            []User            `json:"users"`
	Roles            []Role            `json:"roles"`
	Nodes            []Resource        `json:"nodes"`
	KubeClusters     []Resource        `json:"kube_clusters"`
	Databases        []Resource        `json:"databases,omitempty"`
	Apps             []Resource        `json:"apps,omitempty"`
	WindowsDesktops  []Resource        `json:"windows_desktops,omitempty"`
	Bots             []Bot             `json:"bots,omitempty"`
	Tokens           []Token           `json:"tokens,omitempty"`
	GitHubConnectors []GitHubConnector `json:"github_connectors,omitempty"`
	Activity         *Activity         `json:"activity,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
}

type Meta struct {
	ClusterName       string    `json:"cluster_name"`
	ProxyAddr         string    `json:"proxy_addr,omitempty"`
	TeleportVersion   string    `json:"teleport_version,omitempty"`
	CapturedAt        time.Time `json:"captured_at"`
	ToolVersion       string    `json:"tool_version,omitempty"`
	CollectorIdentity string    `json:"collector_identity,omitempty"` // Teleport user that ran scan
}

type User struct {
	Name      string              `json:"name"`
	Roles     []string            `json:"roles"`
	Traits    map[string][]string `json:"traits,omitempty"`
	Bot       bool                `json:"bot,omitempty"`
	Expires   *time.Time          `json:"expires,omitempty"`
	CreatedBy string              `json:"created_by,omitempty"`
	CreatedAt *time.Time          `json:"created_at,omitempty"`
}

type Role struct {
	Name    string            `json:"name"`
	Version string            `json:"version,omitempty"`
	Labels  map[string]string `json:"labels,omitempty"`
	Allow   RoleConditions    `json:"allow"`
	Deny    RoleConditions    `json:"deny"`
	Options RoleOptions       `json:"options,omitempty"`
}

type RoleConditions struct {
	Logins               []string               `json:"logins,omitempty"`
	NodeLabels           map[string][]string    `json:"node_labels,omitempty"`
	KubernetesLabels     map[string][]string    `json:"kubernetes_labels,omitempty"`
	DatabaseLabels       map[string][]string    `json:"db_labels,omitempty"`
	AppLabels            map[string][]string    `json:"app_labels,omitempty"`
	WindowsDesktopLabels map[string][]string    `json:"windows_desktop_labels,omitempty"`
	ClusterLabels        map[string][]string    `json:"cluster_labels,omitempty"`
	KubernetesGroups     []string               `json:"kubernetes_groups,omitempty"`
	KubernetesUsers      []string               `json:"kubernetes_users,omitempty"`
	DatabaseUsers        []string               `json:"db_users,omitempty"`
	DatabaseNames        []string               `json:"db_names,omitempty"`
	WindowsDesktopLogins []string               `json:"windows_desktop_logins,omitempty"`
	Rules                []Rule                 `json:"rules,omitempty"`
	Request              RequestConditions      `json:"request,omitempty"`
	ReviewRequests       ReviewConditions       `json:"review_requests,omitempty"`
	Impersonate          *ImpersonateConditions `json:"impersonate,omitempty"`
}

type Rule struct {
	Resources []string `json:"resources,omitempty"`
	Verbs     []string `json:"verbs,omitempty"`
	Where     string   `json:"where,omitempty"`
}

type RequestConditions struct {
	Roles         []string       `json:"roles,omitempty"`
	ClaimsToRoles []ClaimMapping `json:"claims_to_roles,omitempty"`
}

type ReviewConditions struct {
	Roles []string `json:"roles,omitempty"`
	Where string   `json:"where,omitempty"`
}

type ImpersonateConditions struct {
	Users []string `json:"users,omitempty"`
	Roles []string `json:"roles,omitempty"`
}

type ClaimMapping struct {
	Claim string   `json:"claim"`
	Value string   `json:"value"`
	Roles []string `json:"roles"`
}

type RoleOptions struct {
	MaxSessionTTL  string   `json:"max_session_ttl,omitempty"`
	PortForwarding *bool    `json:"port_forwarding,omitempty"`
	ForwardAgent   bool     `json:"forward_agent,omitempty"`
	CertExtensions []string `json:"cert_extensions,omitempty"`
}

type Resource struct {
	Kind        string            `json:"kind"` // node|kube_cluster|db|app|windows_desktop
	Name        string            `json:"name"`
	Labels      map[string]string `json:"labels,omitempty"`
	Hostname    string            `json:"hostname,omitempty"`
	Description string            `json:"description,omitempty"`
	URI         string            `json:"uri,omitempty"`
	Protocol    string            `json:"protocol,omitempty"`
}

type Bot struct {
	Name     string     `json:"name"`
	Roles    []string   `json:"roles,omitempty"`
	UserName string     `json:"user_name,omitempty"`
	Status   string     `json:"status,omitempty"`
	Expires  *time.Time `json:"expires,omitempty"`
}

type Token struct {
	Name       string     `json:"name"`
	Roles      []string   `json:"roles,omitempty"`
	Expiry     *time.Time `json:"expiry,omitempty"`
	JoinMethod string     `json:"join_method,omitempty"`
	BotName    string     `json:"bot_name,omitempty"`
}

type GitHubConnector struct {
	Name         string        `json:"name"`
	TeamsToRoles []TeamMapping `json:"teams_to_roles,omitempty"`
}

type TeamMapping struct {
	Organization string   `json:"organization"`
	Team         string   `json:"team"`
	Roles        []string `json:"roles"`
}

// Validate checks that the snapshot schema version is supported.
func (s *Snapshot) Validate() error {
	if s == nil {
		return fmt.Errorf("snapshot is nil")
	}
	if s.Version != SchemaVersion {
		return fmt.Errorf("unsupported snapshot version %q, want %q", s.Version, SchemaVersion)
	}
	return nil
}

// Load reads a snapshot from a JSON file.
func Load(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	s.NormalizeBots()
	return &s, nil
}

// Save writes the snapshot to a JSON file.
func (s *Snapshot) Save(path string) error {
	if err := s.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
