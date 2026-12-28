// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package models defines the data models and DTOs for the Bor server.
package models

import (
	"time"

	"dev.vute.tech/Bor/platform/httpapi"
	"dev.vute.tech/Bor/platform/identity"
	"dev.vute.tech/Bor/platform/store"
)

// Policy state constants (artifact lifecycle)
const (
	PolicyStateDraft    = "draft"
	PolicyStateReleased = "released"
	PolicyStateArchived = "archived"
)

// Binding state constants (enforcement lifecycle)
const (
	BindingStateEnabled  = "enabled"
	BindingStateDisabled = "disabled"
)

// Policy represents a desktop policy
type Policy struct {
	ID          string `json:"id" db:"id"`
	Name        string `json:"name" db:"name"`
	Description string `json:"description" db:"description"`
	Type        string `json:"type" db:"type"`
	Content     string `json:"content" db:"content"` // JSON string
	Version     int    `json:"version" db:"version"`
	State       string `json:"state" db:"state"`
	// Priority is the maximum binding priority across all enabled bindings for
	// this policy. Only populated when fetched via node-group queries
	// (ListPoliciesByGroupIDs). Zero for all other fetches.
	Priority int `json:"priority" db:"priority"`
	// Central says that Priority is the one of a central binding. Populated
	// together with Priority only.
	Central bool `json:"-" db:"-"`
	// ManagedBy names who keeps the policy up to date when it comes from
	// another server; it cannot be changed here then.
	ManagedBy string `json:"managed_by,omitempty" db:"managed_by"`
	// BindingsCount / EnabledBindingsCount are the number of bindings (total /
	// enabled) referencing this policy. Only populated by ListAllPolicies
	// (admin UI listing). Zero for all other fetches.
	BindingsCount        int        `json:"bindings_count" db:"-"`
	EnabledBindingsCount int        `json:"enabled_bindings_count" db:"-"`
	DeprecatedAt         *time.Time `json:"deprecated_at,omitempty" db:"deprecated_at"`
	DeprecationMessage   *string    `json:"deprecation_message,omitempty" db:"deprecation_message"`
	ReplacementPolicyID  *string    `json:"replacement_policy_id,omitempty" db:"replacement_policy_id"`
	CreatedBy            string     `json:"created_by" db:"created_by"`
	// CreatedByUserID owns an unbound draft for delegated (node-group-scoped)
	// administrators. Nil for policies whose creator no longer exists.
	CreatedByUserID *string   `json:"created_by_user_id,omitempty" db:"created_by_user_id"`
	CreatedAt       time.Time `json:"created_at" db:"created_at"`
	UpdatedAt       time.Time `json:"updated_at" db:"updated_at"`
	// RevisionUpdatedAt is set while the policy has a pending revision.
	// Populated by ListAllPolicies and GetPolicy only.
	RevisionUpdatedAt *time.Time `json:"revision_updated_at,omitempty" db:"-"`
}

// PolicyRevision is the pending, unpublished edit of a released policy.
// Nodes keep the released content until the revision is published.
type PolicyRevision struct {
	PolicyID    string    `json:"policy_id"`
	Description string    `json:"description"`
	Content     string    `json:"content"`
	BaseVersion int       `json:"base_version"`
	CreatedBy   string    `json:"created_by"`
	UpdatedBy   string    `json:"updated_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// NeedsSecondPerson says that the caller cannot publish this revision:
	// the server asks for a second person and the caller saved it last.
	// Set by the API for each caller, not stored.
	NeedsSecondPerson bool `json:"needs_second_person"`
}

// SavePolicyRevisionRequest carries the edited fields of a revision. A
// missing field keeps its value.
type SavePolicyRevisionRequest struct {
	Description *string `json:"description,omitempty"`
	Content     *string `json:"content,omitempty"`
}

// CreatePolicyRequest represents a request to create a policy
type CreatePolicyRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Type        string `json:"type"`
	Content     string `json:"content"`
	// CreatedByUserID is set server-side from the authenticated caller and is
	// never read from the request body.
	CreatedByUserID string `json:"-"`
}

// UpdatePolicyRequest represents a request to update a policy (only allowed in DRAFT state)
type UpdatePolicyRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Type        *string `json:"type,omitempty"`
	Content     *string `json:"content,omitempty"`
}

// SetPolicyStateRequest represents a request to change policy state
type SetPolicyStateRequest struct {
	State string `json:"state"`
}

// DeprecatePolicyRequest represents a request to mark a policy as deprecated
type DeprecatePolicyRequest struct {
	Message             *string `json:"message,omitempty"`
	ReplacementPolicyID *string `json:"replacement_policy_id,omitempty"`
}

// Node status constants
const (
	NodeStatusOnline   = "online"
	NodeStatusDegraded = "degraded"
	NodeStatusOffline  = "offline"
	NodeStatusUnknown  = "unknown"
)

// Client represents a desktop client/agent (legacy, kept for migration compatibility)
type Client struct {
	ID           string     `json:"id" db:"id"`
	Hostname     string     `json:"hostname" db:"hostname"`
	MACAddress   *string    `json:"mac_address,omitempty" db:"mac_address"`
	IPAddress    *string    `json:"ip_address,omitempty" db:"ip_address"`
	OSVersion    *string    `json:"os_version,omitempty" db:"os_version"`
	AgentVersion *string    `json:"agent_version,omitempty" db:"agent_version"`
	LastSeen     *time.Time `json:"last_seen,omitempty" db:"last_seen"`
	CreatedAt    time.Time  `json:"created_at" db:"created_at"`
}

// Node represents a managed desktop node/agent
type Node struct {
	ID         string  `json:"id" db:"id"`
	Name       string  `json:"name" db:"name"`
	FQDN       *string `json:"fqdn,omitempty" db:"fqdn"`
	MachineID  *string `json:"machine_id,omitempty" db:"machine_id"`
	IPAddress  *string `json:"ip_address,omitempty" db:"ip_address"`
	OSName     *string `json:"os_name,omitempty" db:"os_name"`
	OSVersion  *string `json:"os_version,omitempty" db:"os_version"`
	DesktopEnv *string `json:"desktop_env,omitempty" db:"desktop_env"`
	// LSM is the active mandatory access control system ("selinux",
	// "apparmor", "none") and LSMMode its state ("enforcing", "permissive",
	// "disabled" / "enabled", "disabled"), both from the heartbeat.
	LSM            *string    `json:"lsm,omitempty" db:"lsm"`
	LSMMode        *string    `json:"lsm_mode,omitempty" db:"lsm_mode"`
	AgentVersion   *string    `json:"agent_version,omitempty" db:"agent_version"`
	StatusCached   string     `json:"status" db:"status_cached"`
	StatusReason   *string    `json:"status_reason,omitempty" db:"status_reason"`
	Groups         *string    `json:"groups,omitempty" db:"groups"`
	Notes          *string    `json:"notes,omitempty" db:"notes"`
	NodeGroupIDs   []string   `json:"node_group_ids"`
	NodeGroupNames []string   `json:"node_group_names"`
	LastSeen       *time.Time `json:"last_seen,omitempty" db:"last_seen"`
	CreatedAt      time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at" db:"updated_at"`
	CertSerial     *string    `json:"cert_serial,omitempty" db:"cert_serial"`
	CertNotAfter   *time.Time `json:"cert_not_after,omitempty" db:"cert_not_after"`
	// TLSVersion, TLSGroup and CertKeyAlgorithm describe the node's latest
	// policy port connection (see ConnectionCrypto); empty until the node
	// sends a heartbeat on a server that records them.
	TLSVersion       string `json:"tls_version,omitempty" db:"tls_version"`
	TLSGroup         string `json:"tls_group,omitempty" db:"tls_group"`
	CertKeyAlgorithm string `json:"cert_key_algorithm,omitempty" db:"cert_key_algorithm"`
	// CryptoReadiness classifies the three fields above, one of the
	// Readiness* constants.
	CryptoReadiness string `json:"crypto_readiness"`
	// Updates is the node's last Software updates report, attached to
	// list rows; nil when the node has not reported.
	Updates *NodeUpdatesSummary `json:"updates,omitempty"`
}

// NodeUpdatesSummary is what the nodes list shows of a node's Software
// updates state.
type NodeUpdatesSummary struct {
	Engine          string     `json:"engine"`
	EngineInstalled bool       `json:"engine_installed"`
	PendingTotal    int        `json:"pending_total"`
	PendingSecurity int        `json:"pending_security"`
	RebootRequired  bool       `json:"reboot_required"`
	RebootSince     *time.Time `json:"reboot_since,omitempty"`
	ReportedAt      time.Time  `json:"reported_at"`
}

// UpdatesFleetSummary counts the nodes of the caller's scope by their
// Software updates state, for the dashboard.
type UpdatesFleetSummary struct {
	Nodes           int `json:"nodes"`
	Reported        int `json:"reported"`
	SecurityPending int `json:"securityPending"`
	RebootPending   int `json:"rebootPending"`
	EngineMissing   int `json:"engineMissing"`
}

// UpdateNodeRequest represents a request to update a node
type UpdateNodeRequest struct {
	Name   *string `json:"name,omitempty"`
	Groups *string `json:"groups,omitempty"`
	Notes  *string `json:"notes,omitempty"`
}

// ComplianceReport represents a policy compliance report from a client
type ComplianceReport struct {
	ID         string    `json:"id" db:"id"`
	ClientID   string    `json:"client_id" db:"client_id"`
	PolicyID   string    `json:"policy_id" db:"policy_id"`
	Compliant  bool      `json:"compliant" db:"compliant"`
	Message    *string   `json:"message,omitempty" db:"message"`
	ReportedAt time.Time `json:"reported_at" db:"reported_at"`
}

// User is the type of the same name of the shared platform.
type User = store.User

// Legacy role constants (kept for backward compatibility during migration)
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// Role-binding scope types. A global binding grants its role's permissions
// everywhere. A node_group binding (scope_id = node group ID) grants only the
// node-group-scopable permissions, and only for objects belonging to that
// group; see the authz package for which resources are scopable.
const (
	ScopeGlobal    = store.ScopeGlobal
	ScopeNodeGroup = "node_group"
)

// Role is the type of the same name of the shared platform.
type Role = store.Role

// Permission is the type of the same name of the shared platform.
type Permission = store.Permission

// UserRoleBinding is the type of the same name of the shared platform.
type UserRoleBinding = store.UserRoleBinding

// EffectiveBinding is the type of the same name of the shared platform.
type EffectiveBinding = store.EffectiveBinding

// Default role name constants
const (
	RoleSuperAdmin       = identity.RoleSuperAdmin
	RoleOrgAdmin         = "Org Admin"
	RolePolicyEditor     = "Policy Editor"
	RolePolicyReviewer   = "Policy Reviewer"
	RoleComplianceViewer = "Compliance Viewer"
	RoleAuditor          = "Auditor"
)

// builtInRoles is the set of seeded, system-managed roles. Their definitions
// (permissions) and existence are protected from modification via the API so a
// delegated role administrator cannot escalate by rewriting or deleting them.
var builtInRoles = map[string]struct{}{
	RoleSuperAdmin:       {},
	RoleOrgAdmin:         {},
	RolePolicyEditor:     {},
	RolePolicyReviewer:   {},
	RoleComplianceViewer: {},
	RoleAuditor:          {},
}

// IsBuiltInRole reports whether the given role name is a seeded system role
// whose permissions and existence must not be altered through the API.
func IsBuiltInRole(name string) bool {
	_, ok := builtInRoles[name]
	return ok
}

// UserSource constants
const (
	SourceLocal = store.SourceLocal
	SourceLDAP  = store.SourceLDAP
	// SourceFederated accounts sign in only through an external identity
	// provider (a server extension); they have no usable password.
	SourceFederated = store.SourceFederated
)

// LoginRequest is the type of the same name of the shared platform.
type LoginRequest = identity.LoginRequest

// LoginResponse is the type of the same name of the shared platform.
type LoginResponse = identity.LoginResponse

// MeResponse is the type of the same name of the shared platform.
type MeResponse = httpapi.MeResponse

// PermissionScope describes where a user holds one permission.
type PermissionScope struct {
	Global       bool     `json:"global"`
	NodeGroupIDs []string `json:"node_group_ids"`
}

// CreateUserRequest is the type of the same name of the shared platform.
type CreateUserRequest = identity.CreateUserRequest

// UpdateUserRequest is the type of the same name of the shared platform.
type UpdateUserRequest = store.UpdateUserRequest

// ChangePasswordRequest is the type of the same name of the shared platform.
type ChangePasswordRequest = httpapi.ChangePasswordRequest

// AdminSetPasswordRequest is the type of the same name of the shared platform.
type AdminSetPasswordRequest = httpapi.AdminSetPasswordRequest

// CreateRoleRequest is the type of the same name of the shared platform.
type CreateRoleRequest = httpapi.CreateRoleRequest

// UpdateRoleRequest is the type of the same name of the shared platform.
type UpdateRoleRequest = store.UpdateRoleRequest

// SetRolePermissionsRequest is the type of the same name of the shared platform.
type SetRolePermissionsRequest = httpapi.SetRolePermissionsRequest

// UserGroup is the type of the same name of the shared platform.
type UserGroup = store.UserGroup

// CreateUserGroupRequest is the type of the same name of the shared platform.
type CreateUserGroupRequest = identity.CreateUserGroupRequest

// UpdateUserGroupRequest is the type of the same name of the shared platform.
type UpdateUserGroupRequest = store.UpdateUserGroupRequest

// UserGroupMember is the type of the same name of the shared platform.
type UserGroupMember = store.UserGroupMember

// AddGroupMemberRequest is the type of the same name of the shared platform.
type AddGroupMemberRequest = httpapi.AddGroupMemberRequest

// UserGroupRoleBinding is the type of the same name of the shared platform.
type UserGroupRoleBinding = store.UserGroupRoleBinding

// CreateGroupRoleBindingRequest is the type of the same name of the shared platform.
type CreateGroupRoleBindingRequest = httpapi.CreateGroupRoleBindingRequest

// NodeGroup represents a logical grouping of nodes (infrastructure domain)
type NodeGroup struct {
	ID          string    `json:"id" db:"id"`
	Name        string    `json:"name" db:"name"`
	Description string    `json:"description" db:"description"`
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" db:"updated_at"`
	// ManagedBy is set when the group comes from another server; its name
	// and description cannot be changed here then.
	ManagedBy string `json:"managed_by,omitempty" db:"managed_by"`
}

// CreateNodeGroupRequest represents a request to create a node group
type CreateNodeGroupRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// UpdateNodeGroupRequest represents a request to update a node group
type UpdateNodeGroupRequest struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
}

// EnrollmentToken represents a short-lived, single-use enrollment token
type EnrollmentToken struct {
	Token       string    `json:"token"`
	NodeGroupID string    `json:"node_group_id"`
	ExpiresAt   time.Time `json:"expires_at"`
	Used        bool      `json:"used"`
}

// AgentNotificationSettings holds the notification configuration for agents
type AgentNotificationSettings struct {
	NotifyUsers              bool   `json:"notify_users"`
	NotifyCooldown           int    `json:"notify_cooldown"`
	NotifyMessage            string `json:"notify_message"`
	NotifyMessageFirefox     string `json:"notify_message_firefox"`
	NotifyMessageChrome      string `json:"notify_message_chrome"`
	NotifyMessageThunderbird string `json:"notify_message_thunderbird"`
	NotifyMessageEdge        string `json:"notify_message_edge"`
}

// AuditLog represents an audit log entry
type AuditLog struct {
	ID           string    `json:"id" db:"id"`
	UserID       *string   `json:"user_id,omitempty" db:"user_id"`
	Username     string    `json:"username" db:"username"`
	Action       string    `json:"action" db:"action"`
	ResourceType string    `json:"resource_type" db:"resource_type"`
	ResourceID   string    `json:"resource_id" db:"resource_id"`
	Details      string    `json:"details" db:"details"`
	IPAddress    string    `json:"ip_address" db:"ip_address"`
	CreatedAt    time.Time `json:"created_at" db:"created_at"`
}

// AuditLogListRequest represents query parameters for listing audit logs
type AuditLogListRequest struct {
	Page          int      `json:"page"`
	PerPage       int      `json:"per_page"`
	ResourceTypes []string `json:"resource_types,omitempty"`
	Actions       []string `json:"actions,omitempty"`
	Username      string   `json:"username,omitempty"`
	SortField     string   `json:"sort_field,omitempty"`
	SortOrder     string   `json:"sort_order,omitempty"` // "asc" | "desc"
}

// AuditLogListResponse represents a paginated list of audit logs
type AuditLogListResponse struct {
	Items      []*AuditLog `json:"items"`
	Total      int         `json:"total"`
	Page       int         `json:"page"`
	PerPage    int         `json:"per_page"`
	TotalPages int         `json:"total_pages"`
}

// NodeListRequest represents query parameters for listing nodes (paginated).
type NodeListRequest struct {
	Page         int    `json:"page"`
	PerPage      int    `json:"per_page"`
	Search       string `json:"search,omitempty"`
	Status       string `json:"status,omitempty"`
	OS           string `json:"os,omitempty"`            // matches os_name
	Desktop      string `json:"desktop,omitempty"`       // matches desktop_env
	AgentVersion string `json:"agent_version,omitempty"` // matches agent_version
	LSM          string `json:"lsm,omitempty"`           // matches lsm ("selinux", "apparmor", "none")
	Updates      string `json:"updates,omitempty"`       // "security" (pending), "reboot" (pending), "engine-missing", "not-reported"
	RemoteShell  string `json:"remote_shell,omitempty"`  // "disabled" (in the agent configuration), "enabled", "not-reported"
	Group        string `json:"group,omitempty"`         // node group id, or "none" for unassigned
	ExcludeGroup string `json:"exclude_group,omitempty"` // node group id whose members are left out
	SortField    string `json:"sort_field,omitempty"`
	SortOrder    string `json:"sort_order,omitempty"` // "asc" | "desc"
	// Scope restricts results to nodes in at least one of ScopeGroupIDs when
	// non-nil (a delegated administrator's view). Set server-side only.
	Scope *GroupScopeFilter `json:"-"`
}

// GroupScopeFilter limits a query to objects belonging to at least one of
// the given node groups. An empty GroupIDs list matches nothing.
type GroupScopeFilter struct {
	GroupIDs []string
}

// NodeFilterOptions holds the distinct values available for node filter
// dropdowns, so the UI can populate them without loading every node.
type NodeFilterOptions struct {
	OS            []string `json:"os"`
	Desktops      []string `json:"desktops"`
	AgentVersions []string `json:"agent_versions"`
	LSMs          []string `json:"lsms"`
}

// NodeListResponse represents a paginated list of nodes.
type NodeListResponse struct {
	Items      []*Node `json:"items"`
	Total      int     `json:"total"`
	Page       int     `json:"page"`
	PerPage    int     `json:"per_page"`
	TotalPages int     `json:"total_pages"`
}

// ClampPagination normalises page/per_page into safe bounds:
// page >= 1, per_page in [1, 100] with a default of 25.
func ClampPagination(page, perPage int) (clampedPage, clampedPerPage int) {
	if perPage <= 0 {
		perPage = 25
	}
	if perPage > 100 {
		perPage = 100
	}
	if page < 1 {
		page = 1
	}
	return page, perPage
}

// PolicyBinding represents a binding between a policy and a node group
type PolicyBinding struct {
	ID        string    `json:"id" db:"id"`
	PolicyID  string    `json:"policy_id" db:"policy_id"`
	GroupID   string    `json:"group_id" db:"group_id"`
	State     string    `json:"state" db:"state"`
	Priority  int       `json:"priority" db:"priority"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	UpdatedAt time.Time `json:"updated_at" db:"updated_at"`
	// ManagedBy is set when the binding comes from another server; it
	// cannot be changed here then.
	ManagedBy string `json:"managed_by,omitempty" db:"managed_by"`
	// Central says that the binding goes before every one that is not,
	// whatever their priorities.
	Central bool `json:"central,omitempty" db:"central"`
}

// PolicyBindingWithDetails includes related policy and group information
type PolicyBindingWithDetails struct {
	PolicyBinding
	PolicyName  string `json:"policy_name"`
	PolicyState string `json:"policy_state"`
	GroupName   string `json:"group_name"`
	NodeCount   int    `json:"node_count"`
}

// CreatePolicyBindingRequest represents a request to create a policy binding
type CreatePolicyBindingRequest struct {
	PolicyID string `json:"policy_id"`
	GroupID  string `json:"group_id"`
	Priority int    `json:"priority"`
}

// UpdatePolicyBindingRequest represents a request to update a policy binding
type UpdatePolicyBindingRequest struct {
	State    *string `json:"state,omitempty"`
	Priority *int    `json:"priority,omitempty"`
}

// BindingConflict is another policy that sets at least one key differently
// on nodes a binding reaches, at the same priority. Agents apply neither
// value for such a key.
type BindingConflict struct {
	PolicyID   string `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	GroupID    string `json:"group_id"`
	GroupName  string `json:"group_name"`
	Priority   int    `json:"priority"`
	// Keys lists the settings both policies set to different values. It is
	// empty when the settings of this policy type cannot be compared: the
	// two policies are then only known to be of the same type.
	Keys []string `json:"keys"`
	// AffectedNodes is the number of nodes that receive both policies.
	AffectedNodes int `json:"affected_nodes"`
	// InBundle marks a policy and binding that come from the import
	// bundle being previewed rather than from the server.
	InBundle bool `json:"in_bundle,omitempty"`
}

// RevokedCertificate tracks revoked agent certificate serials.
type RevokedCertificate struct {
	ID        string    `json:"id" db:"id"`
	NodeID    string    `json:"node_id" db:"node_id"`
	Serial    string    `json:"serial" db:"serial"`
	RevokedAt time.Time `json:"revoked_at" db:"revoked_at"`
	Reason    string    `json:"reason" db:"reason"`
}

// RevokeCertificateRequest is the REST request body for certificate revocation.
type RevokeCertificateRequest struct {
	Reason string `json:"reason,omitempty"`
}

// NodeHeartbeatInfo contains metadata reported by an agent during heartbeat.
type NodeHeartbeatInfo struct {
	FQDN         string
	IPAddress    string
	OSName       string
	OSVersion    string
	DesktopEnvs  []string
	AgentVersion string
	MachineID    string
	LSM          string
	LSMMode      string
	// Connection is the cryptography of the connection the heartbeat came
	// in on; nil when it is not known.
	Connection *ConnectionCrypto
}

// Second factors and sign-in in steps.

// UserMFA is the type of the same name of the shared platform.
type UserMFA = identity.UserMFA

// MFAStatusResponse is the type of the same name of the shared platform.
type MFAStatusResponse = identity.MFAStatusResponse

// MFASetupBeginResponse is the type of the same name of the shared platform.
type MFASetupBeginResponse = identity.MFASetupBeginResponse

// MFASetupFinishRequest is the type of the same name of the shared platform.
type MFASetupFinishRequest = identity.MFASetupFinishRequest

// MFASetupFinishResponse is the type of the same name of the shared platform.
type MFASetupFinishResponse = identity.MFASetupFinishResponse

// MFADisableRequest is the type of the same name of the shared platform.
type MFADisableRequest = identity.MFADisableRequest

// MFASettings is the type of the same name of the shared platform.
type MFASettings = identity.MFASettings

// AuthBeginRequest is the type of the same name of the shared platform.
type AuthBeginRequest = identity.AuthBeginRequest

// AuthBeginResponse is the type of the same name of the shared platform.
type AuthBeginResponse = identity.AuthBeginResponse

// LoginMethodInfo is the type of the same name of the shared platform.
type LoginMethodInfo = identity.LoginMethodInfo

// AuthStepRequest is the type of the same name of the shared platform.
type AuthStepRequest = identity.AuthStepRequest

// AuthStepResponse is the type of the same name of the shared platform.
type AuthStepResponse = identity.AuthStepResponse

// WebAuthnCredential is the type of the same name of the shared platform.
type WebAuthnCredential = identity.WebAuthnCredential

// RenameWebAuthnCredentialRequest is the type of the same name of the shared platform.
type RenameWebAuthnCredentialRequest = identity.RenameWebAuthnCredentialRequest

// ─── Flatpak catalog ─────────────────────────────────────────────────────────

// FlatpakRepository is a Flatpak remote registered on the server whose
// AppStream catalog is indexed for the policy editor (Settings → Flatpak
// repositories). It is server state only; nodes receive remotes through
// Flatpak policies.
type FlatpakRepository struct {
	ID                  string     `json:"id" db:"id"`
	Name                string     `json:"name" db:"name"`
	Title               string     `json:"title" db:"title"`
	URL                 string     `json:"url" db:"url"`
	FlatpakrepoURL      string     `json:"flatpakrepo_url" db:"flatpakrepo_url"`
	Homepage            string     `json:"homepage" db:"homepage"`
	Comment             string     `json:"comment" db:"comment"`
	Description         string     `json:"description" db:"description"`
	IconURL             string     `json:"icon_url" db:"icon_url"`
	HasGPGKey           bool       `json:"has_gpg_key"`
	GPGKey              []byte     `json:"-" db:"gpg_key"`
	GPGKeyID            string     `json:"gpg_key_id" db:"gpg_key_id"`
	CollectionID        string     `json:"collection_id" db:"collection_id"`
	DefaultBranch       string     `json:"default_branch" db:"default_branch"`
	Subset              string     `json:"subset" db:"subset"`
	AppstreamURL        string     `json:"appstream_url" db:"appstream_url"`
	Arches              []string   `json:"arches"`
	CatalogEnabled      bool       `json:"catalog_enabled" db:"catalog_enabled"`
	RefreshIntervalS    int        `json:"refresh_interval_s" db:"refresh_interval_s"`
	Builtin             bool       `json:"builtin" db:"builtin"`
	LastRefreshAt       *time.Time `json:"last_refresh_at" db:"last_refresh_at"`
	LastRefreshStatus   string     `json:"last_refresh_status" db:"last_refresh_status"`
	LastRefreshError    string     `json:"last_refresh_error" db:"last_refresh_error"`
	LastRefreshETag     string     `json:"-" db:"last_refresh_etag"`
	LastRefreshModified string     `json:"-" db:"last_refresh_modified"`
	AppCount            int        `json:"app_count" db:"app_count"`
	CreatedBy           string     `json:"created_by,omitempty" db:"created_by"`
	CreatedAt           time.Time  `json:"created_at" db:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at" db:"updated_at"`
}

// FlatpakRepositoryRequest is the create/update payload for a repository.
type FlatpakRepositoryRequest struct {
	Name             string   `json:"name"`
	Title            string   `json:"title"`
	URL              string   `json:"url"`
	FlatpakrepoURL   string   `json:"flatpakrepo_url"`
	Homepage         string   `json:"homepage"`
	Comment          string   `json:"comment"`
	Description      string   `json:"description"`
	IconURL          string   `json:"icon_url"`
	GPGKeyData       string   `json:"gpg_key_data"` // base64; "" on update = keep
	ClearGPGKey      bool     `json:"clear_gpg_key"`
	GPGKeyID         string   `json:"gpg_key_id"`
	CollectionID     string   `json:"collection_id"`
	DefaultBranch    string   `json:"default_branch"`
	Subset           string   `json:"subset"`
	AppstreamURL     string   `json:"appstream_url"`
	Arches           []string `json:"arches"`
	CatalogEnabled   bool     `json:"catalog_enabled"`
	RefreshIntervalS int      `json:"refresh_interval_s"`
}

// FlatpakRepositoryListResponse is returned by GET /api/v1/flatpak-repos.
type FlatpakRepositoryListResponse struct {
	Items          []*FlatpakRepository `json:"items"`
	RefreshEnabled bool                 `json:"refresh_enabled"`
}

// FlatpakRemoteInfo is the parsed content of a .flatpakrepo file
// (POST /api/v1/flatpak-remote-info).
type FlatpakRemoteInfo struct {
	Name          string `json:"name"`
	Title         string `json:"title"`
	URL           string `json:"url"`
	Homepage      string `json:"homepage"`
	Comment       string `json:"comment"`
	Description   string `json:"description"`
	IconURL       string `json:"icon_url"`
	GPGKeyData    string `json:"gpg_key_data"` // base64
	CollectionID  string `json:"collection_id"`
	DefaultBranch string `json:"default_branch"`
	Subset        string `json:"subset"`
	Warning       string `json:"warning"`
}

// FlatpakCatalogRepo is the policy-editor view of a repository
// (GET /api/v1/flatpak-catalog/repos). The GPG key is public data and is
// copied into policies so they stay self-contained.
type FlatpakCatalogRepo struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Title             string `json:"title"`
	URL               string `json:"url"`
	Homepage          string `json:"homepage"`
	Comment           string `json:"comment"`
	Subset            string `json:"subset"`
	CollectionID      string `json:"collection_id"`
	DefaultBranch     string `json:"default_branch"`
	GPGKeyData        string `json:"gpg_key_data"` // base64 or ""
	AppCount          int    `json:"app_count"`
	CatalogEnabled    bool   `json:"catalog_enabled"`
	LastRefreshStatus string `json:"last_refresh_status"`
}

// FlatpakCatalogEntry is one AppStream component as parsed from a remote's
// catalog, before it is stored in flatpak_catalog_apps.
type FlatpakCatalogEntry struct {
	AppID           string
	Arch            string
	Branch          string
	Ref             string
	Kind            string
	Name            string
	Summary         string
	Description     string
	Developer       string
	ProjectLicense  string
	Homepage        string
	Categories      []string
	Keywords        []string
	Runtime         string
	LatestVersion   string
	LatestReleaseAt *time.Time
	Verified        bool
	IconFile        string
	ContentRating   string
}

// FlatpakCatalogApp is a catalog search hit.
type FlatpakCatalogApp struct {
	RepoID          string     `json:"repo_id"`
	RepoName        string     `json:"repo_name"`
	AppID           string     `json:"app_id"`
	Arch            string     `json:"arch"`
	Branch          string     `json:"branch"`
	Ref             string     `json:"ref"`
	Kind            string     `json:"kind"`
	Name            string     `json:"name"`
	Summary         string     `json:"summary"`
	Developer       string     `json:"developer"`
	ProjectLicense  string     `json:"project_license"`
	Homepage        string     `json:"homepage"`
	Categories      []string   `json:"categories"`
	LatestVersion   string     `json:"latest_version"`
	LatestReleaseAt *time.Time `json:"latest_release_at"`
	Verified        bool       `json:"verified"`
	Runtime         string     `json:"runtime"`
	HasIcon         bool       `json:"has_icon"`
}

// FlatpakCatalogAppDetail extends FlatpakCatalogApp for the detail endpoint.
type FlatpakCatalogAppDetail struct {
	FlatpakCatalogApp
	Description   string   `json:"description"`
	Keywords      []string `json:"keywords"`
	ContentRating string   `json:"content_rating"`
	Branches      []string `json:"branches"`
}

// FlatpakCatalogSearchRequest holds the query parameters of a catalog search.
type FlatpakCatalogSearchRequest struct {
	Search   string
	Repo     string   // repository name; "" = all enabled
	Kinds    []string // component kinds; empty = desktop + console applications
	Verified *bool
	Arch     string // "" = prefer x86_64, one row per (repo, app, branch)
	Page     int
	PerPage  int
}

// FlatpakCatalogSearchResponse is a page of catalog search hits.
type FlatpakCatalogSearchResponse struct {
	Items      []*FlatpakCatalogApp `json:"items"`
	Total      int                  `json:"total"`
	Page       int                  `json:"page"`
	PerPage    int                  `json:"per_page"`
	TotalPages int                  `json:"total_pages"`
}

// FlatpakRepoStats is the per-repository summary used by the metrics collector.
type FlatpakRepoStats struct {
	Name          string
	AppCount      int
	LastSuccessAt *time.Time
}
