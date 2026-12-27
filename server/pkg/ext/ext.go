// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package ext is the extension API of the Bor server: optional modules a
// distribution passes to app.Run (app.Options.Extensions) to add login
// methods, routes and storage without modifying the server. The community
// edition registers no modules.
//
// A module receives a Host bound to its name. Everything a module mounts,
// stores or logs goes through the Host, so the server keeps control of
// routing, authorization, sessions and auditing.
package ext

import (
	"context"
	"crypto"
	"database/sql"
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Module is an optional server component.
type Module interface {
	// Name is a short, stable identifier ([a-z0-9-]+). It scopes the
	// module's routes (/api/v1/ext/<name>/...) and migrations.
	Name() string
	// Init is called once at startup, after the core services exist and
	// before the server accepts requests. An error aborts startup.
	Init(ctx context.Context, host Host) error
}

// Host is what the server exposes to one module.
type Host interface {
	// HandlePublic mounts an unauthenticated handler. pattern must start
	// with the module's prefix, /api/v1/ext/<name>/. The handler does its own
	// authentication (an IdP callback, a bearer token, ...).
	HandlePublic(pattern string, h http.Handler) error
	// HandleSignIn mounts an unauthenticated handler like HandlePublic, for
	// a route that a browser calls while somebody signs in. The number of
	// requests from one address is limited as for the server's own sign-in
	// routes. Not for routes that a machine calls often.
	HandleSignIn(pattern string, h http.Handler) error
	// HandleAdmin mounts a handler that requires an authenticated session
	// holding resource:action globally. Same prefix rule as HandlePublic.
	// State-changing requests are recorded by the audit middleware.
	HandleAdmin(pattern, resource, action string, h http.Handler) error
	// HandleUser mounts a handler for any signed-in user (same prefix rule).
	// The handler checks each operation's permission with Authorize and
	// audits its own changes.
	HandleUser(pattern string, h http.Handler) error
	// Authorize returns where the user of a HandleUser request holds
	// resource:action. When it is not held, or held only for node groups
	// and scoped is false, Authorize answers 403, audits the denial and
	// returns false.
	Authorize(w http.ResponseWriter, r *http.Request, resource, action string, scoped bool) (Scope, bool)
	// DenyOutOfScope answers 403 for an object outside the caller's
	// node-group scope and audits it.
	DenyOutOfScope(w http.ResponseWriter, r *http.Request, resource, action, objectID string)
	// RegisterScopableResource lets node-group-scoped role bindings grant
	// the module's permissions on resource; its handlers confine every
	// operation to the caller's groups.
	RegisterScopableResource(resource string) error

	// RunMigrations applies the module's *.up.sql files in dir of fsys, in
	// name order, once each. They are tracked per module, so their numbering
	// is independent of the server's.
	RunMigrations(fsys fs.FS, dir string) error
	// DB is the server's database, for the module's own tables.
	DB() *sql.DB

	// RequestUser returns the signed-in user of a request to an admin
	// route ("" outside HandleAdmin routes).
	RequestUser(r *http.Request) (userID, username string)
	// Allowed reports whether the user of a HandleAdmin or HandleUser
	// request holds resource:action globally. It answers nothing and
	// audits nothing: it is for showing only what the user can do.
	Allowed(r *http.Request, resource, action string) bool

	// RegisterSettingsPanel adds a page to the web UI's Settings for the
	// users who hold the permission of the panel. The UI renders the Panel
	// JSON the module serves at panel.DataURL, an admin or user route.
	RegisterSettingsPanel(panel SettingsPanel) error
	Identity() Identity
	Logins() LoginRegistry
	Audit() Auditor
	// Secrets encrypts and decrypts data at rest with a key derived for this
	// module from the server's secret.
	Secrets() SecretBox
	// SecretStore is the server's secrets manager: it protects what the
	// module keeps at rest and holds the named secrets of administrators.
	SecretStore() SecretStore
	// RegisterSecretUsers adds a source that reports which named secrets
	// the module uses. A secret in use is listed as such and cannot be
	// deleted by an administrator. Call it from Init.
	RegisterSecretUsers(f func(ctx context.Context) ([]SecretUse, error)) error
	// PKI issues certificates from the server's certificate authority.
	PKI() PKI
	// SIEM forwards messages to the system the audit log is forwarded to.
	SIEM() SIEM
	// Agents acts on connected agents.
	Agents() Agents
	// Sharing shares policies with other servers.
	Sharing() Sharing
	// Moves moves nodes to and from other servers.
	Moves() Moves
	// Cluster lets a module connect this server to others on the same
	// database.
	Cluster() ClusterHost
	// RegisterComplianceListener adds a listener that is told about every
	// compliance result an agent reports.
	RegisterComplianceListener(l ComplianceListener) error
	// RegisterMetrics adds a collector to the server's Prometheus metrics
	// endpoint. Call it from Init. Metric names start with bor_ and must not
	// clash with the server's own; a collector the registry rejects is
	// logged and left out.
	RegisterMetrics(c prometheus.Collector) error
}

// Scope is where a user holds a permission: everywhere, or in some node
// groups.
type Scope struct {
	Global       bool
	NodeGroupIDs []string
}

// AllowsAll reports whether every group in ids lies inside the scope.
func (s Scope) AllowsAll(ids []string) bool {
	if s.Global {
		return true
	}
	held := make(map[string]bool, len(s.NodeGroupIDs))
	for _, id := range s.NodeGroupIDs {
		held[id] = true
	}
	for _, id := range ids {
		if !held[id] {
			return false
		}
	}
	return true
}

// Agents acts on the agents connected to the server.
type Agents interface {
	// Resync asks the connected agent of a node (by node name) to re-apply
	// its policies and report compliance again. It returns false when the
	// agent is not connected.
	Resync(nodeName string) bool
}

// User is a Bor user as seen by modules.
type User struct {
	ID       string
	Username string
	Email    string
	FullName string
	Enabled  bool
	// DisabledCentrally says that the account is disabled only because it
	// is at the central server. SetEnabled(false) makes it stay so.
	DisabledCentrally bool
	// Source is "local", "ldap" or "federated".
	Source string
	// FederationProvider is the login connection that owns a federated
	// account ("" otherwise).
	FederationProvider string
}

// Group is a Bor user group.
type Group struct {
	ID          string
	Name        string
	Description string
	// ManagedBy is the owner of a managed group ("<module>:<owner>"), or "".
	ManagedBy string
}

type actorKey struct{}

// WithActor names who is acting for the changes made with ctx, for the
// audit log (for example "scim:corp"). Without it the actor is
// "ext:<module>".
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// ActorFromContext returns the actor set by WithActor, or "".
func ActorFromContext(ctx context.Context) string {
	actor, _ := ctx.Value(actorKey{}).(string)
	return actor
}

// UserAttributes are the profile fields an identity provider supplies.
type UserAttributes struct {
	Username string
	Email    string
	FullName string
}

// AuthContext describes how a user authenticated, for StartSession.
type AuthContext struct {
	// Method is the login method, e.g. "oidc" or "saml".
	Method string
	// Connection is the login connection, e.g. "oidc/corporate".
	Connection string
	// IdentityProvider and Subject are the external identity the user
	// signed in with, as passed to FindByExternalID.
	IdentityProvider string
	Subject          string
	// MFA reports that the identity provider performed multi-factor
	// authentication (asserted by the IdP or required by the connection).
	MFA bool
	// LocalMFA says whether Bor asks for its own second factor after the
	// identity provider login.
	LocalMFA LocalMFA
}

// LocalMFA says when Bor asks a federated user for a second factor
// registered in Bor (TOTP or a security key) after the identity provider
// login.
type LocalMFA int

const (
	// LocalMFANever never asks: only AuthContext.MFA counts.
	LocalMFANever LocalMFA = iota
	// LocalMFAAlways ignores AuthContext.MFA and applies Bor's second
	// factor exactly as for a local account: asked when the user has one,
	// and required (login refused until one is set up) when the server
	// requires MFA.
	LocalMFAAlways
	// LocalMFAFallback accepts AuthContext.MFA and otherwise applies Bor's
	// second factor as LocalMFAAlways does.
	LocalMFAFallback
)

// Errors returned by Identity.
var (
	ErrUsernameTaken = errors.New("ext: username belongs to another account")
	ErrUserDisabled  = errors.New("ext: user account is disabled")
	ErrMFARequired   = errors.New("ext: multi-factor authentication is required by policy")
	// ErrMFASetupRequired means the server requires MFA, the identity
	// provider did not provide it and the user has no Bor second factor.
	ErrMFASetupRequired = errors.New("ext: a Bor second factor is required but none is set up")
	ErrNotFederated     = errors.New("ext: not a federated account")
	// ErrIdentityLinked says that the account is linked to another identity
	// at the same provider already.
	ErrIdentityLinked = errors.New("ext: the account has another identity at this provider")
	// ErrGroupNameTaken means another user group already has the name.
	ErrGroupNameTaken = errors.New("ext: a user group with this name already exists")
	// ErrNotOwner means the group is not managed by the caller.
	ErrNotOwner = errors.New("ext: the group is not managed by this owner")
	// ErrEmailAmbiguous means several accounts have the email address.
	ErrEmailAmbiguous = errors.New("ext: several accounts have this email address")
	// ErrLinkNeedsApproval means the account is an administrator account
	// and an administrator has not approved linking it.
	ErrLinkNeedsApproval = errors.New("ext: linking this administrator account needs an administrator's approval")
	// ErrLastSuperAdmin means the change would leave no Super Admin.
	ErrLastSuperAdmin = errors.New("ext: the last Super Admin cannot be disabled or deleted")
)

// Identity manages federated users and their sessions.
type Identity interface {
	// FindByExternalID returns the user linked to (provider, subject), or nil.
	// provider namespaces the subject, e.g. "oidc:" + issuer.
	FindByExternalID(ctx context.Context, provider, subject string) (*User, error)
	// CreateFederatedUser creates a federated account owned by connection and
	// links (provider, subject) to it. It never takes over an existing
	// account: a username already in use yields ErrUsernameTaken.
	CreateFederatedUser(ctx context.Context, connection, provider, subject string, attrs UserAttributes) (*User, error)
	// UpdateFederatedUser refreshes email and full name. The username is
	// immutable. Only federated accounts can be updated (ErrNotFederated).
	UpdateFederatedUser(ctx context.Context, userID string, attrs UserAttributes) error
	// SetEnabled enables or disables an account. Disabling revokes its
	// sessions.
	SetEnabled(ctx context.Context, userID string, enabled bool) error
	// RevokeSessions invalidates every session and refresh token of the user.
	RevokeSessions(ctx context.Context, userID string) error
	// LinkFederatedIdentity links (provider, subject) to an existing
	// federated account, e.g. when an account provisioned by SCIM signs in
	// for the first time. It fails when the identity is linked to another
	// user, and with ErrIdentityLinked when the account has another
	// identity at the provider already: a name that matches is not proof
	// that it is the same person. Only federated accounts can be linked
	// (ErrNotFederated).
	LinkFederatedIdentity(ctx context.Context, userID, provider, subject string) error
	// LinkAccountByEmail converts the existing local or LDAP account with
	// this email address into a federated account of connection, linked to
	// (provider, subject): from then on it signs in only through that
	// connection, keeping its roles, second factors and history, and its
	// sessions are revoked. The module must have verified that the identity
	// provider vouches for the address. It returns nil when no local or LDAP
	// account has the address, ErrEmailAmbiguous when several do,
	// ErrUserDisabled for a disabled account, and ErrLinkNeedsApproval for an
	// administrator account without a current approval.
	LinkAccountByEmail(ctx context.Context, connection, provider, subject, email string) (*User, error)
	// ConsumeLogoutTicket returns the user who has just logged out of Bor in
	// this browser (set by the logout endpoint for a ClaimLogout URL) and
	// clears it. ok is false when there is none: the module must then not
	// end the identity provider session.
	ConsumeLogoutTicket(w http.ResponseWriter, r *http.Request) (userID string, ok bool)
	// RenameFederatedUser changes a federated account's username (identity
	// providers rename users). ErrUsernameTaken when the name is in use.
	RenameFederatedUser(ctx context.Context, userID, username string) error
	// GetUser returns the user, or nil when it does not exist.
	GetUser(ctx context.Context, userID string) (*User, error)
	// DeleteFederatedUser erases a federated account, its identity links
	// and group memberships (GDPR erasure). Only federated accounts can be
	// deleted (ErrNotFederated).
	DeleteFederatedUser(ctx context.Context, userID string) error

	// Managed user groups: a module owns their name and membership (for
	// example SCIM provisioning), while Bor administrators assign their
	// roles. owner is a module-chosen key such as "scim/corp"; a module
	// can only change the groups it owns (ErrNotOwner).
	CreateManagedGroup(ctx context.Context, owner, name string) (*Group, error)
	RenameManagedGroup(ctx context.Context, owner, groupID, name string) error
	DeleteManagedGroup(ctx context.Context, owner, groupID string) error
	// ManagedGroups returns the groups the owner manages.
	ManagedGroups(ctx context.Context, owner string) ([]*Group, error)
	// ManagedGroupMembers returns the user IDs of the group's members.
	ManagedGroupMembers(ctx context.Context, owner, groupID string) ([]string, error)
	// UpdateManagedGroupMembers adds and removes members (user IDs).
	// Adding a member already present and removing one absent are no-ops.
	UpdateManagedGroupMembers(ctx context.Context, owner, groupID string, add, remove []string) error

	// UserGroupsByName returns all user groups as name -> ID.
	UserGroupsByName(ctx context.Context) (map[string]string, error)
	// DirectoryGroups returns which user groups (IDs) the members of a
	// directory group join, by the name of the directory group. Use it
	// only for connections that the operator allowed to decide on them.
	DirectoryGroups(ctx context.Context) (map[string][]string, error)
	// SyncGroupMemberships makes the user a member of exactly the groups in
	// wanted, among the groups in managed. Memberships in groups outside
	// managed are left alone. Membership confers the groups' roles; it is
	// driven by configuration the operator controls, not by a caller's own
	// permissions.
	SyncGroupMemberships(ctx context.Context, userID string, managed, wanted []string) error

	// StartSession signs the user in on this browser: it sets the session,
	// refresh and CSRF cookies exactly like the built-in login methods and
	// records an auth.login audit event. It refuses disabled accounts and,
	// following ac.LocalMFA, sessions that lack a required second factor.
	//
	// When Bor's own second factor must still be checked, StartSession
	// starts no session. It holds the sign-in for a few minutes and returns
	// continueURL: the caller must redirect the browser there, where the
	// login page asks for the factor. continueURL is empty when the session
	// started.
	StartSession(w http.ResponseWriter, r *http.Request, userID string, ac AuthContext) (continueURL string, err error)

	// CompleteStepUp records that the user has just re-authenticated at the
	// identity provider for purpose (the module verified that the login is
	// fresh). It holds a step-up for this browser, which the web UI
	// collects; following ac.LocalMFA, the user may still be asked for a
	// Bor second factor then. The caller then sends the popup to
	// StepUpDoneURL.
	CompleteStepUp(w http.ResponseWriter, r *http.Request, userID, purpose string, ac AuthContext) error
}

// StepUpDoneURL is where a step-up popup goes when the module is done:
// result is "done" or an error code. The web UI closes the popup and
// collects the step-up.
func StepUpDoneURL(result string) string {
	if result == "done" {
		return "/?sso_stepup=done"
	}
	return "/?sso_stepup=failed&reason=" + url.QueryEscape(result)
}

// LoginMethod is a "Sign in with ..." option on the login page.
type LoginMethod struct {
	// ID is unique across modules, e.g. "oidc/corporate".
	ID string
	// DisplayName is the button label, e.g. "Microsoft Entra ID".
	DisplayName string
	// StartURL begins the login, e.g. "/api/v1/ext/sso/oidc/corporate/start".
	StartURL string
	// Enabled is consulted on every login page load (for example to follow
	// a license); nil means always enabled.
	Enabled func() bool
}

// LoginRegistry lets modules offer login methods and own federated accounts.
type LoginRegistry interface {
	// Register adds a login method to the login page.
	Register(m LoginMethod) error
	// ClaimAccounts makes the module responsible for accounts whose
	// FederationProvider is federationProvider: when such a user enters
	// their username, the login page is sent to startURL(username) instead
	// of asking for a password.
	ClaimAccounts(federationProvider string, startURL func(username string) string) error
	// ClaimStepUp makes the module re-authenticate those accounts before a
	// privileged action (instead of asking for a password they do not
	// have). The web UI opens startURL(username, purpose) in a popup; the
	// module forces a fresh login at the identity provider and then calls
	// Identity.CompleteStepUp.
	ClaimStepUp(federationProvider string, startURL func(username, purpose string) string) error
	// ClaimLogout sends the browser to logoutURL (a module route) after one
	// of those accounts logged out of Bor, to end the identity provider
	// session too (single logout). The route calls
	// Identity.ConsumeLogoutTicket.
	ClaimLogout(federationProvider, logoutURL string) error
}

// Event is an audit record.
type Event struct {
	// Action, e.g. "sso.login_failed".
	Action string
	// ResourceType and ResourceID identify what the event is about.
	ResourceType string
	ResourceID   string
	// ActorUserID and ActorUsername identify who acted, if known.
	ActorUserID   string
	ActorUsername string
	Success       bool
	// Details are stored as a JSON object. Never put secrets or tokens here.
	Details map[string]string
}

// Auditor records audit events.
type Auditor interface {
	// Record stores e; r supplies the client IP (anonymized when the server
	// is configured to) and may be nil.
	Record(ctx context.Context, r *http.Request, e *Event)
}

// SecretBox encrypts small secrets (AES-256-GCM).
type SecretBox interface {
	Seal(plaintext []byte) (string, error)
	Open(sealed string) ([]byte, error)
}

// SecretStore is the server's secrets manager as modules see it.
type SecretStore interface {
	// Protect encrypts data the module keeps in its own tables, such as
	// a private key, with the server's key-encryption key. binding names
	// the row the result belongs to; the result cannot be read with
	// another binding. Without a key-encryption key the data is sealed
	// like SecretBox does.
	Protect(plaintext []byte, binding string) (string, error)
	// Unprotect reads what Protect returned, and what SecretBox sealed
	// before the module used Protect. current is false when the value
	// should be protected again, because it is sealed the old way or
	// with a key-encryption key that was replaced.
	Unprotect(protected, binding string) (plaintext []byte, current bool, err error)

	// Available reports whether named secrets can be stored now. It is
	// false when the server has no key-encryption key and no external
	// secret store.
	Available(ctx context.Context) bool
	// IsReference reports whether s refers to a named secret.
	IsReference(s string) bool
	// Usable checks that the signed-in user of r, a request to an admin
	// route, may use the named secret ref for the module: the user can
	// see the secret and it is a secret for all node groups. Call it
	// before keeping a reference a user chose.
	Usable(r *http.Request, ref string) error
	// Create stores a named secret for all node groups and returns the
	// reference to keep instead of the value.
	Create(ctx context.Context, in *NewSecret) (ref string, err error)
	// Replace sets a new value for a secret the module created.
	Replace(ctx context.Context, ref string, value []byte, actor string) error
	// Delete removes a secret the module created and no longer uses.
	Delete(ctx context.Context, ref, actor string) error
	// Resolve returns the current value of a named secret. Call it when
	// the value is needed and do not keep the result: an administrator
	// can replace the value at any time.
	Resolve(ctx context.Context, ref string) ([]byte, error)
}

// NewSecret is a named secret a module creates.
type NewSecret struct {
	// ID is the ID of a SharedSecret this is the value for; empty for a
	// secret of the module.
	ID          string
	Name        string
	Description string
	// Kind is the kind of a SharedSecret; empty for a secret of the module.
	Kind  string
	Value []byte
	// Actor is the user the audit log names; empty means the module.
	Actor string
}

// SecretUse says that a module uses a named secret.
type SecretUse struct {
	// Ref is the reference to the secret.
	Ref string
	// Name says what uses it, e.g. "Report schedule Weekly".
	Name string
}

// SettingsPanel is a page in the web UI's Settings.
type SettingsPanel struct {
	// ID is unique across modules, e.g. "sso".
	ID    string
	Title string
	// DataURL serves the Panel JSON, e.g. "/api/v1/ext/sso/admin/panel".
	DataURL string
	// Resource and Action are the permission to see the panel. Without
	// them it is settings:manage.
	Resource, Action string
}

// Panel is the content of a settings panel. The community web UI renders it
// without knowing the module: status, read-only fields, tables and actions
// that call the module's admin routes.
type Panel struct {
	Description string         `json:"description,omitempty"`
	Sections    []PanelSection `json:"sections"`
}

// PanelSection is one block of a panel, e.g. one identity provider.
type PanelSection struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
	// Status is "ok", "warning", "error" or "disabled", shown with
	// StatusText.
	Status     string        `json:"status,omitempty"`
	StatusText string        `json:"status_text,omitempty"`
	Fields     []PanelField  `json:"fields,omitempty"`
	Tables     []PanelTable  `json:"tables,omitempty"`
	Actions    []PanelAction `json:"actions,omitempty"`
}

// PanelField is a read-only label and value.
type PanelField struct {
	Label string `json:"label"`
	Value string `json:"value"`
	// Copy shows a copy-to-clipboard control (URLs to register at an IdP).
	Copy bool `json:"copy,omitempty"`
}

// PanelTable lists items, each with its own actions.
type PanelTable struct {
	Title   string     `json:"title"`
	Columns []string   `json:"columns"`
	Rows    []PanelRow `json:"rows"`
	// Empty is shown when there are no rows.
	Empty string `json:"empty,omitempty"`
	// DataURL, when set, makes it a table with a search and pages, for
	// many rows: the UI gets a PanelTablePage from there (an admin route
	// of the module) with the query parameters page (from 1), per_page
	// and search. Rows is not used then.
	DataURL string `json:"data_url,omitempty"`
}

// PanelTablePage is one page of a table with a DataURL.
type PanelTablePage struct {
	Rows []PanelRow `json:"rows"`
	// Total is the number of rows that match the search.
	Total int `json:"total"`
}

// PanelRow is a table row.
type PanelRow struct {
	Cells   []string      `json:"cells"`
	Actions []PanelAction `json:"actions,omitempty"`
}

// PanelAction is a button that sends Method to URL (an admin route of the
// module). The panel reloads afterwards.
type PanelAction struct {
	Label  string `json:"label"`
	Method string `json:"method"`
	URL    string `json:"url"`
	// Danger marks a destructive action; ConfirmPhrase must then be typed
	// by the administrator to confirm it.
	Danger        bool   `json:"danger,omitempty"`
	ConfirmPhrase string `json:"confirm_phrase,omitempty"`
	// Confirm is a confirmation question for non-destructive actions.
	Confirm string `json:"confirm,omitempty"`
	// Result is how the response is shown: "secret" (the "token" member,
	// shown once with a copy control), "message" (the "message" member),
	// "document" (the "document" member, text shown to copy or to download
	// as the "filename" member, with an optional "message") or ""
	// (nothing).
	Result string `json:"result,omitempty"`
	// Input, when set, asks the administrator for a value before the
	// request is sent; it is sent as the JSON body {"panel_input": "..."}.
	// The generic audit log redacts it (it may be a key or a certificate),
	// so the module records what matters itself.
	Input *PanelInput `json:"input,omitempty"`
}

// PanelInput is a multi-line text value an action asks for, which can also
// be loaded from a local file (a license, a certificate, IdP metadata).
type PanelInput struct {
	Label string `json:"label"`
	// Secret makes it one line that is not shown while it is typed, for a
	// password.
	Secret bool `json:"secret,omitempty"`
	// Options makes it a choice of any number of these; the value sent is
	// that of the chosen ones, separated by commas.
	Options []PanelOption `json:"options,omitempty"`
	// Help is shown below the field.
	Help string `json:"help,omitempty"`
	// MaxBytes rejects larger values in the browser (0: no limit). The
	// module must enforce its own limit as well.
	MaxBytes int `json:"max_bytes,omitempty"`
	// Fields asks for several short values in place of the one above.
	// They are sent as the JSON body {"panel_fields": {name: value}}, and
	// each of them has to be given.
	Fields []PanelInputField `json:"fields,omitempty"`
}

// PanelInputField is one of several values an action asks for: one line
// of text, or one of Options.
type PanelInputField struct {
	Name    string        `json:"name"`
	Label   string        `json:"label"`
	Options []PanelOption `json:"options,omitempty"`
	Help    string        `json:"help,omitempty"`
}

// PanelOption is one choice of a PanelInput.
type PanelOption struct {
	// Value must not contain a comma.
	Value string `json:"value"`
	Label string `json:"label"`
	// Selected says that it is chosen when the dialog opens.
	Selected bool `json:"selected,omitempty"`
}

// ─── Compliance results, certificates, SIEM ─────────────────────────────

// ComplianceItem is one setting of a compliance result.
type ComplianceItem struct {
	SchemaID string
	Key      string
	Status   string
	Message  string
}

// ComplianceChange is a compliance result an agent has just reported.
type ComplianceChange struct {
	NodeID    string
	NodeName  string
	OSName    string
	OSVersion string
	PolicyID  string
	// PolicyName and PolicyType are empty when the policy is unknown.
	PolicyName string
	PolicyType string
	// PreviousStatus is the status stored before this report, or "" for
	// the first result of the node and policy.
	PreviousStatus string
	Status         string
	Message        string
	Items          []ComplianceItem
	ReportedAt     time.Time
}

// ComplianceListener is told about compliance results as agents report
// them. ComplianceReported runs on the agent's request: it must return
// quickly and must not fail the report.
type ComplianceListener interface {
	ComplianceReported(ctx context.Context, c *ComplianceChange)
}

// SIEM forwards messages to the security information and event management
// system the server's audit log goes to (syslog forwarding).
type SIEM interface {
	// Format is the configured message format, "ocsf" or "cef", or ""
	// when forwarding is off.
	Format() string
	// Forward queues one message body in Format with a syslog severity
	// (0 emergency to 7 debug). It never blocks.
	Forward(body string, severity int)
}

// CertificateRequest asks the server's certificate authority for a
// certificate.
type CertificateRequest struct {
	// CommonName is the subject's common name.
	CommonName string
	// PublicKey is the key to certify: ECDSA P-256 or stronger, RSA-3072 or
	// stronger, or Ed25519.
	PublicKey crypto.PublicKey
	// Usage selects the certificate profile. "document-signing" (extended
	// key usage id-kp-documentSigning) is the only profile today.
	Usage string
	// Validity is how long the certificate is valid; zero means one year.
	Validity time.Duration
}

// Certificate usage profiles for CertificateRequest.Usage.
const (
	CertificateUsageDocumentSigning = "document-signing"
)

// PKI is the server's certificate authority as seen by modules.
type PKI interface {
	// CACertificatePEM returns the CA certificates the agents trust: the
	// signing certificate, followed by the authorities above it when the
	// server hands agents the whole chain.
	CACertificatePEM() []byte
	// IssueCertificate signs a certificate for req and returns it in PEM.
	IssueCertificate(ctx context.Context, req CertificateRequest) (certPEM []byte, err error)
}

// CAStatus describes the server's certificate authority.
type CAStatus struct {
	// Subject and Issuer are the distinguished names of the signing
	// certificate in use.
	Subject string
	Issuer  string
	// SelfSigned is true for a CA that is its own root.
	SelfSigned bool
	NotBefore  time.Time
	NotAfter   time.Time
	// SerialNumber is the signing certificate's serial number in hex.
	SerialNumber string
	// Issuers are the subjects of the authorities above the signing
	// certificate that the CA file lists, from its direct issuer to the
	// root. Empty when the file holds the signing certificate alone.
	Issuers []string
	// KeyAlgorithm is e.g. "ECDSA P-384" or "RSA 4096".
	KeyAlgorithm string
	// KeyStorage is "file" or "pkcs11".
	KeyStorage string
	// AgentTrust is what agents receive at enrollment: "signing" or
	// "chain".
	AgentTrust string
	// RequestPending is true when a signing request was created and no
	// certificate has been installed since.
	RequestPending bool
	// RestartRequired is true when the certificate on disk differs from
	// the one the running server uses, i.e. a certificate was installed
	// and the server has not been restarted.
	RestartRequired bool
	// InstalledSubject, InstalledIssuer and InstalledNotAfter describe the
	// certificate on disk when RestartRequired is true.
	InstalledSubject  string
	InstalledIssuer   string
	InstalledNotAfter time.Time
}

// CAInstallResult describes a CA certificate that was installed.
type CAInstallResult struct {
	Subject  string
	Issuer   string
	NotAfter time.Time
	// Issuers is the number of issuer certificates stored with it.
	Issuers int
	// Replaced is true when a certificate was in place before.
	Replaced bool
	// SameIdentity is true when the replaced certificate had the same key
	// and subject, so agents that pin it keep working while it is valid.
	SameIdentity bool
	// Warnings are what an administrator should know about the certificate
	// although it was accepted: an issuer whose key is below the
	// cryptographic baseline, for example. Show them.
	Warnings []string
}

// CAManager has the server's certificate authority certified by an external
// authority. The value returned by Host.PKI() implements it:
//
//	ca, ok := host.PKI().(ext.CAManager)
//
// The private key never leaves the server (or its PKCS#11 token).
type CAManager interface {
	// CAStatus describes the certificate authority.
	CAStatus() (CAStatus, error)
	// CreateCARequest returns a PEM certificate signing request for the CA
	// key. An empty commonName requests the subject of the certificate in
	// use.
	CreateCARequest(ctx context.Context, commonName string) (csrPEM []byte, err error)
	// InstallCACertificate validates and stores the certificate an
	// authority issued for the CA key: the signing certificate, optionally
	// followed by its issuers up to the root, in PEM. It takes effect when
	// the server restarts.
	InstallCACertificate(ctx context.Context, bundlePEM []byte) (CAInstallResult, error)
}

// CACertificate describes one CA certificate of a rotation.
type CACertificate struct {
	Subject    string
	Issuer     string
	SelfSigned bool
	NotBefore  time.Time
	NotAfter   time.Time
	// Fingerprint is the hex SHA-256 of the certificate.
	Fingerprint string
}

// CARotationStatus is where a replacement of the CA by one with a new key
// stands.
type CARotationStatus struct {
	// Supported is false when the CA cannot be rotated here;
	// UnsupportedReason says why.
	Supported         bool
	UnsupportedReason string
	// Active is the signing certificate of the CA the server runs with.
	Active *CACertificate
	// Root is the self-signed certificate at the top of the CA the server
	// runs with: Active itself, or the last issuer in the CA file. It is
	// nil when the file does not list the issuers up to the root.
	Root *CACertificate
	// Staged is the new CA agents are being told to trust, nil when none.
	Staged *CACertificate
	// StagedRequestPending is true when a signing request was created for
	// a new CA and its certificate has not been installed yet.
	StagedRequestPending bool
	// ActivationPending is true when the staged CA was activated and the
	// server has not been restarted since: it still issues from the
	// replaced CA.
	ActivationPending bool
	// Previous are replaced CAs whose certificates are still accepted.
	Previous []CACertificate

	// Nodes is the number of nodes that can connect (certificate not
	// revoked).
	Nodes int
	// NodesHoldingTrust of them have confirmed that they trust exactly the
	// CA certificates the server currently hands out, which include the
	// staged CA. The others would lose the server if it were activated now.
	NodesHoldingTrust int
	// NodesNeverReported of them have not reported what they trust: they
	// never connected, or their agent is too old to receive CA
	// certificates.
	NodesNeverReported int
	// NodesOnOtherCA of them hold a certificate that neither the classical
	// nor the post-quantum CA in use issued; they depend on a previous CA
	// until they renew.
	NodesOnOtherCA int
	// LaggingNodes names up to 20 nodes that do not hold the current CA
	// certificates, most recently seen first.
	LaggingNodes []string
}

// CARotator replaces the server's certificate authority with one that has a
// new key, without re-enrolling agents. The value returned by Host.PKI()
// implements it:
//
//	rot, ok := host.PKI().(ext.CARotator)
//
// The steps are: stage a new CA (StageCA, or StageCARequest followed by
// InstallStagedCA for a CA certified by an external authority); wait until
// the agents hold it (CARotationStatus); ActivateStagedCA and restart the
// server; once the agents have renewed their certificates,
// RetirePreviousCAs.
type CARotator interface {
	CARotationStatus(ctx context.Context) (CARotationStatus, error)
	// StageCA creates a new self-signed CA valid for lifetime (zero: the
	// default) and starts handing it to agents.
	StageCA(ctx context.Context, lifetime time.Duration) (CACertificate, error)
	// StageCARequest creates the key of a new CA and returns a PEM signing
	// request for it. An empty commonName requests the active CA's.
	StageCARequest(ctx context.Context, commonName string) (csrPEM []byte, err error)
	// InstallStagedCA stores the certificate issued for StageCARequest
	// (PEM, optionally followed by its issuers) and starts handing it to
	// agents.
	InstallStagedCA(ctx context.Context, bundlePEM []byte) (CACertificate, error)
	// DiscardStagedCA drops the staged CA or its pending request.
	DiscardStagedCA(ctx context.Context) error
	// ActivateStagedCA makes the staged CA the server's CA from the next
	// restart on. Agents that do not hold it by then can no longer verify
	// the server and must re-enroll.
	ActivateStagedCA(ctx context.Context) (CACertificate, error)
	// RetirePreviousCAs stops accepting certificates issued by replaced
	// CAs and returns how many CAs were retired. Agents still holding such
	// a certificate must re-enroll.
	RetirePreviousCAs(ctx context.Context) (int, error)
}

// PostQuantumPKI gives access to the post-quantum CA, which issues ML-DSA
// certificates next to the classical one. The value returned by Host.PKI()
// implements it:
//
//	pq, ok := host.PKI().(ext.PostQuantumPKI)
type PostQuantumPKI interface {
	// PostQuantumCA rotates the post-quantum CA, independently of the
	// classical one. A CA staged from a request must be certified with
	// ML-DSA up to the root. It is nil when the server does not issue
	// post-quantum certificates.
	PostQuantumCA() CARotator
}
