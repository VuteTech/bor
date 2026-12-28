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
//
// What every product has is the extension API of the platform; this
// package names it and adds what a server that manages nodes has: agents,
// compliance results, sharing, moves and the cluster.
package ext

import (
	"context"
	"time"

	"dev.vute.tech/Bor/platform/brand"
	platformext "dev.vute.tech/Bor/platform/ext"

	"github.com/VuteTech/Bor/server/internal/product"
)

// Brand returns the identity of the server, for a module that serves
// several products and takes their names as parameters.
func Brand() brand.Brand { return product.Brand }

// Module is an optional server component.
type Module = platformext.ModuleFor[Host]

// Host is what the server exposes to one module.
type Host interface {
	platformext.Host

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
}

// Agents acts on the agents connected to the server.
type Agents interface {
	// Resync asks the connected agent of a node (by node name) to re-apply
	// its policies and report compliance again. It returns false when the
	// agent is not connected.
	Resync(nodeName string) bool
}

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

// The extension API of the platform, under the names of this package.

// Scope is Scope of the extension API of the platform.
type Scope = platformext.Scope

// User is User of the extension API of the platform.
type User = platformext.User

// Group is Group of the extension API of the platform.
type Group = platformext.Group

// UserAttributes is UserAttributes of the extension API of the platform.
type UserAttributes = platformext.UserAttributes

// AuthContext is AuthContext of the extension API of the platform.
type AuthContext = platformext.AuthContext

// LocalMFA is LocalMFA of the extension API of the platform.
type LocalMFA = platformext.LocalMFA

// Identity is Identity of the extension API of the platform.
type Identity = platformext.Identity

// LoginMethod is LoginMethod of the extension API of the platform.
type LoginMethod = platformext.LoginMethod

// LoginRegistry is LoginRegistry of the extension API of the platform.
type LoginRegistry = platformext.LoginRegistry

// Event is Event of the extension API of the platform.
type Event = platformext.Event

// Auditor is Auditor of the extension API of the platform.
type Auditor = platformext.Auditor

// SecretBox is SecretBox of the extension API of the platform.
type SecretBox = platformext.SecretBox

// SecretStore is SecretStore of the extension API of the platform.
type SecretStore = platformext.SecretStore

// NewSecret is NewSecret of the extension API of the platform.
type NewSecret = platformext.NewSecret

// SecretUse is SecretUse of the extension API of the platform.
type SecretUse = platformext.SecretUse

// SettingsPanel is SettingsPanel of the extension API of the platform.
type SettingsPanel = platformext.SettingsPanel

// Panel is Panel of the extension API of the platform.
type Panel = platformext.Panel

// PanelSection is PanelSection of the extension API of the platform.
type PanelSection = platformext.PanelSection

// PanelField is PanelField of the extension API of the platform.
type PanelField = platformext.PanelField

// PanelTable is PanelTable of the extension API of the platform.
type PanelTable = platformext.PanelTable

// PanelTablePage is PanelTablePage of the extension API of the platform.
type PanelTablePage = platformext.PanelTablePage

// PanelRow is PanelRow of the extension API of the platform.
type PanelRow = platformext.PanelRow

// PanelAction is PanelAction of the extension API of the platform.
type PanelAction = platformext.PanelAction

// PanelInput is PanelInput of the extension API of the platform.
type PanelInput = platformext.PanelInput

// PanelInputField is PanelInputField of the extension API of the platform.
type PanelInputField = platformext.PanelInputField

// PanelOption is PanelOption of the extension API of the platform.
type PanelOption = platformext.PanelOption

// SIEM is SIEM of the extension API of the platform.
type SIEM = platformext.SIEM

// CertificateRequest is CertificateRequest of the extension API of the platform.
type CertificateRequest = platformext.CertificateRequest

// PKI is PKI of the extension API of the platform.
type PKI = platformext.PKI

// CAStatus is CAStatus of the extension API of the platform.
type CAStatus = platformext.CAStatus

// CAInstallResult is CAInstallResult of the extension API of the platform.
type CAInstallResult = platformext.CAInstallResult

// CAManager is CAManager of the extension API of the platform.
type CAManager = platformext.CAManager

// CACertificate is CACertificate of the extension API of the platform.
type CACertificate = platformext.CACertificate

// CARotationStatus is CARotationStatus of the extension API of the platform.
type CARotationStatus = platformext.CARotationStatus

// CARotator is CARotator of the extension API of the platform.
type CARotator = platformext.CARotator

// PostQuantumPKI is PostQuantumPKI of the extension API of the platform.
type PostQuantumPKI = platformext.PostQuantumPKI

// Values of LocalMFA and of the certificate requests.
const (
	LocalMFANever                   = platformext.LocalMFANever
	LocalMFAAlways                  = platformext.LocalMFAAlways
	LocalMFAFallback                = platformext.LocalMFAFallback
	CertificateUsageDocumentSigning = platformext.CertificateUsageDocumentSigning
)

// Errors of the identity functions.
var (
	ErrUsernameTaken     = platformext.ErrUsernameTaken
	ErrUserDisabled      = platformext.ErrUserDisabled
	ErrMFARequired       = platformext.ErrMFARequired
	ErrMFASetupRequired  = platformext.ErrMFASetupRequired
	ErrNotFederated      = platformext.ErrNotFederated
	ErrIdentityLinked    = platformext.ErrIdentityLinked
	ErrGroupNameTaken    = platformext.ErrGroupNameTaken
	ErrNotOwner          = platformext.ErrNotOwner
	ErrEmailAmbiguous    = platformext.ErrEmailAmbiguous
	ErrLinkNeedsApproval = platformext.ErrLinkNeedsApproval
	ErrLastSuperAdmin    = platformext.ErrLastSuperAdmin
)

// WithActor names who is acting for the changes made with ctx, for the
// audit log (for example "scim:corp"). Without it the actor is
// "ext:<module>".
func WithActor(ctx context.Context, actor string) context.Context {
	return platformext.WithActor(ctx, actor)
}

// ActorFromContext returns the actor set by WithActor, or "".
func ActorFromContext(ctx context.Context) string { return platformext.ActorFromContext(ctx) }

// StepUpDoneURL is where a step-up popup goes when the module is done:
// result is "done" or an error code. The web UI closes the popup and
// collects the step-up.
func StepUpDoneURL(result string) string { return platformext.StepUpDoneURL(result) }
