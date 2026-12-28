// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package exthost implements the server side of the extension API
// (pkg/ext): it gives each registered module a Host bound to its name.
package exthost

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lib/pq"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/hkdf"
	"google.golang.org/protobuf/types/known/timestamppb"

	platformpki "dev.vute.tech/Bor/platform/pki"
	"github.com/VuteTech/Bor/server/internal/api"
	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/pki"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/ext"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
)

// Deps are the server components the hosts are built on.
type Deps struct {
	Mux             *http.ServeMux
	AuthMiddleware  func(http.Handler) http.Handler
	Gate            *api.PermissionGate
	AuditMiddleware func(http.Handler) http.Handler

	DB         *database.DB
	Users      *database.UserRepository
	Identities *database.ExternalIdentityRepository
	Groups     *database.UserGroupRepository
	Members    *database.UserGroupMemberRepository

	Auth         *services.AuthService
	StepUp       *services.StepUpService
	AuditSvc     *services.AuditService
	AnonymizeIPs bool
	// SecretRoot is the server secret module SecretBox keys derive from.
	SecretRoot string
	// Keyring is the server's key-encryption key and SecretStore its
	// secrets manager; both are nil in tests that do not use them.
	Keyring     secrets.Sealer
	SecretStore *secrets.Store

	// SIEM forwards module messages with the audit log; nil when audit
	// forwarding is off.
	SIEM ext.SIEM
	// Agents acts on connected agents; nil in tests.
	Agents ext.Agents
	// ResyncGroups makes the nodes of node groups fetch their policies
	// again; nil in tests.
	ResyncGroups func(groupIDs ...string)
	// Cluster lets a module connect the server to others; nil in tests.
	Cluster ext.ClusterHost
	// CACert and CAKey are the server's certificate authority, for
	// certificates modules ask for through Host.PKI().
	CACert *x509.Certificate
	CAKey  crypto.Signer
	// PostQuantumCACert is the post-quantum CA the server issues from; nil
	// when that is off.
	PostQuantumCACert *x509.Certificate
	// CATrust is what the server trusts and tells agents to trust; nil
	// means the signing certificate alone and no CA rotation.
	CATrust *pki.TrustState
	// CATrustStats counts nodes by the CA certificates they hold; nil in
	// tests.
	CATrustStats func(ctx context.Context, bundleSHA string, issuers []string) (*database.CATrustStats, error)
	// Moves moves nodes to and from other servers; nil in tests.
	Moves ext.Moves
	// RequestMetadata asks every connected agent for a heartbeat, which is
	// how they pick up changed CA certificates; nil in tests.
	RequestMetadata func() int
	// CAManager re-certifies the CA; nil when that is unavailable.
	CAManager *platformpki.CAManager
	// ServerNames are the names and addresses of the server certificate
	// that the CA issues; nil when the certificate of the server comes
	// from elsewhere.
	ServerNames func() (dnsNames []string, ips []net.IP)
	// CALifetime is the validity of a new self-signed CA when a module
	// asks for the default.
	CALifetime time.Duration
	// CAAgentTrust and CAKeyStorage are reported in the CA status.
	CAAgentTrust string
	CAKeyStorage string
}

var moduleName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Init gives every module its Host and calls its Init, in order. Module
// names must be valid and unique.
func Init(ctx context.Context, deps *Deps, reg *Registry, modules []ext.Module) error {
	seen := make(map[string]bool)
	for _, m := range modules {
		name := m.Name()
		if !moduleName.MatchString(name) {
			return fmt.Errorf("extension module name %q is invalid", name)
		}
		if seen[name] {
			return fmt.Errorf("extension module %q registered twice", name)
		}
		seen[name] = true
		h := &host{name: name, deps: deps, reg: reg}
		if err := m.Init(ctx, h); err != nil {
			return fmt.Errorf("extension module %q: %w", name, err)
		}
	}
	return nil
}

// Stop tells every module that has work of its own to end it, in the
// reverse of the order they were started in, and waits for each. It
// returns when ctx ends at the latest: a module holds its Stop to that.
func Stop(ctx context.Context, modules []ext.Module) {
	for i := len(modules) - 1; i >= 0; i-- {
		stopper, ok := modules[i].(interface{ Stop(ctx context.Context) })
		if !ok {
			continue
		}
		stopper.Stop(ctx)
		if ctx.Err() != nil {
			log.Printf("Extension module %q did not stop in time", modules[i].Name())
		}
	}
}

// host is the Host of one module.
type host struct {
	name string
	deps *Deps
	reg  *Registry
}

func (h *host) prefix() string { return "/api/v1/ext/" + h.name + "/" }

func (h *host) checkPattern(pattern string) error {
	if !strings.HasPrefix(pattern, h.prefix()) || strings.ContainsAny(pattern, " \t{}") || strings.Contains(pattern, "..") {
		return fmt.Errorf("route %q must be a plain path under %s", pattern, h.prefix())
	}
	return nil
}

func (h *host) handle(pattern string, handler http.Handler) (err error) {
	if perr := h.checkPattern(pattern); perr != nil {
		return perr
	}
	defer func() {
		// ServeMux panics on a duplicate pattern; report it instead.
		if r := recover(); r != nil {
			err = fmt.Errorf("route %q: %v", pattern, r)
		}
	}()
	h.deps.Mux.Handle(pattern, handler)
	return nil
}

func (h *host) HandlePublic(pattern string, handler http.Handler) error {
	if err := h.handle(pattern, handler); err != nil {
		return err
	}
	// Public routes authenticate requests themselves (bearer tokens,
	// identity provider responses), never with the session cookie.
	api.ExemptFromCSRF(pattern)
	return nil
}

// signInLimit is the number of requests a minute that one address may send
// to the sign-in routes of all modules together.
const signInLimit = 30

// signInLimiter limits the routes of HandleSignIn, for all modules.
var signInLimiter = sync.OnceValue(func() func(http.Handler) http.Handler {
	return api.NewRateLimitMiddleware(signInLimit, time.Minute)
})

func (h *host) HandleSignIn(pattern string, handler http.Handler) error {
	return h.HandlePublic(pattern, signInLimiter()(handler))
}

func (h *host) HandleAdmin(pattern, resource, action string, handler http.Handler) error {
	if resource == "" || action == "" {
		return errors.New("admin routes need a resource and an action")
	}
	return h.handle(pattern, h.deps.AuthMiddleware(h.deps.Gate.Require(resource, action)(h.deps.AuditMiddleware(handler))))
}

func (h *host) RunMigrations(fsys fs.FS, dir string) error {
	return h.deps.DB.RunModuleMigrations(h.name, fsys, dir)
}

func (h *host) DB() *sql.DB { return h.deps.DB.DB }

func (h *host) RegisterSettingsPanel(p ext.SettingsPanel) error { //nolint:gocritic // hugeParam: as the interface has it
	if p.ID == "" || p.Title == "" {
		return errors.New("settings panel needs an ID and a title")
	}
	if (p.Resource == "") != (p.Action == "") {
		return errors.New("the permission of a settings panel needs a resource and an action")
	}
	if p.Resource == "" {
		p.Resource, p.Action = "settings", "manage"
	}
	if !strings.HasPrefix(p.DataURL, h.prefix()) {
		return fmt.Errorf("settings panel data URL must be under %s", h.prefix())
	}
	h.reg.mu.Lock()
	defer h.reg.mu.Unlock()
	for _, existing := range h.reg.panels {
		if existing.ID == p.ID {
			return fmt.Errorf("settings panel %q registered twice", p.ID)
		}
	}
	h.reg.panels = append(h.reg.panels, p)
	return nil
}

func (h *host) RequestUser(r *http.Request) (userID, username string) {
	if claims := api.GetUserFromContext(r.Context()); claims != nil {
		return claims.UserID, claims.Username
	}
	return "", ""
}

func (h *host) Identity() ext.Identity    { return &identity{deps: h.deps, module: h.name} }
func (h *host) Logins() ext.LoginRegistry { return &logins{reg: h.reg, prefix: h.prefix()} }
func (h *host) Audit() ext.Auditor        { return &auditor{deps: h.deps} }

func (h *host) HandleUser(pattern string, handler http.Handler) error {
	return h.handle(pattern, h.deps.AuthMiddleware(h.deps.Gate.Authenticated()(handler)))
}

func (h *host) Authorize(w http.ResponseWriter, r *http.Request, resource, action string, scoped bool) (ext.Scope, bool) {
	held, ok := api.Authorize(w, r, resource, action, scoped)
	return ext.Scope{Global: held.IsGlobal(), GroupIDs: held.GroupIDs()}, ok
}

func (h *host) Allowed(r *http.Request, resource, action string) bool {
	return api.HoldsGlobally(r, resource, action)
}

func (h *host) DenyOutOfScope(w http.ResponseWriter, r *http.Request, resource, action, objectID string) {
	api.DenyOutOfScope(w, r, resource, action, objectID)
}

func (h *host) RegisterScopableResource(resource string) error {
	if !moduleName.MatchString(strings.ReplaceAll(resource, "_", "-")) {
		return fmt.Errorf("invalid resource name %q", resource)
	}
	authz.RegisterScopable(resource)
	return nil
}

func (h *host) Moves() ext.Moves {
	if h.deps.Moves == nil {
		return noMoves{}
	}
	return h.deps.Moves
}

func (h *host) Agents() ext.Agents {
	if h.deps.Agents == nil {
		return noAgents{}
	}
	return h.deps.Agents
}

// noAgents is the agent control of a server without a policy hub (tests).
type noAgents struct{}

func (noAgents) Resync(string) bool { return false }

func (h *host) RegisterComplianceListener(l ext.ComplianceListener) error {
	if l == nil {
		return errors.New("nil compliance listener")
	}
	h.reg.mu.Lock()
	defer h.reg.mu.Unlock()
	h.reg.listeners = append(h.reg.listeners, l)
	return nil
}

func (h *host) RegisterMetrics(c prometheus.Collector) error {
	if c == nil {
		return errors.New("nil metrics collector")
	}
	h.reg.mu.Lock()
	defer h.reg.mu.Unlock()
	h.reg.collectors = append(h.reg.collectors, c)
	return nil
}

func (h *host) SIEM() ext.SIEM {
	if h.deps.SIEM == nil {
		return noSIEM{}
	}
	return h.deps.SIEM
}

// noSIEM is the SIEM of a server that does not forward its audit log.
type noSIEM struct{}

func (noSIEM) Format() string      { return "" }
func (noSIEM) Forward(string, int) {}

func (h *host) PKI() ext.PKI { return &pkiHost{deps: h.deps, module: h.name} }

// pkiHost issues certificates from the server CA for one module.
type pkiHost struct {
	deps   *Deps
	module string
}

func (p *pkiHost) CACertificatePEM() []byte {
	if p.deps.CATrust != nil {
		return p.deps.CATrust.AgentTrustPEM()
	}
	if p.deps.CACert == nil {
		return nil
	}
	return platformpki.EncodeCertPEM(p.deps.CACert)
}

var errNoCAManager = errors.New("ext: the certificate authority cannot be managed on this server")

func (p *pkiHost) CAStatus() (ext.CAStatus, error) {
	cert := p.deps.CACert
	if cert == nil || p.deps.CAManager == nil {
		return ext.CAStatus{}, errNoCAManager
	}
	st := ext.CAStatus{
		Subject:        cert.Subject.String(),
		Issuer:         cert.Issuer.String(),
		SelfSigned:     bytes.Equal(cert.RawSubject, cert.RawIssuer),
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
		SerialNumber:   cert.SerialNumber.Text(16),
		KeyAlgorithm:   platformpki.KeyAlgorithm(cert.PublicKey),
		KeyStorage:     p.deps.CAKeyStorage,
		AgentTrust:     p.deps.CAAgentTrust,
		RequestPending: fileExists(p.deps.CAManager.Store.RequestPath()),
	}
	onDisk, err := p.deps.CAManager.Current()
	if err != nil {
		return st, fmt.Errorf("ext: reading the CA certificate file: %w", err)
	}
	if onDisk == nil {
		return st, nil
	}
	if onDisk.Signing.Equal(cert) {
		for _, issuer := range onDisk.Issuers {
			st.Issuers = append(st.Issuers, issuer.Subject.String())
		}
		return st, nil
	}
	st.RestartRequired = true
	st.InstalledSubject = onDisk.Signing.Subject.String()
	st.InstalledIssuer = onDisk.Signing.Issuer.String()
	st.InstalledNotAfter = onDisk.Signing.NotAfter
	return st, nil
}

func (p *pkiHost) CreateCARequest(_ context.Context, commonName string) ([]byte, error) {
	if p.deps.CAManager == nil {
		return nil, errNoCAManager
	}
	if err := p.caKeyInUse(); err != nil {
		return nil, err
	}
	csrPEM, err := p.deps.CAManager.CreateRequest(commonName)
	if err != nil {
		return nil, err
	}
	log.Printf("ext: module %q created a certificate signing request for the CA key", p.module)
	return csrPEM, nil
}

func (p *pkiHost) InstallCACertificate(_ context.Context, bundlePEM []byte) (ext.CAInstallResult, error) {
	if p.deps.CAManager == nil {
		return ext.CAInstallResult{}, errNoCAManager
	}
	if err := p.caKeyInUse(); err != nil {
		return ext.CAInstallResult{}, err
	}
	if err := p.servesItsNames(bundlePEM); err != nil {
		return ext.CAInstallResult{}, err
	}
	res, err := p.deps.CAManager.Install(bundlePEM)
	if err != nil {
		return ext.CAInstallResult{}, err
	}
	signing := res.Chain.Signing
	for _, warning := range res.Warnings {
		log.Printf("ext: CA certificate %q: %s", signing.Subject, warning)
	}
	log.Printf("ext: module %q installed the CA certificate %q issued by %q; it takes effect at the next restart",
		p.module, signing.Subject, signing.Issuer)
	return ext.CAInstallResult{
		Subject:      signing.Subject.String(),
		Issuer:       signing.Issuer.String(),
		NotAfter:     signing.NotAfter,
		Issuers:      len(res.Chain.Issuers),
		Replaced:     res.Replaced,
		SameIdentity: res.SameIdentity,
		Warnings:     res.Warnings,
	}, nil
}

// errCAKeyReplaced says that the CA on disk has another key than the one
// the server runs with.
var errCAKeyReplaced = errors.New("ext: a new CA was activated and the server has not been restarted yet; restart it first")

// caKeyInUse checks that the CA certificate on disk belongs to the key
// this server runs with. After a new CA was activated the files hold the
// new key, while the server signs with the old one until it restarts: a
// request or a certificate for the old key would leave a certificate on
// disk that does not belong to the key next to it, and the server would
// not start again.
func (p *pkiHost) caKeyInUse() error {
	onDisk, err := p.deps.CAManager.Current()
	if err != nil {
		return fmt.Errorf("ext: reading the CA certificate file: %w", err)
	}
	if onDisk == nil || p.deps.CAManager.Key == nil {
		return nil
	}
	pub, ok := onDisk.Signing.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(p.deps.CAManager.Key.Public()) {
		return errCAKeyReplaced
	}
	return nil
}

// servesItsNames checks that the CA of bundlePEM may issue the certificate
// of this server. The server checks this when it starts and does not start
// with a CA whose name constraints leave its own names out, so such a
// certificate is refused before it is installed. A bundle that cannot be
// read is left to the install, which says why.
func (p *pkiHost) servesItsNames(bundlePEM []byte) error {
	if p.deps.ServerNames == nil {
		return nil
	}
	chain, err := platformpki.ParseCAChain(bundlePEM)
	if err != nil {
		return nil //nolint:nilerr // the install reports it
	}
	dnsNames, ips := p.deps.ServerNames()
	if err := chain.CheckServerNames(p.deps.CAManager.Key, dnsNames, ips); err != nil {
		return fmt.Errorf("this CA certificate cannot issue the certificate of the server: %w", err)
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

var _ ext.CAManager = (*pkiHost)(nil)

func (p *pkiHost) IssueCertificate(_ context.Context, req ext.CertificateRequest) ([]byte, error) {
	if p.deps.CACert == nil || p.deps.CAKey == nil {
		return nil, errors.New("ext: the certificate authority is not available")
	}
	if req.PublicKey == nil {
		return nil, errors.New("ext: a public key is required")
	}
	switch req.Usage {
	case ext.CertificateUsageDocumentSigning:
		certPEM, err := platformpki.IssueDocumentSigningCert(req.PublicKey, p.deps.CACert, p.deps.CAKey, req.CommonName, req.Validity)
		if err != nil {
			return nil, err
		}
		log.Printf("ext: module %q was issued a document signing certificate for %q", p.module, req.CommonName)
		return certPEM, nil
	default:
		return nil, fmt.Errorf("ext: unsupported certificate usage %q", req.Usage)
	}
}

func (h *host) Cluster() ext.ClusterHost { return h.deps.Cluster }

func (h *host) Secrets() ext.SecretBox {
	return &secretBox{
		key:      h.secretBoxKey(sha512.New384),
		previous: h.secretBoxKey(sha256.New),
	}
}

// secretBoxKey derives the key of the module's secret box with HKDF over
// the given hash. Values are sealed under the SHA-384 key; the SHA-256 key
// only opens what earlier releases sealed.
func (h *host) secretBoxKey(hashFunc func() hash.Hash) []byte {
	r := hkdf.New(hashFunc, []byte(h.deps.SecretRoot), []byte("bor-ext-secretbox-v1"), []byte("ext:"+h.name))
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		panic("hkdf: " + err.Error()) // only fails if output exceeds 255*HashLen
	}
	return key
}

func (h *host) SecretStore() ext.SecretStore {
	return &secretStore{deps: h.deps, module: h.name, box: h.Secrets()}
}

func (h *host) RegisterSecretUsers(f func(ctx context.Context) ([]ext.SecretUse, error)) error {
	if f == nil {
		return errors.New("ext: a source of secret uses is required")
	}
	if h.deps.SecretStore == nil {
		return nil
	}
	module := "ext:" + h.name
	h.deps.SecretStore.AddUsers(func(ctx context.Context) ([]secrets.Use, error) {
		uses, err := f(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]secrets.Use, 0, len(uses))
		for _, u := range uses {
			if id, ok := secrets.RefID(u.Ref); ok {
				out = append(out, secrets.Use{SecretID: id, Name: u.Name, Type: module})
			}
		}
		return out, nil
	})
	return nil
}

// ─── Identity ────────────────────────────────────────────────────────────

type identity struct {
	deps   *Deps
	module string
}

// auditChange records an account or privilege change made by the module.
// The actor is the module itself (or the actor it set with ext.WithActor):
// these changes follow from identity provider data, not from a request by a
// Bor user.
func (i *identity) auditChange(ctx context.Context, action, resourceType, resourceID string, details map[string]string) {
	actor := ext.ActorFromContext(ctx)
	if actor == "" {
		actor = "ext:" + i.module
	}
	(&auditor{deps: i.deps}).Record(ctx, nil, &ext.Event{
		Action: action, ResourceType: resourceType, ResourceID: resourceID,
		ActorUsername: actor, Success: true, Details: details,
	})
}

func toExt(u *models.User) *ext.User {
	out := &ext.User{
		ID: u.ID, Username: u.Username, Email: u.Email, FullName: u.FullName,
		Enabled: u.Enabled, DisabledCentrally: u.DisabledBy != "", Source: u.Source,
	}
	if u.FederationProvider != nil {
		out.FederationProvider = *u.FederationProvider
	}
	return out
}

func (i *identity) FindByExternalID(ctx context.Context, provider, subject string) (*ext.User, error) {
	userID, err := i.deps.Identities.FindUserID(ctx, provider, subject)
	if err != nil || userID == "" {
		return nil, err
	}
	u, err := i.deps.Users.GetByID(ctx, userID)
	if err != nil || u == nil {
		return nil, err
	}
	return toExt(u), nil
}

func (i *identity) CreateFederatedUser(ctx context.Context, connection, provider, subject string, attrs ext.UserAttributes) (*ext.User, error) {
	if strings.TrimSpace(attrs.Username) == "" || connection == "" || provider == "" || subject == "" {
		return nil, errors.New("ext: username, connection, provider and subject are required")
	}
	existing, err := i.deps.Users.GetByUsername(ctx, attrs.Username)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return nil, ext.ErrUsernameTaken
	}
	conn := connection
	u := &models.User{
		Username:           attrs.Username,
		Email:              attrs.Email,
		FullName:           attrs.FullName,
		Source:             models.SourceFederated,
		FederationProvider: &conn,
		Enabled:            true,
	}
	if err := i.deps.Users.Create(ctx, u); err != nil {
		var pqErr *pq.Error
		if errors.As(err, &pqErr) && pqErr.Code == "23505" {
			return nil, ext.ErrUsernameTaken
		}
		return nil, err
	}
	if err := i.deps.Identities.Link(ctx, provider, subject, u.ID); err != nil {
		_ = i.deps.Users.Delete(ctx, u.ID)
		return nil, err
	}
	i.auditChange(ctx, "user.create", "users", u.ID, map[string]string{
		"username": u.Username, "source": models.SourceFederated, "connection": connection,
	})
	return toExt(u), nil
}

func (i *identity) federatedUser(ctx context.Context, userID string) (*models.User, error) {
	u, err := i.deps.Users.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u == nil || u.Source != models.SourceFederated {
		return nil, ext.ErrNotFederated
	}
	return u, nil
}

func (i *identity) UpdateFederatedUser(ctx context.Context, userID string, attrs ext.UserAttributes) error {
	if _, err := i.federatedUser(ctx, userID); err != nil {
		return err
	}
	email, fullName := attrs.Email, attrs.FullName
	return i.deps.Users.Update(ctx, userID, &models.UpdateUserRequest{Email: &email, FullName: &fullName})
}

func (i *identity) SetEnabled(ctx context.Context, userID string, enabled bool) error {
	if _, err := i.federatedUser(ctx, userID); err != nil {
		return err
	}
	// UpdateUser keeps the last-Super-Admin guard and revokes tokens on
	// disable.
	if err := i.deps.Auth.UpdateUser(ctx, userID, &models.UpdateUserRequest{Enabled: &enabled}); err != nil {
		if errors.Is(err, services.ErrLastSuperAdmin) {
			return ext.ErrLastSuperAdmin
		}
		if errors.Is(err, services.ErrDisabledCentrally) {
			return ext.ErrUserDisabled
		}
		return err
	}
	i.auditChange(ctx, "user.update", "users", userID, map[string]string{"enabled": fmt.Sprint(enabled)})
	return nil
}

func (i *identity) RevokeSessions(ctx context.Context, userID string) error {
	if _, err := i.federatedUser(ctx, userID); err != nil {
		return err
	}
	return i.deps.Auth.InvalidateUserTokens(ctx, userID)
}

func (i *identity) UserGroupsByName(ctx context.Context) (map[string]string, error) {
	groups, err := i.deps.Groups.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(groups))
	for _, g := range groups {
		out[g.Name] = g.ID
	}
	return out, nil
}

func (i *identity) DirectoryGroups(ctx context.Context) (map[string][]string, error) {
	groups, err := i.deps.Groups.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, g := range groups {
		if g.ManagedBy != nil {
			continue // a provisioning connection decides on the members
		}
		for _, name := range g.DirectoryGroups {
			out[name] = append(out[name], g.ID)
		}
	}
	return out, nil
}

func (i *identity) SyncGroupMemberships(ctx context.Context, userID string, managed, wanted []string) error {
	current, err := i.deps.Members.ListByUserID(ctx, userID)
	if err != nil {
		return err
	}
	memberIDByGroup := make(map[string]string, len(current))
	groupByMemberID := make(map[string]string, len(current))
	for _, m := range current {
		memberIDByGroup[m.GroupID] = m.ID
		groupByMemberID[m.ID] = m.GroupID
	}
	// Groups owned by provisioning (SCIM) have a single writer: their owner.
	managed, wanted, err = i.dropOwnedGroups(ctx, managed, wanted)
	if err != nil {
		return err
	}
	add, remove, err := planMembership(managed, wanted, memberIDByGroup)
	if err != nil {
		return err
	}
	for _, groupID := range add {
		if err := i.deps.Members.Create(ctx, &models.UserGroupMember{GroupID: groupID, UserID: userID}); err != nil {
			return err
		}
		i.auditChange(ctx, "user_group.member_add", "user-groups", groupID, map[string]string{"user_id": userID})
	}
	for _, memberID := range remove {
		if err := i.deps.Members.Delete(ctx, memberID); err != nil {
			return err
		}
		i.auditChange(ctx, "user_group.member_remove", "user-groups", groupByMemberID[memberID], map[string]string{"user_id": userID})
	}
	return nil
}

// dropOwnedGroups removes managed groups (ext.Identity.CreateManagedGroup)
// from login-time group sync.
func (i *identity) dropOwnedGroups(ctx context.Context, managed, wanted []string) (keptManaged, keptWanted []string, err error) {
	owned := make(map[string]bool)
	for _, id := range managed {
		g, gErr := i.deps.Groups.GetByID(ctx, id)
		if gErr != nil {
			return nil, nil, gErr
		}
		if g != nil && g.ManagedBy != nil {
			owned[id] = true
			continue
		}
		keptManaged = append(keptManaged, id)
	}
	for _, id := range wanted {
		if !owned[id] {
			keptWanted = append(keptWanted, id)
		}
	}
	return keptManaged, keptWanted, nil
}

// planMembership returns the managed groups to join and the membership IDs
// to remove so that, among managed, the user is in exactly wanted. current
// maps group ID to membership ID. wanted must be a subset of managed.
func planMembership(managed, wanted []string, current map[string]string) (add, remove []string, err error) {
	isManaged := make(map[string]bool, len(managed))
	for _, g := range managed {
		isManaged[g] = true
	}
	isWanted := make(map[string]bool, len(wanted))
	for _, g := range wanted {
		if !isManaged[g] {
			return nil, nil, fmt.Errorf("ext: group %s is wanted but not managed", g)
		}
		isWanted[g] = true
	}
	for _, g := range managed {
		memberID, has := current[g]
		switch {
		case isWanted[g] && !has:
			add = append(add, g)
		case !isWanted[g] && has:
			remove = append(remove, memberID)
		}
	}
	sort.Strings(add)
	sort.Strings(remove)
	return add, remove, nil
}

// LocalMFAContinueURL is where the browser finishes a federated sign-in
// that needs a Bor second factor: the login page resumes it.
const LocalMFAContinueURL = "/?sso_continue=mfa"

func (i *identity) StartSession(w http.ResponseWriter, r *http.Request, userID string, ac ext.AuthContext) (string, error) { //nolint:gocritic // signature fixed by ext.Identity
	ctx := r.Context()
	u, err := i.federatedUser(ctx, userID)
	if err != nil {
		return "", err
	}
	if !u.Enabled {
		i.auditLogin(r, u, &ac, false, "account disabled")
		return "", ext.ErrUserDisabled
	}
	// A new account, or a new identity of one, may not be disabled yet.
	blocked, err := i.deps.Users.IsBlocked(ctx, u.ID)
	if err != nil {
		return "", err
	}
	if blocked {
		i.auditLogin(r, u, &ac, false, "account disabled at the central server")
		return "", ext.ErrUserDisabled
	}
	methods, err := i.deps.Auth.UserMFAMethods(ctx, u.ID)
	if err != nil {
		return "", err
	}
	switch decideMFA(&ac, i.deps.Auth.MFARequiredByPolicy(ctx), len(methods) > 0) {
	case mfaRefuseIDP:
		i.auditLogin(r, u, &ac, false, "identity provider did not assert MFA")
		return "", ext.ErrMFARequired
	case mfaRefuseSetup:
		if !i.deps.Auth.MFAEnrollmentPossible(ctx) {
			i.auditLogin(r, u, &ac, false, "no Bor second factor is set up")
			return "", ext.ErrMFASetupRequired
		}
		// The user sets up a Bor second factor on the login page.
		fallthrough
	case mfaAskLocal:
		token, tErr := i.deps.Auth.FederatedSessionToken(u, ac.Method, ac.Connection)
		if tErr != nil {
			return "", tErr
		}
		api.SetPendingLoginCookie(w, token)
		if ac.IdentityProvider != "" && ac.Subject != "" {
			_ = i.deps.Identities.TouchLogin(ctx, ac.IdentityProvider, ac.Subject)
		}
		return LocalMFAContinueURL, nil
	}

	resp, err := i.deps.Auth.IssueTokenByUserID(ctx, u.ID)
	if err != nil {
		return "", err
	}
	api.SetSessionCookie(w, resp.Token, i.deps.Auth.TokenLifetime())
	api.SetCSRFCookie(w)
	if refresh, rErr := i.deps.Auth.GenerateRefreshToken(&resp.User); rErr == nil {
		api.SetRefreshCookie(w, refresh, i.deps.Auth.RefreshLifetimeSeconds())
	}
	if ac.IdentityProvider != "" && ac.Subject != "" {
		_ = i.deps.Identities.TouchLogin(ctx, ac.IdentityProvider, ac.Subject)
	}
	i.auditLogin(r, u, &ac, true, "")
	return "", nil
}

// CompleteStepUp implements ext.Identity.
func (i *identity) CompleteStepUp(w http.ResponseWriter, r *http.Request, userID, purpose string, ac ext.AuthContext) error { //nolint:gocritic // signature fixed by ext.Identity
	ctx := r.Context()
	u, err := i.federatedUser(ctx, userID)
	if err != nil {
		return err
	}
	if !u.Enabled {
		return ext.ErrUserDisabled
	}
	if i.deps.StepUp == nil {
		return errors.New("ext: step-up is not available")
	}
	// The identity provider's MFA counts as the second factor unless the
	// connection wants Bor's own; the user is asked for it on collection.
	factorDone := ac.MFA && ac.LocalMFA != ext.LocalMFAAlways
	pending, err := i.deps.StepUp.HoldFederated(u.ID, purpose, factorDone)
	if err != nil {
		return err
	}
	api.SetPendingStepUpCookie(w, pending)
	(&auditor{deps: i.deps}).Record(ctx, r, &ext.Event{
		Action: "auth.step_up.reauthenticate", ResourceType: "auth", ResourceID: u.Username,
		ActorUserID: u.ID, ActorUsername: u.Username, Success: true,
		Details: map[string]string{
			"purpose": purpose, "method": ac.Method, "connection": ac.Connection,
			"mfa": fmt.Sprint(factorDone),
		},
	})
	return nil
}

type mfaDecision int

const (
	mfaStart       mfaDecision = iota // start the session
	mfaAskLocal                       // ask for the user's Bor second factor
	mfaRefuseIDP                      // refuse: MFA required, the IdP did not provide it
	mfaRefuseSetup                    // refuse: MFA required, no Bor factor set up
)

// decideMFA applies ac.LocalMFA. required is the server's MFA policy and
// hasLocal reports whether the user has a Bor second factor.
func decideMFA(ac *ext.AuthContext, required, hasLocal bool) mfaDecision {
	switch ac.LocalMFA {
	case ext.LocalMFAAlways, ext.LocalMFAFallback:
		if ac.LocalMFA == ext.LocalMFAFallback && ac.MFA {
			return mfaStart
		}
		if hasLocal {
			return mfaAskLocal
		}
		if required {
			return mfaRefuseSetup
		}
		return mfaStart
	default:
		if required && !ac.MFA {
			return mfaRefuseIDP
		}
		return mfaStart
	}
}

func (i *identity) auditLogin(r *http.Request, u *models.User, ac *ext.AuthContext, ok bool, reason string) {
	details := map[string]string{"method": ac.Method, "connection": ac.Connection, "mfa": fmt.Sprint(ac.MFA)}
	if reason != "" {
		details["reason"] = reason
	}
	(&auditor{deps: i.deps}).Record(r.Context(), r, &ext.Event{
		Action: "auth.login", ResourceType: "auth", ResourceID: u.Username,
		ActorUserID: u.ID, ActorUsername: u.Username, Success: ok, Details: details,
	})
}

// ─── Login registry ──────────────────────────────────────────────────────

// Registry holds the login methods and account claims of all modules. The
// login flow and the public configuration endpoint read it.
type Registry struct {
	mu      sync.RWMutex
	methods []ext.LoginMethod
	claims  map[string]func(username string) string
	stepUps map[string]func(username, purpose string) string
	logouts map[string]string
	panels  []ext.SettingsPanel
	// listeners are told about every reported compliance result.
	listeners []ext.ComplianceListener
	// collectors are added to the Prometheus metrics endpoint.
	collectors []prometheus.Collector
}

// Collectors returns the metrics collectors the modules registered.
func (reg *Registry) Collectors() []prometheus.Collector {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	return append([]prometheus.Collector(nil), reg.collectors...)
}

// HasComplianceListeners reports whether a module listens to compliance
// results, so the caller can skip preparing a change nobody receives.
func (reg *Registry) HasComplianceListeners() bool {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	return len(reg.listeners) > 0
}

// ComplianceReported tells every listening module about c.
func (reg *Registry) ComplianceReported(ctx context.Context, c *ext.ComplianceChange) {
	reg.mu.RLock()
	listeners := append([]ext.ComplianceListener(nil), reg.listeners...)
	reg.mu.RUnlock()
	for _, l := range listeners {
		l.ComplianceReported(ctx, c)
	}
}

// NewRegistry creates an empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		claims:  make(map[string]func(string) string),
		stepUps: make(map[string]func(string, string) string),
		logouts: make(map[string]string),
	}
}

// ResolveLogout returns where an account of federationProvider goes after
// logging out of Bor.
func (reg *Registry) ResolveLogout(federationProvider string) (string, bool) {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	url, ok := reg.logouts[federationProvider]
	return url, ok
}

func (reg *Registry) visiblePanels(allowed func(resource, action string) bool) []map[string]string {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	out := make([]map[string]string, 0, len(reg.panels))
	for _, p := range reg.panels {
		if allowed(p.Resource, p.Action) {
			out = append(out, map[string]string{"id": p.ID, "title": p.Title, "data_url": p.DataURL})
		}
	}
	return out
}

// Panels serves GET /api/v1/ext-panels: the modules' settings panels the
// user may see.
func (reg *Registry) Panels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	out := reg.visiblePanels(func(resource, action string) bool { return api.HoldsGlobally(r, resource, action) })
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// ResolveStepUp returns where an account of federationProvider
// re-authenticates for purpose.
func (reg *Registry) ResolveStepUp(federationProvider, username, purpose string) (string, bool) {
	reg.mu.RLock()
	start, ok := reg.stepUps[federationProvider]
	reg.mu.RUnlock()
	if !ok {
		return "", false
	}
	url := start(username, purpose)
	return url, url != ""
}

// Resolve returns where an account of federationProvider signs in.
func (reg *Registry) Resolve(federationProvider, username string) (string, bool) {
	reg.mu.RLock()
	start, ok := reg.claims[federationProvider]
	reg.mu.RUnlock()
	if !ok {
		return "", false
	}
	url := start(username)
	return url, url != ""
}

// Methods returns the currently enabled login methods, in registration
// order.
func (reg *Registry) Methods() []models.LoginMethodInfo {
	reg.mu.RLock()
	defer reg.mu.RUnlock()
	out := make([]models.LoginMethodInfo, 0, len(reg.methods))
	for _, m := range reg.methods {
		if m.Enabled == nil || m.Enabled() {
			out = append(out, models.LoginMethodInfo{ID: m.ID, DisplayName: m.DisplayName, StartURL: m.StartURL})
		}
	}
	return out
}

type logins struct {
	reg    *Registry
	prefix string
}

func (l *logins) Register(m ext.LoginMethod) error {
	if m.ID == "" || m.DisplayName == "" {
		return errors.New("login method needs an ID and a display name")
	}
	if !strings.HasPrefix(m.StartURL, l.prefix) {
		return fmt.Errorf("login method start URL must be under %s", l.prefix)
	}
	l.reg.mu.Lock()
	defer l.reg.mu.Unlock()
	for _, existing := range l.reg.methods {
		if existing.ID == m.ID {
			return fmt.Errorf("login method %q registered twice", m.ID)
		}
	}
	l.reg.methods = append(l.reg.methods, m)
	return nil
}

func (l *logins) ClaimAccounts(federationProvider string, startURL func(string) string) error {
	if federationProvider == "" || startURL == nil {
		return errors.New("claim needs a federation provider and a start URL")
	}
	l.reg.mu.Lock()
	defer l.reg.mu.Unlock()
	if _, taken := l.reg.claims[federationProvider]; taken {
		return fmt.Errorf("accounts of %q are already claimed", federationProvider)
	}
	prefix := l.prefix
	l.reg.claims[federationProvider] = func(username string) string {
		u := startURL(username)
		if !strings.HasPrefix(u, prefix) {
			return "" // never redirect outside the module's routes
		}
		return u
	}
	return nil
}

func (l *logins) ClaimLogout(federationProvider, logoutURL string) error {
	if federationProvider == "" || !strings.HasPrefix(logoutURL, l.prefix) {
		return fmt.Errorf("logout claim needs a federation provider and a URL under %s", l.prefix)
	}
	l.reg.mu.Lock()
	defer l.reg.mu.Unlock()
	if _, taken := l.reg.logouts[federationProvider]; taken {
		return fmt.Errorf("logout of %q is already claimed", federationProvider)
	}
	l.reg.logouts[federationProvider] = logoutURL
	return nil
}

func (l *logins) ClaimStepUp(federationProvider string, startURL func(string, string) string) error {
	if federationProvider == "" || startURL == nil {
		return errors.New("step-up claim needs a federation provider and a start URL")
	}
	l.reg.mu.Lock()
	defer l.reg.mu.Unlock()
	if _, taken := l.reg.stepUps[federationProvider]; taken {
		return fmt.Errorf("step-up of %q is already claimed", federationProvider)
	}
	prefix := l.prefix
	l.reg.stepUps[federationProvider] = func(username, purpose string) string {
		u := startURL(username, purpose)
		if !strings.HasPrefix(u, prefix) {
			return ""
		}
		return u
	}
	return nil
}

// ─── Audit ───────────────────────────────────────────────────────────────

type auditor struct{ deps *Deps }

func (a *auditor) Record(ctx context.Context, r *http.Request, e *ext.Event) {
	if a.deps.AuditSvc == nil {
		return
	}
	details, _ := json.Marshal(e.Details)
	outcome := auditpb.Outcome_OUTCOME_SUCCESS
	if !e.Success {
		outcome = auditpb.Outcome_OUTCOME_FAILURE
	}
	ev := &auditpb.AuditEvent{
		OccurredAt: timestamppb.Now(),
		Actor:      &auditpb.Actor{UserId: e.ActorUserID, Username: e.ActorUsername},
		Action:     e.Action,
		Resource:   &auditpb.Resource{Type: e.ResourceType, Id: e.ResourceID},
		Outcome:    outcome,
		Payload: &auditpb.AuditEvent_HttpChange{
			HttpChange: &auditpb.HttpPayload{BodyJson: string(details)},
		},
	}
	if r != nil {
		ev.SrcIp = api.AuditClientIP(r, a.deps.AnonymizeIPs)
		ev.GetHttpChange().Method = r.Method
		ev.GetHttpChange().Path = r.URL.Path
	}
	a.deps.AuditSvc.Emit(ctx, ev)
}

// ─── Secrets ─────────────────────────────────────────────────────────────

// secretBox seals values under key. previous, when set, is the key of
// earlier releases and only opens values.
type secretBox struct{ key, previous []byte }

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *secretBox) Seal(plaintext []byte) (string, error) {
	gcm, err := aesGCM(s.key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(gcm.Seal(nonce, nonce, plaintext, nil)), nil
}

func (s *secretBox) Open(sealed string) ([]byte, error) {
	plaintext, _, err := s.open(sealed)
	return plaintext, err
}

// open also reports whether the value was sealed under the current key.
func (s *secretBox) open(sealed string) (plaintext []byte, current bool, err error) {
	data, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		return nil, false, errors.New("ext: malformed sealed value")
	}
	for i, key := range [][]byte{s.key, s.previous} {
		if key == nil {
			continue
		}
		gcm, gerr := aesGCM(key)
		if gerr != nil {
			return nil, false, gerr
		}
		if len(data) < gcm.NonceSize() {
			return nil, false, errors.New("ext: malformed sealed value")
		}
		plaintext, err = gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], nil)
		if err == nil {
			return plaintext, i == 0, nil
		}
	}
	return nil, false, err
}

// secretStore is the secrets manager of one module.
type secretStore struct {
	deps   *Deps
	module string
	box    ext.SecretBox
}

const (
	// protectedPrefix marks data protected by the key-encryption key:
	// kek1:<key id>:<wrapped data key>:<ciphertext>.
	protectedPrefix = "kek1:"
	// protectedAAD separates module data from everything else the
	// key-encryption key protects.
	protectedAAD = "bor-ext-v1"
)

func (s *secretStore) keyringReady() bool {
	return s.deps.Keyring != nil && s.deps.Keyring.Configured()
}

func (s *secretStore) Protect(plaintext []byte, binding string) (string, error) {
	if !s.keyringReady() {
		return s.box.Seal(plaintext)
	}
	wrapped, ct, kekID, err := s.deps.Keyring.Seal(plaintext, protectedAAD, s.module, binding)
	if err != nil {
		return "", err
	}
	if strings.Contains(kekID, ":") {
		return "", errors.New("ext: the id of the key-encryption key must not contain a colon")
	}
	enc := base64.RawStdEncoding
	return protectedPrefix + kekID + ":" + enc.EncodeToString(wrapped) + ":" + enc.EncodeToString(ct), nil
}

func (s *secretStore) Unprotect(protected, binding string) (plaintext []byte, current bool, err error) {
	if !strings.HasPrefix(protected, protectedPrefix) {
		sealedCurrent := true
		if box, ok := s.box.(*secretBox); ok {
			plaintext, sealedCurrent, err = box.open(protected)
		} else {
			plaintext, err = s.box.Open(protected)
		}
		return plaintext, sealedCurrent && !s.keyringReady(), err
	}
	if !s.keyringReady() {
		return nil, false, errors.New("ext: the value is protected by the key-encryption key, which is not configured")
	}
	parts := strings.Split(strings.TrimPrefix(protected, protectedPrefix), ":")
	if len(parts) != 3 {
		return nil, false, errors.New("ext: malformed protected value")
	}
	enc := base64.RawStdEncoding
	wrapped, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, false, errors.New("ext: malformed protected value")
	}
	ct, err := enc.DecodeString(parts[2])
	if err != nil {
		return nil, false, errors.New("ext: malformed protected value")
	}
	plaintext, err = s.deps.Keyring.Open(wrapped, ct, parts[0], protectedAAD, s.module, binding)
	if err != nil {
		return nil, false, err
	}
	return plaintext, parts[0] == s.deps.Keyring.KEKID(), nil
}

func (s *secretStore) Available(ctx context.Context) bool {
	st := s.deps.SecretStore
	if st == nil {
		return false
	}
	return st.Health(ctx)[st.DefaultBackend()] == ""
}

func (s *secretStore) IsReference(v string) bool { return secrets.IsRef(v) }

var errNoSecretStore = errors.New("ext: the secrets manager is not available")

func (s *secretStore) access(actor string) secrets.Access {
	if actor == "" {
		actor = "ext:" + s.module
	}
	return secrets.System(actor)
}

func (s *secretStore) id(ref string) (string, error) {
	if s.deps.SecretStore == nil {
		return "", errNoSecretStore
	}
	id, ok := secrets.RefID(ref)
	if !ok {
		return "", errors.New("ext: not a reference to a secret")
	}
	return id, nil
}

func (s *secretStore) Usable(r *http.Request, ref string) error {
	id, err := s.id(ref)
	if err != nil {
		return err
	}
	rec, err := s.deps.SecretStore.Get(r.Context(), api.SecretAccess(r, "secret", "view"), id)
	if err != nil {
		return err
	}
	if rec.Scoped {
		return errors.New("a secret that is limited to node groups cannot be used here")
	}
	return nil
}

func (s *secretStore) Create(ctx context.Context, in *ext.NewSecret) (string, error) {
	if s.deps.SecretStore == nil {
		return "", errNoSecretStore
	}
	if in == nil {
		return "", errors.New("ext: a secret is required")
	}
	name := in.Name
	for attempt := 0; ; attempt++ {
		rec, err := s.deps.SecretStore.Create(ctx, s.access(in.Actor), &secrets.CreateInput{
			ID: in.ID, Kind: in.Kind, Name: name, Description: in.Description,
			// The store keeps its own copy: the caller may wipe its value.
			Value: secrets.NewValueBytes(bytes.Clone(in.Value)),
		})
		if err == nil {
			return secrets.Ref(rec.ID), nil
		}
		if !errors.Is(err, secrets.ErrNameTaken) || attempt >= 5 {
			return "", err
		}
		// The name is in use: number the newer secret.
		suffix := make([]byte, 2)
		if _, rerr := rand.Read(suffix); rerr != nil {
			return "", rerr
		}
		name = fmt.Sprintf("%s (%x)", in.Name, suffix)
	}
}

func (s *secretStore) Replace(ctx context.Context, ref string, value []byte, actor string) error {
	id, err := s.id(ref)
	if err != nil {
		return err
	}
	_, err = s.deps.SecretStore.Replace(ctx, s.access(actor), id, secrets.NewValueBytes(bytes.Clone(value)))
	return err
}

func (s *secretStore) Delete(ctx context.Context, ref, actor string) error {
	id, err := s.id(ref)
	if err != nil {
		return err
	}
	return s.deps.SecretStore.Delete(ctx, s.access(actor), id)
}

func (s *secretStore) Resolve(ctx context.Context, ref string) ([]byte, error) {
	id, err := s.id(ref)
	if err != nil {
		return nil, err
	}
	v, err := s.deps.SecretStore.ResolveInternal(ctx, id)
	if err != nil {
		return nil, err
	}
	return v.Reveal(), nil
}
