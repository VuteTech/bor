// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package exthost implements the server side of the extension API
// (pkg/ext): it gives each registered module a Host bound to its name.
//
// What every product gives its modules is the host of the shared platform.
// This package adds what is Bor's: agents, moving nodes, sharing with other
// servers, compliance results and the certificate authority that agents
// trust.
package exthost

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	platform "dev.vute.tech/Bor/platform/exthost"
	platformpki "dev.vute.tech/Bor/platform/pki"

	"github.com/VuteTech/Bor/server/internal/api"
	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/pki"
	"github.com/VuteTech/Bor/server/internal/product"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/ext"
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

	baseOnce sync.Once
	baseDeps *platform.Deps
}

// base gives the host of the platform what it is built on.
func (d *Deps) base() *platform.Deps {
	d.baseOnce.Do(func() {
		d.baseDeps = &platform.Deps{
			Product:         product.Brand,
			Rules:           authz.Rules(),
			GroupNoun:       "node group",
			Mux:             d.Mux,
			AuthMiddleware:  d.AuthMiddleware,
			Gate:            d.Gate,
			AuditMiddleware: d.AuditMiddleware,
			DB:              d.DB,
			Users:           d.Users,
			Identities:      d.Identities,
			Groups:          d.Groups,
			Members:         d.Members,
			Auth:            d.Auth,
			StepUp:          d.StepUp,
			AnonymizeIPs:    d.AnonymizeIPs,
			SecretRoot:      d.SecretRoot,
			Keyring:         d.Keyring,
			SecretStore:     d.SecretStore,
			SIEM:            d.SIEM,
			PKI:             func(module string) ext.PKI { return &pkiHost{deps: d, module: module} },
		}
		if d.AuditSvc != nil {
			d.baseDeps.Audit = d.AuditSvc
		}
	})
	return d.baseDeps
}

// Registry holds what the modules registered: login methods, account
// claims, settings panels, metrics and the listeners of compliance results.
type Registry struct {
	*platform.Registry

	mu sync.RWMutex
	// listeners are told about every reported compliance result.
	listeners []ext.ComplianceListener
}

// NewRegistry creates an empty Registry.
func NewRegistry() *Registry { return &Registry{Registry: platform.NewRegistry()} }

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

// Init gives every module its Host and calls its Init, in order. Module
// names must be valid and unique.
func Init(ctx context.Context, deps *Deps, reg *Registry, modules []ext.Module) error {
	return platform.Init(ctx, modules, func(name string) (ext.Host, error) { return newHost(deps, reg, name) })
}

// Stop tells every module that has work of its own to end it, in the
// reverse of the order they were started in, and waits for each. It
// returns when ctx ends at the latest: a module holds its Stop to that.
func Stop(ctx context.Context, modules []ext.Module) { platform.Stop(ctx, modules) }

// host is the Host of one module.
type host struct {
	*platform.Host
	name string
	deps *Deps
	reg  *Registry
}

// newHost returns the host of the module with the name.
func newHost(deps *Deps, reg *Registry, name string) (*host, error) {
	if reg == nil {
		reg = NewRegistry()
	}
	base, err := platform.New(deps.base(), reg.Registry, name)
	if err != nil {
		return nil, err
	}
	return &host{Host: base, name: name, deps: deps, reg: reg}, nil
}

// moduleSecretStore returns the secret store of a part of the server that
// keeps its secrets as a module does. The name is a constant of the caller.
func moduleSecretStore(deps *Deps, name string) ext.SecretStore {
	h, err := newHost(deps, nil, name)
	if err != nil {
		panic(err) // a programming error: the name is fixed in the code
	}
	return h.SecretStore()
}

// LocalMFAContinueURL is where the browser goes after a federated sign-in
// that needs a second factor of Bor: the login page resumes it.
const LocalMFAContinueURL = platform.LocalMFAContinueURL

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

func (h *host) Cluster() ext.ClusterHost { return h.deps.Cluster }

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
