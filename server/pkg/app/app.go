// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package app is the Bor server: it loads configuration, prepares the
// database, PKI and services, and serves the web UI, REST API and agent gRPC
// endpoints until it receives a termination signal. The community binary
// (cmd/server) calls Run with the community edition; other distributions
// call it with their own edition.
package app

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	platformaudit "dev.vute.tech/Bor/platform/audit"
	"dev.vute.tech/Bor/platform/outboundtls"
	platformpki "dev.vute.tech/Bor/platform/pki"
	"dev.vute.tech/Bor/platform/proxyproto"
	"dev.vute.tech/Bor/platform/ratelimit"
	platformtls "dev.vute.tech/Bor/platform/tlsprofile"
	"dev.vute.tech/Bor/platform/userdb"
	"github.com/VuteTech/Bor/server/internal/api"
	auditevent "github.com/VuteTech/Bor/server/internal/audit"
	"github.com/VuteTech/Bor/server/internal/authz"
	"github.com/VuteTech/Bor/server/internal/config"
	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/internal/escrow"
	"github.com/VuteTech/Bor/server/internal/exthost"
	"github.com/VuteTech/Bor/server/internal/flatpakcatalog"
	grpcserver "github.com/VuteTech/Bor/server/internal/grpc"
	"github.com/VuteTech/Bor/server/internal/metrics"
	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/pki"
	"github.com/VuteTech/Bor/server/internal/policysecret"
	"github.com/VuteTech/Bor/server/internal/product"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/services"
	"github.com/VuteTech/Bor/server/pkg/cryptoinventory"
	"github.com/VuteTech/Bor/server/pkg/edition"
	"github.com/VuteTech/Bor/server/pkg/ext"
	auditpb "github.com/VuteTech/Bor/server/pkg/grpc/audit"
	enrollpb "github.com/VuteTech/Bor/server/pkg/grpc/enrollment"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"github.com/VuteTech/Bor/server/pkg/tlsprofile"
	"github.com/VuteTech/Bor/server/web"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// agentMaxConnectionAge is how long a connection to the agent port may
// live. Agents reconnect at least this often, so the TLS handshake (and the
// certificate checks with it) happens again: a renewed agent certificate is
// taken into use and an expired one cannot keep an old connection.
const agentMaxConnectionAge = 24 * time.Hour

// grpcHardeningOptions returns DoS-mitigation server options shared by both
// gRPC servers: bounded concurrent streams and message size.
func grpcHardeningOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.MaxConcurrentStreams(256),
		grpc.MaxRecvMsgSize(8 * 1024 * 1024), // 8 MiB
	}
}

// newAgentGRPCServer returns the gRPC server of the agent port. It
// terminates TLS itself and has to be started with Serve on a TCP listener:
// grpc-go applies keepalive enforcement, dead-connection cleanup and the
// connection age only on its own HTTP/2 transport, not when the server is
// mounted in net/http through ServeHTTP.
func newAgentGRPCServer(tlsConfig *tls.Config, maxAge time.Duration, opts ...grpc.ServerOption) *grpc.Server {
	base := append(grpcHardeningOptions(),
		grpc.Creds(credentials.NewTLS(tlsConfig)),
		// A client that does not finish the handshake is dropped.
		grpc.ConnectionTimeout(10*time.Second),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             10 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    1 * time.Hour,
			Timeout: 20 * time.Second,
			// Open streams get a minute to finish; grpc-go spreads the
			// age by 10 % so agents do not reconnect all at once.
			MaxConnectionAge:      maxAge,
			MaxConnectionAgeGrace: time.Minute,
		}),
	)
	return grpc.NewServer(append(base, opts...)...)
}

// stopGRPC stops a gRPC server, giving open calls the time left in ctx.
// The policy streams of agents never end on their own, so a graceful stop
// alone would wait for ever.
func stopGRPC(ctx context.Context, srv *grpc.Server) {
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		srv.Stop()
	}
}

// Options configures Run.
type Options struct {
	// Version is reported in logs, the UI and /api/v1/version.
	Version string
	// Edition selects the optional features the server runs with; nil means
	// the community edition (no optional features).
	Edition edition.Edition
	// Extensions are optional modules (login methods, routes, storage)
	// initialized at startup; see pkg/ext. The community edition has none.
	Extensions []ext.Module
}

// Run starts the server and blocks until it receives SIGINT or SIGTERM,
// then shuts down gracefully. Startup failures are fatal (the process
// exits), as for any server binary.
func Run(opts Options) {
	version := opts.Version
	if version == "" {
		version = "dev"
	}
	ed := opts.Edition
	if ed == nil {
		ed = edition.Community{}
	}
	// Consulted per request, so an edition can change what it enables at
	// runtime (for example when a license expires).
	nodeGroupScopes := func() bool { return ed.Enabled(edition.NodeGroupScopedRBAC) }

	log.Printf("Bor Policy Management Server %s (%s edition)", version, ed.Name())

	// Initialize configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}
	// Before any integration builds its TLS configuration.
	outboundtls.SetStrict(cfg.Security.CryptoStrictOutbound)
	if cfg.Security.CryptoStrictOutbound {
		log.Println("Strict outbound cryptography is on: connections to other services require TLS 1.3 with post-quantum key exchange")
	}

	// ─── Internal CA for agent mTLS (must be created first so it can
	//     sign the UI cert when auto-generating) ──────────────────────────
	var caCert *x509.Certificate
	var caKey crypto.Signer
	var caCertFile string // retained for LoadCAChain below

	// A signing request without a certificate means the operator is having
	// the CA certified by an external authority. Starting now would put a
	// self-signed CA in its place.
	caFiles := caStore(cfg)
	if caFiles.RequestPending() {
		//nolint:gosec // G706: the paths come from the administrator's configuration
		log.Fatalf("A certificate signing request for the CA is pending (%s) and no CA certificate is installed. "+
			"Install the certificate the authority issued with '%s ca import -in <file>', "+
			"or remove the request file to start with a self-signed CA",
			caFiles.RequestPath(), os.Args[0])
	}

	if cfg.CA.PKCS11.IsConfigured() {
		// PKCS#11 HSM path: the CA private key lives in the hardware security
		// module. The CA certificate is still stored on disk so that agents can
		// fetch and verify it. EnsureCAWithHSM creates the cert if missing.
		caCertFile = cfg.CA.CertFile
		if caCertFile == "" {
			caCertFile = filepath.Join(cfg.CA.AutogenDir, "ca.crt")
		}
		log.Printf("Loading CA key from PKCS#11 HSM (token=%q key=%q)",
			cfg.CA.PKCS11.TokenLabel, cfg.CA.PKCS11.KeyLabel)
		caCert, caKey, err = platformpki.EnsureCAWithHSM(product.Brand, caCertFile,
			cfg.CA.PKCS11.Lib, cfg.CA.PKCS11.TokenLabel,
			cfg.CA.PKCS11.KeyLabel, cfg.CA.PKCS11.PIN,
			cfg.CA.Lifetime,
		)
		if err != nil {
			log.Fatalf("Failed to initialise CA with PKCS#11 HSM: %v", err)
		}
		log.Printf("CA loaded from HSM; certificate at %s", caCertFile)
	} else {
		// Software path: CA key stored in a file on disk (default).
		caCertFile = cfg.CA.CertFile
		caKeyFile := cfg.CA.KeyFile
		if caCertFile == "" && caKeyFile == "" {
			log.Println("BOR_CA_CERT_FILE/KEY not set – generating internal CA")
			caCertFile, caKeyFile, err = platformpki.EnsureCAWithLifetime(product.Brand, cfg.CA.AutogenDir, cfg.CA.Lifetime)
			if err != nil {
				log.Fatalf("Failed to generate internal CA: %v", err)
			}
			log.Printf("Internal CA stored in %s", cfg.CA.AutogenDir)
		}
		caCert, caKey, err = platformpki.LoadCA(caCertFile, caKeyFile)
		if err != nil {
			log.Fatalf("Failed to load internal CA: %v", err)
		}
	}

	// The CA file may hold a bundle: the Bor signing certificate followed by
	// the external authorities above it. Only the signing certificate is
	// trusted for agent client certificates.
	caChain, err := platformpki.LoadCAChain(caCertFile)
	if err != nil {
		log.Fatalf("Failed to load CA certificate chain: %v", err)
	}
	if err = caChain.Validate(caKey); err != nil {
		log.Fatalf("Invalid CA configuration: %v", err)
	}
	if n := len(caChain.Issuers); n > 0 {
		log.Printf("CA %q is subordinate to %q (%d issuer certificate(s) in the bundle)",
			caChain.Signing.Subject.CommonName, caChain.Issuers[n-1].Subject.CommonName, n)
	}
	// What the server trusts and tells agents to trust follows the CA
	// rotation state on disk and can change while the server runs.
	caStoreInUse := platformpki.CAStore{Product: product.Brand, CertPath: caCertFile, KeyPath: caFiles.KeyPath}
	caTrust, err := pki.NewTrustState(caChain, caStoreInUse, agentTrustIncludesIssuers(caChain, cfg.CA.AgentTrust))
	if err != nil {
		log.Fatalf("Failed to load the CA rotation state: %v", err)
	}
	if previous, prevErr := caTrust.Rotation().Previous(); prevErr == nil && len(previous) > 0 {
		log.Printf("CA rotation: %d previous CA certificate(s) are still trusted for agent certificates", len(previous))
	}
	caKeyStorage := "file"
	if cfg.CA.PKCS11.IsConfigured() {
		caKeyStorage = "pkcs11"
	}

	// ─── Post-quantum CA (ML-DSA-87), next to the classical CA ───────────
	// Created when enabled. When disabled but present, it stays trusted so
	// agents holding its certificates keep connecting until they renew
	// from the classical CA.
	pqCA, err := setupPostQuantumCA(cfg, caCertFile, caTrust)
	if err != nil {
		log.Fatalf("Post-quantum CA: %v", err)
	}

	// ─── TLS: UI HTTPS certificate (signed by the CA when auto-generated) ──
	tlsCertFile := cfg.TLS.CertFile
	tlsKeyFile := cfg.TLS.KeyFile
	// serverNames is set when the CA issues the certificate of the server.
	var serverNames func() ([]string, []net.IP)
	if tlsCertFile == "" && tlsKeyFile == "" {
		log.Println("BOR_TLS_CERT_FILE/KEY not set – ensuring server certificate (signed by internal CA)")
		dnsNames, ipAddresses := platformpki.ServerCertSANs(cfg.Server.Hostnames)
		serverNames = func() ([]string, []net.IP) { return dnsNames, ipAddresses }
		if err = caChain.CheckServerNames(caKey, dnsNames, ipAddresses); err != nil {
			log.Fatalf("Cannot issue the server certificate from the configured CA: %v. "+
				"If the CA carries name constraints, supply a server certificate with BOR_TLS_CERT_FILE/BOR_TLS_KEY_FILE", err)
		}
		tlsCertFile, tlsKeyFile, err = platformpki.EnsureServerCertWithChain(product.Brand,
			cfg.TLS.AutogenDir, caCert, caKey, cfg.Server.Hostnames, caChain.ServedIssuers())
		if err != nil {
			log.Fatalf("Failed to ensure server certificate: %v", err)
		}
		log.Printf("Server certificate ready in %s", cfg.TLS.AutogenDir)
	}

	// Initialize database connection
	db, err := database.New(&database.Config{
		Host:     cfg.Database.Host,
		Port:     cfg.Database.Port,
		User:     cfg.Database.User,
		Password: cfg.Database.Password,
		Database: cfg.Database.Database,
		SSLMode:  cfg.Database.SSLMode,
	})
	if err != nil {
		log.Fatalf("Failed to connect to database: %v", err)
	}

	// Run database migrations
	err = database.RunMigrations(db)
	if err != nil {
		log.Fatalf("Failed to run database migrations: %v", err)
	}
	defer func() { _ = db.Close() }()

	// Initialize repositories
	userRepo := database.NewUserRepository(db)
	policyRepo := database.NewPolicyRepository(db)
	nodeRepo := database.NewNodeRepository(db)
	nodeGroupRepo := database.NewNodeGroupRepository(db)
	userGroupRepo := database.NewUserGroupRepository(db)
	policyBindingRepo := database.NewPolicyBindingRepository(db)
	roleRepo := database.NewRoleRepository(db)
	permRepo := database.NewPermissionRepository(db)
	userRoleBindingRepo := database.NewUserRoleBindingRepository(db)
	userGroupMemberRepo := database.NewUserGroupMemberRepository(db)
	userGroupRoleBindingRepo := database.NewUserGroupRoleBindingRepository(db)
	auditLogRepo := database.NewAuditLogRepository(db)
	dconfRepo := database.NewDConfRepository(db)
	go seedDConfBuiltinSchemas(context.Background(), dconfRepo)
	kconfigRepo := database.NewKConfigRepository(db)
	go seedKConfigBuiltinCatalogue(context.Background(), kconfigRepo)
	systemdRepo := database.NewSystemdRepository(db)
	macRepo := database.NewMacRepository(db)
	updatesRepo := database.NewUpdatesRepository(db)
	factsRepo := database.NewNodeFactsRepository(db)
	networkRepo := database.NewNetworkRepository(db)
	polkitRepo := database.NewPolkitRepository(db)
	go seedPolkitBuiltinActions(context.Background(), polkitRepo)
	settingsRepo := database.NewSettingsRepository(db)
	flatpakRepo := database.NewFlatpakCatalogRepository(db)
	revocationRepo := database.NewRevocationRepository(db)
	externalIdentityRepo := database.NewExternalIdentityRepository(db)
	// Login methods and federated-account claims of extension modules.
	extLogins := exthost.NewRegistry()
	enrollmentTokenRepo := database.NewEnrollmentTokenRepository(db)
	policyHubStateRepo := database.NewPolicyHubStateRepository(db)
	mfaRepo := database.NewMFARepository(db)
	webauthnRepo := database.NewWebAuthnRepository(db)
	luksRepo := database.NewLuksRepository(db)

	// Key-encryption key: protects escrowed recovery keys (envelope
	// encryption under a key outside the database) and the secrets
	// manager. Without it both fail closed.
	escrowWrapper := newKeyWrapper(cfg)
	escrowSvc := escrow.NewService(escrowWrapper)
	// Values that an earlier version sealed inside policy content are
	// read with the same key-encryption key.
	policysecret.SetSealer(escrowSvc)

	// Secrets manager: every secret the server keeps, encrypted in the
	// database with the key-encryption key or protected by an external
	// secret store. Policies refer to secrets; values are write-only.
	secretRepo := database.NewSecretRepository(db)
	secretStore := newSecretStore(cfg, secretRepo, escrowSvc)
	policysecret.SetManager(secretStore)
	secretStore.OnValidate(services.ValidatePolicyContentByType)
	// Settings that are secrets may name a secret instead of a value.
	cfg.LDAP.BindPassword = configSecret(secretStore, "ldap.bind_password", cfg.LDAP.BindPassword)
	cfg.Metrics.BearerToken = configSecret(secretStore, "metrics.bearer_token", cfg.Metrics.BearerToken)

	// Initialize LDAP service
	var ldapSvc *services.LDAPService
	if cfg.LDAP.Enabled {
		ldapSvc = services.NewLDAPService(&services.LDAPConfig{
			Enabled:         cfg.LDAP.Enabled,
			Host:            cfg.LDAP.Host,
			Port:            cfg.LDAP.Port,
			UseTLS:          cfg.LDAP.UseTLS,
			StartTLS:        cfg.LDAP.StartTLS,
			TLSCAFile:       cfg.LDAP.TLSCAFile,
			TLSSkipVerify:   cfg.LDAP.TLSSkipVerify,
			BindDN:          cfg.LDAP.BindDN,
			BindPassword:    cfg.LDAP.BindPassword,
			BaseDN:          cfg.LDAP.BaseDN,
			UserFilter:      cfg.LDAP.UserFilter,
			UPNSuffix:       cfg.LDAP.UPNSuffix,
			AttrUsername:    cfg.LDAP.AttrUsername,
			AttrEmail:       cfg.LDAP.AttrEmail,
			AttrFullName:    cfg.LDAP.AttrFullName,
			GroupBaseDN:     cfg.LDAP.GroupBaseDN,
			GroupFilter:     cfg.LDAP.GroupFilter,
			GroupMemberAttr: cfg.LDAP.GroupMemberAttr,
			AttrMemberOf:    cfg.LDAP.AttrMemberOf,
			PageSize:        cfg.LDAP.PageSize,
			GroupRoleMap:    cfg.LDAP.GroupRoleMap,
			SyncUserGroups:  cfg.LDAP.SyncUserGroups,
		})
		log.Printf("LDAP authentication enabled (host=%s port=%d tls=%v startTLS=%v)",
			cfg.LDAP.Host, cfg.LDAP.Port, cfg.LDAP.UseTLS, cfg.LDAP.StartTLS)
		if len(cfg.LDAP.GroupRoleMap) > 0 {
			log.Printf("LDAP group→role mapping: %d mapping(s) active (set BOR_LDAP_GROUP_ROLE_MAP to configure)", len(cfg.LDAP.GroupRoleMap))
			for grp, role := range cfg.LDAP.GroupRoleMap {
				log.Printf("  LDAP group %q → Bor role %q", grp, role)
			}
		}
		if cfg.LDAP.TLSSkipVerify {
			devMode := strings.EqualFold(os.Getenv("BOR_DEV_MODE"), "true")
			allowInsecure := strings.EqualFold(os.Getenv("BOR_ALLOW_INSECURE_LDAP"), "true")
			if !devMode && !allowInsecure {
				log.Fatalf("LDAP_TLS_SKIP_VERIFY=true requires BOR_DEV_MODE=true or BOR_ALLOW_INSECURE_LDAP=true") //nolint:gocritic // exitAfterDefer: intentional fatal on misconfiguration at startup
			}
			log.Printf("WARNING: LDAP TLS certificate verification is disabled (LDAP_TLS_SKIP_VERIFY=true)")
		}
	}

	// Initialize MFA service
	mfaSvc := services.NewMFAService(mfaRepo, settingsRepo, cfg.Security.JWTSecret).WithKeyring(escrowSvc)

	// Initialize WebAuthn service (optional — only if RPID is configured)
	var webauthnSvc *services.WebAuthnService
	if cfg.WebAuthn.RPID != "" {
		var waErr error
		webauthnSvc, waErr = services.NewWebAuthnService(webauthnRepo, cfg.WebAuthn.RPID, cfg.WebAuthn.DisplayName, cfg.WebAuthn.RPOrigins)
		if waErr != nil {
			log.Printf("WARNING: Failed to initialize WebAuthn service: %v", waErr)
			webauthnSvc = nil
		} else {
			log.Printf("WebAuthn enabled (RPID=%s)", cfg.WebAuthn.RPID)
		}
	} else {
		log.Println("WebAuthn disabled: set BOR_WEBAUTHN_RPID to enable")
	}

	// An account is closed for a while after too many wrong passwords or
	// codes, on every server: the count is in the database.
	loginGuard := services.NewLoginGuard(database.NewLoginAttemptRepository(db),
		cfg.Security.LoginLockoutAttempts, cfg.Security.LoginLockoutWindow)

	// Initialize auth service
	authSvc := services.WithNodeGroupScopes(
		services.NewAuthServiceWithMFAAndWebAuthn(userRepo, roleRepo, userRoleBindingRepo, cfg.Security.JWTSecret, cfg.Security.JWTLifetime, cfg.Security.RefreshLifetime, ldapSvc, mfaSvc, webauthnSvc),
		nodeGroupRepo, nodeGroupScopes).
		WithAdminPassword(cfg.Security.AdminPassword).
		WithDirectoryGroups(database.NewUserGroupRepository(db), database.NewUserGroupMemberRepository(db)).
		WithDirectoryIdentities(externalIdentityRepo).
		WithExternalLogins(extLogins.Resolve).
		WithLoginGuard(loginGuard)

	// Initialize policy service
	// A secret that only the pending revision of a policy refers to is in
	// use: deleting it would make that revision impossible to publish.
	secretStore.AddUsers(func(ctx context.Context) ([]secrets.Use, error) {
		revs, rerr := policyRepo.RevisionsContaining(ctx, secrets.RefPrefix)
		if rerr != nil {
			return nil, rerr
		}
		var uses []secrets.Use
		for _, rev := range revs {
			for _, id := range secrets.FindRefs(rev.Content) {
				uses = append(uses, secrets.Use{SecretID: id, Name: rev.PolicyName + " (pending revision)", Type: rev.PolicyType})
			}
		}
		return uses, nil
	})
	policySvc := services.NewPolicyService(policyRepo, policyBindingRepo).
		RequireRevisionSecondPerson(cfg.Security.PolicyRevisionSecondPerson)

	// Initialize node service
	nodeSvc := services.NewNodeService(nodeRepo).WithUpdatesSummaries(updatesRepo.SummariesByNodeIDs)

	// Initialize node group service
	nodeGroupSvc := services.NewNodeGroupService(nodeGroupRepo)

	// Initialize user group service (identity domain — separate from node groups)
	userGroupSvc := services.NewUserGroupService(userGroupRepo)

	// Initialize policy binding service
	policyBindingSvc := services.NewPolicyBindingService(policyBindingRepo, policyRepo, nodeGroupRepo)

	// Initialize enrollment service
	enrollSvc := services.NewEnrollmentService(caCert, caKey, enrollmentTokenRepo, nodeGroupSvc, nodeSvc, revocationRepo)
	enrollSvc.SetStrictKeys(cfg.Security.CryptoStrict)
	if pqCA != nil && cfg.CA.PostQuantum {
		enrollSvc.SetPostQuantumCA(pqCA.Chain.Signing, pqCA.Key)
	}
	enrollSvc.SetAgentTrustSource(caTrust.AgentTrustPEM)

	// Initialize audit service
	auditSvc := services.NewAuditService(auditLogRepo)
	loginGuard.OnLock(func(ctx context.Context, account string, until time.Time) {
		log.Printf("Sign-in for account %q closed until %s after too many failed attempts", account, until.UTC().Format(time.RFC3339))
		auditSvc.Emit(ctx, &auditpb.AuditEvent{
			OccurredAt: timestamppb.Now(),
			Actor:      &auditpb.Actor{Username: account},
			Action:     "auth.lockout",
			Resource:   &auditpb.Resource{Type: "auth", Id: account},
			Outcome:    auditpb.Outcome_OUTCOME_FAILURE,
		})
	})
	secretStore.OnAudit(secretAudit(auditSvc))
	migrateSealedPolicySecrets(context.Background(), secretRepo)

	// Register DatabaseSink so all Emit() calls persist to the DB.
	dbSink := platformaudit.NewDatabaseSink(func(ctx context.Context, entry *platformaudit.Entry) error {
		return auditLogRepo.Create(ctx, &models.AuditLog{
			UserID:       entry.UserID,
			Username:     entry.Username,
			Action:       entry.Action,
			ResourceType: entry.ResourceType,
			ResourceID:   entry.ResourceID,
			Details:      entry.Details,
			IPAddress:    entry.IPAddress,
		})
	})
	auditSvc.AddSink(dbSink)

	// Register SyslogSink if configured.
	var syslogSink *platformaudit.SyslogSink
	if cfg.Audit.Syslog.Enabled {
		syslogSink = platformaudit.NewSyslogSink(auditevent.Profile(), &platformaudit.SyslogConfig{
			Network:   cfg.Audit.Syslog.Network,
			Addr:      cfg.Audit.Syslog.Addr,
			Format:    platformaudit.SyslogFormat(cfg.Audit.Syslog.Format),
			Facility:  cfg.Audit.Syslog.Facility,
			TLSCAFile: cfg.Audit.Syslog.TLSCAFile,
		})
		auditSvc.AddSink(syslogSink)
		log.Printf("Audit syslog sink enabled: %s → %s (format=%s)", cfg.Audit.Syslog.Network, cfg.Audit.Syslog.Addr, cfg.Audit.Syslog.Format)
	}

	// Start audit log retention purge if configured.
	if cfg.Audit.RetentionDays > 0 {
		go func() {
			ticker := time.NewTicker(24 * time.Hour)
			defer ticker.Stop()
			for {
				cutoff := time.Now().AddDate(0, 0, -cfg.Audit.RetentionDays)
				if n, purgeErr := auditLogRepo.DeleteOlderThan(context.Background(), cutoff); purgeErr != nil {
					log.Printf("Audit log retention purge failed: %v", purgeErr)
				} else if n > 0 {
					log.Printf("Audit log retention: purged %d records older than %d days", n, cfg.Audit.RetentionDays)
				}
				<-ticker.C
			}
		}()
		log.Printf("Audit log retention enabled: %d days", cfg.Audit.RetentionDays)
	}

	// Initialize settings service
	settingsSvc := services.NewSettingsService(settingsRepo)

	// Initialize authorizer
	az := authz.New(userRoleBindingRepo, roleRepo, nodeGroupScopes)

	// Create default admin if no users exist
	if adminErr := db.WithStartupLock(context.Background(), func() error {
		return authSvc.EnsureDefaultAdmin(context.Background())
	}); adminErr != nil {
		log.Printf("Warning: failed to ensure default admin: %v", adminErr)
	}

	// PolicyHub provides in-process pub/sub for streaming policy updates.
	// Its revision counter is seeded from and persisted to the database so
	// revision numbers stay monotonic across restarts; otherwise an agent
	// reconnecting after a restart could be served a delta that silently
	// skips events (reused revision numbers).
	policyHub, err := grpcserver.NewPersistentPolicyHub(context.Background(), policyHubStateRepo)
	if err != nil {
		log.Fatalf("Failed to initialize policy hub: %v", err)
	}

	// Initialize API handlers
	authHandler := api.NewAuthHandler(authSvc, mfaSvc, webauthnSvc).
		WithPrivacyPolicyURL(cfg.UI.PrivacyPolicyURL).
		WithAuditService(auditSvc).
		WithLockRetryAfter(int(cfg.Security.LoginLockoutWindow.Seconds())).
		WithEdition(ed).
		WithLoginMethods(extLogins.Methods).
		WithExternalLogout(extLogins.ResolveLogout)
	userHandler := api.NewUserHandler(authSvc)
	roleHandler := api.NewRoleHandler(roleRepo, permRepo, userRoleBindingRepo)
	bindingHandler := api.NewUserRoleBindingHandler(userRoleBindingRepo, roleRepo).
		WithAuditService(auditSvc).
		WithGroupScopes(api.NodeGroupScopes(nodeGroupRepo), nodeGroupScopes)
	policyHandler := api.NewPolicyHandler(policySvc).WithBindings(policyBindingSvc).WithExecGate(az, auditSvc)
	webTLSHandshakes := metrics.NewWebTLSHandshakes()
	nodeHandler := api.NewNodeHandler(nodeSvc, enrollSvc, policyHub).WithNodeFacts(factsRepo).
		WithCryptoInventory(cryptoinventory.NewStore(db.DB))
	nodeGroupHandler := api.NewNodeGroupHandler(nodeGroupSvc, enrollSvc)
	nodeGroupMembersHandler := api.NewNodeGroupMembersHandler(nodeHandler, nodeGroupSvc)
	userGroupHandler := api.NewUserGroupHandler(userGroupSvc, userGroupMemberRepo, userGroupRoleBindingRepo).
		WithAuditService(auditSvc, roleRepo).
		WithGroupScopes(api.NodeGroupScopes(nodeGroupRepo), nodeGroupScopes)
	policyBindingHandler := api.NewPolicyBindingHandler(policyBindingSvc).WithPolicies(policySvc)
	auditLogHandler := api.NewAuditLogHandler(auditSvc)
	settingsHandler := api.NewSettingsHandler(settingsSvc, mfaSvc)
	dconfHandler := api.NewDConfHandler(dconfRepo)
	kconfigHandler := api.NewKConfigHandler(kconfigRepo)
	systemdHandler := api.NewSystemdHandler(systemdRepo)
	systemdActions := services.NewSystemdActionBroker()
	systemdNodeHandler := api.NewSystemdNodeHandler(nodeSvc, systemdRepo, policyHub, systemdActions, auditSvc, cfg.Audit.AnonymizeIPs)
	macHandler := api.NewMacHandler(macRepo)
	macActions := services.NewMacActionBroker()
	// Remote shell: terminal sessions on nodes, relayed by this process.
	remoteShellRepo := database.NewRemoteShellRepository(db)
	remoteShellSvc := services.NewRemoteShellService(remoteShellRepo, settingsRepo, factsRepo, policyHub, auditSvc, !cfg.RemoteShell.Enabled).
		WithAccessCheck(func(ctx context.Context, userID string, nodeGroupIDs []string) bool {
			grants, gerr := az.Grants(ctx, userID)
			return gerr == nil && grants.Scope("remote_shell", "connect").AllowsAll(nodeGroupIDs)
		}).
		WithDesktopAssistance(!cfg.RemoteDesktop.Enabled, func(ctx context.Context, userID string, nodeGroupIDs []string, control bool) bool {
			grants, gerr := az.Grants(ctx, userID)
			if gerr != nil || !grants.Scope("remote_desktop", "view").AllowsAll(nodeGroupIDs) {
				return false
			}
			return !control || grants.Scope("remote_desktop", "control").AllowsAll(nodeGroupIDs)
		})
	remoteShellSvc.WithRecordingSealer(escrowSvc)
	macNodeHandler := api.NewMacNodeHandler(nodeSvc, macRepo, policyHub, macActions, auditSvc, cfg.Audit.AnonymizeIPs)
	updatesActions := services.NewUpdatesActionBroker()
	updatesNodeHandler := api.NewUpdatesNodeHandler(nodeSvc, updatesRepo, policyHub, updatesActions, auditSvc, cfg.Audit.AnonymizeIPs)
	complianceHandler := api.NewComplianceHandler(dconfRepo)
	polkitHandler := api.NewPolkitHandler(polkitRepo)
	ppaHandler := api.NewPPAInfoHandler()
	ympHandler := api.NewYMPImportHandler()
	coprHandler := api.NewCOPRInfoHandler()

	// Wire policy and binding change notifications to the hub.
	// Only agents whose node groups are affected by the change are signalled.
	policyHandler.OnPolicyChange = func(policyID string) {
		groupIDs, lookupErr := policyBindingSvc.GetEnabledGroupIDsForPolicy(context.Background(), policyID)
		if lookupErr != nil {
			log.Printf("Warning: failed to get enabled group IDs for policy %s: %v", policyID, lookupErr)
			return
		}
		if len(groupIDs) == 0 {
			return // no active bindings, no agents to notify
		}
		policyHub.PublishResync(groupIDs...)
	}
	policyBindingHandler.OnBindingChange = func(b *models.PolicyBinding) {
		policyHub.PublishResync(b.GroupID)
	}
	// A node moved between groups gets the policies of its new groups (and
	// loses those of the old ones) without waiting for a reconnect.
	// A node that is offline now gets them when it connects.
	nodeHandler.OnMembershipChange = func(nodeID string) {
		n, lookupErr := nodeSvc.GetNode(context.Background(), nodeID)
		if lookupErr != nil || n == nil {
			return
		}
		policyHub.PublishNodeResync(n.Name)
	}

	// Agent package repository — local downloads, the deploy wizard manifest
	// and the /agent/* apt/dnf endpoints.
	// The counter is registered on the metrics server below.
	agentPackageDownloads := metrics.NewAgentPackageDownloads()
	agentRepoHandler := api.NewAgentRepoHandler(cfg.AgentRepo.Dir, caTrust.AgentTrustPEM, version, agentPackageDownloads)
	agentRepoHandler.LogStartup()

	// Flatpak application catalog: indexes the
	// AppStream feed of every registered remote (Flathub is seeded) so the
	// policy editor can search apps. The counter is registered on the metrics
	// server below; the manager is stopped in the shutdown block.
	flatpakRefreshes := metrics.NewFlatpakCatalogRefreshes()
	flatpakFetcher := flatpakcatalog.NewFetcher(cfg.FlatpakCatalog.MaxDownloadMB, cfg.FlatpakCatalog.AllowPrivateNetworks)
	flatpakManager := flatpakcatalog.NewManager(flatpakRepo, flatpakFetcher, auditSvc, flatpakRefreshes, cfg.FlatpakCatalog.RefreshEnabled)
	flatpakManager.WithExclusive(exclusiveJob(db))
	if !cfg.FlatpakCatalog.RefreshEnabled {
		log.Println("Flatpak catalog refresh disabled (BOR_FLATPAK_CATALOG_REFRESH=false); catalogs can still be uploaded")
	}
	flatpakSvc := services.NewFlatpakRepoService(flatpakRepo, flatpakManager, flatpakFetcher)
	flatpakReposHandler := api.NewFlatpakReposHandler(flatpakSvc)
	flatpakCatalogHandler := api.NewFlatpakCatalogHandler(flatpakSvc)
	flatpakRemoteInfoHandler := api.NewFlatpakRemoteInfoHandler(flatpakSvc)

	// Disk encryption: LUKS volume inventory, recovery-key escrow and the
	// external Tang server registry. The key service is created earlier.
	tangSvc := services.NewTangServerService(luksRepo, policySvc, auditSvc)
	luksEscrowOps := metrics.NewLuksEscrowOperations()
	luksReveals := metrics.NewLuksReveals()
	diskEncSvc := services.NewDiskEncryptionService(luksRepo, nodeSvc, policySvc, escrowSvc, auditSvc,
		services.DiskEncryptionConfig{
			RequireMFAForReveal:   cfg.DiskEncryption.RequireMFAForReveal,
			RequireRevealApproval: cfg.DiskEncryption.RequireRevealApproval,
			RetiredRetentionDays:  cfg.DiskEncryption.RetiredRetentionDays,
			OrphanRetentionDays:   cfg.DiskEncryption.OrphanRetentionDays,
		}).
		WithTaskSender(policyHub).
		WithTangService(tangSvc).
		WithMetrics(luksEscrowOps, luksReveals)
	diskEncSvc.WithExclusive(exclusiveJob(db))

	// The built-in Tang responder: its own plain-HTTP listener, like any
	// Tang server, with one exchange key per node.
	tangRecoveries := metrics.NewTangRecoveries()
	var tangResponderSvc *services.TangResponderService
	var tangResponderServer *http.Server
	if cfg.DiskEncryption.TangListen != "" {
		if cfg.DiskEncryption.TangURL == "" {
			log.Fatalf("BOR_TANG_LISTEN needs BOR_TANG_URL: the address clients reach the Tang responder at")
		}
		if !escrowSvc.Configured() {
			log.Fatalf("BOR_TANG_LISTEN needs the escrow key (BOR_ESCROW_KEK_FILE): it protects the responder's private keys")
		}
		tangResponderSvc = services.NewTangResponderService(database.NewTangResponderRepository(db), escrowSvc, auditSvc, cfg.DiskEncryption.TangURL).
			WithMetrics(tangRecoveries)
		diskEncSvc.AddJanitorHook(tangResponderSvc.RewrapKeys)
		tangHandler, tangErr := api.NewTangResponderHandler(tangResponderSvc, cfg.DiskEncryption.TangAllowedNetworks, cfg.Audit.AnonymizeIPs)
		if tangErr != nil {
			log.Fatalf("Tang responder: %v", tangErr)
		}
		tangResponderServer = &http.Server{
			Addr:              cfg.DiskEncryption.TangListen,
			Handler:           api.NewRateLimitMiddleware(600, time.Minute)(tangHandler),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    8 << 10,
		}
	}

	stepUpSvc := services.NewStepUpService(authSvc, mfaSvc, cfg.Security.JWTSecret, cfg.DiskEncryption.RequireMFAForReveal).
		WithUsedTokens(database.NewUsedTokenRepository(db))
	if webauthnSvc != nil {
		stepUpSvc.WithWebAuthn(webauthnSvc)
	}
	remoteShellHandler := api.NewRemoteShellHandler(nodeSvc, remoteShellSvc, stepUpSvc, cfg.Audit.AnonymizeIPs)
	remoteDesktopHandler := api.NewRemoteDesktopHandler(nodeSvc, remoteShellSvc, stepUpSvc, cfg.Audit.AnonymizeIPs)
	diskEncHandler := api.NewDiskEncryptionHandler(diskEncSvc, stepUpSvc, cfg.Audit.AnonymizeIPs)
	tangServersHandler := api.NewTangServersHandler(tangSvc)
	stepUpHandler := api.NewStepUpHandler(stepUpSvc).WithExternalStepUp(authSvc.GetUser, extLogins.ResolveStepUp)

	// A module can connect this server to others on the same database.
	cluster := &clusterHost{
		PolicyHub: policyHub, version: version, kekID: escrowSvc.KEKID(), db: db,
		trust: caTrust, sessions: remoteShellRepo, shell: remoteShellSvc,
	}

	// Setup HTTP routes
	mux := http.NewServeMux()

	// Client IPs in audit records: forwarding headers are believed only from
	// the configured reverse proxies.
	api.ConfigureClientIP(cfg.Audit.TrustedProxies, cfg.Audit.AnonymizeIPs)

	// Audit middleware for logging state-changing API calls
	auditMw := api.AuditMiddleware(auditSvc, cfg.Audit.AnonymizeIPs)

	// Permission gate. gate.Require* admits only global grants and is the
	// default for every route. gate.RequireScoped* also admits
	// node-group-scoped grants and is used only on routes whose handlers
	// enforce node-group scope per object (nodes, node groups, policies,
	// policy bindings, compliance) or that serve shared reference data
	// needed to author policies. Scoped grants exist only when the edition
	// enables node-group-scoped RBAC; otherwise both kinds behave the same.
	// Refused state-changing requests, and refusals by the
	// privilege-escalation guards behind a gate, are audited.
	gate := api.NewPermissionGate(az, auditSvc, cfg.Audit.AnonymizeIPs)

	// Rate limiter for authentication endpoints: 10 req/min per IP (NIS2 / brute-force protection).
	authRateLimit := api.NewRateLimitMiddleware(10, time.Minute)

	// Public routes (no auth required)
	mux.HandleFunc("/api/v1/version", api.NewVersionHandler(version))
	mux.HandleFunc("/api/v1/config", authHandler.PublicConfig)
	mux.Handle("/api/v1/auth/login", authRateLimit(http.HandlerFunc(authHandler.Login)))
	mux.Handle("/api/v1/auth/begin", authRateLimit(http.HandlerFunc(authHandler.Begin)))
	mux.Handle("/api/v1/auth/step", authRateLimit(http.HandlerFunc(authHandler.Step)))
	mux.Handle("/api/v1/auth/resume", authRateLimit(http.HandlerFunc(authHandler.Resume)))
	mux.Handle("/api/v1/auth/enroll/totp/begin", authRateLimit(http.HandlerFunc(authHandler.EnrollTOTPBegin)))
	mux.Handle("/api/v1/auth/enroll/totp/finish", authRateLimit(http.HandlerFunc(authHandler.EnrollTOTPFinish)))
	mux.Handle("/api/v1/auth/enroll/webauthn/begin", authRateLimit(http.HandlerFunc(authHandler.EnrollWebAuthnBegin)))
	mux.Handle("/api/v1/auth/enroll/webauthn/finish", authRateLimit(http.HandlerFunc(authHandler.EnrollWebAuthnFinish)))
	mux.Handle("/api/v1/auth/webauthn/begin", authRateLimit(http.HandlerFunc(authHandler.WebAuthnAuthBegin)))
	mux.Handle("/api/v1/auth/webauthn/finish", authRateLimit(http.HandlerFunc(authHandler.WebAuthnAuthFinish)))
	mux.HandleFunc("/api/v1/auth/logout", authHandler.Logout)
	mux.HandleFunc("/api/v1/auth/refresh", authHandler.Refresh)

	// Agent package downloads — public by design: apt/dnf on managed nodes
	// cannot send JWTs, and the payload matches the public release assets.
	// The handler serves nothing when no repository is installed.
	mux.HandleFunc("/agent/ca.crt", agentRepoHandler.ServeCACert)
	mux.HandleFunc("/agent/", agentRepoHandler.ServeFiles)

	// Protected routes — all require authentication AND specific permissions.
	// Deny-by-default: routes without explicit permission middleware are not accessible.
	authMiddleware := api.AuthMiddleware(authSvc)

	// Auth routes (no additional permission needed — user just needs to be authenticated)
	mux.Handle("/api/v1/auth/me", authMiddleware(http.HandlerFunc(authHandler.Me)))

	// Self-service password change
	mux.Handle("/api/v1/users/me/password", authMiddleware(http.HandlerFunc(authHandler.ChangePassword)))

	// GDPR data export for the current user
	mux.Handle("/api/v1/users/me/export", authMiddleware(http.HandlerFunc(authHandler.DataExport)))

	// MFA routes for the current user
	mux.Handle("/api/v1/users/me/mfa", authMiddleware(http.HandlerFunc(authHandler.MFAStatus)))
	mux.Handle("/api/v1/users/me/mfa/setup/begin", authMiddleware(http.HandlerFunc(authHandler.MFASetupBegin)))
	mux.Handle("/api/v1/users/me/mfa/setup/qr", authMiddleware(http.HandlerFunc(authHandler.MFASetupQR)))
	mux.Handle("/api/v1/users/me/mfa/setup/finish", authMiddleware(http.HandlerFunc(authHandler.MFASetupFinish)))
	mux.Handle("/api/v1/users/me/mfa/disable", authMiddleware(http.HandlerFunc(authHandler.MFADisable)))

	// WebAuthn routes for the current user
	mux.Handle("/api/v1/users/me/webauthn/register/begin", authMiddleware(http.HandlerFunc(authHandler.WebAuthnRegisterBegin)))
	mux.Handle("/api/v1/users/me/webauthn/register/finish", authMiddleware(http.HandlerFunc(authHandler.WebAuthnRegisterFinish)))
	mux.Handle("/api/v1/users/me/webauthn/credentials", authMiddleware(http.HandlerFunc(authHandler.WebAuthnCredentialHandler)))
	mux.Handle("/api/v1/users/me/webauthn/credentials/", authMiddleware(http.HandlerFunc(authHandler.WebAuthnCredentialHandler)))

	// Policy routes — method-based permission checking
	policyPerms := gate.RequireScopedMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "policy", Action: "view"},
		{Method: http.MethodPost, Resource: "policy", Action: "create"},
		{Method: http.MethodPut, Resource: "policy", Action: "edit"},
		{Method: http.MethodDelete, Resource: "policy", Action: "delete"},
	})
	mux.Handle("/api/v1/policies", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(policyHandler.List))))
	mux.Handle("/api/v1/policies/all", authMiddleware(policyPerms(auditMw(http.HandlerFunc(policyHandler.ServeHTTP)))))
	// Publishing or discarding the pending revision of a released policy is
	// an edit of that policy, whatever the HTTP method.
	policyEditPerm := gate.RequireScoped("policy", "edit")
	mux.Handle("/api/v1/policies/all/", authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := auditMw(http.HandlerFunc(policyHandler.ServeHTTP))
		if r.Method != http.MethodGet && (api.HasPathSuffix(r, "/revision") || api.HasPathSuffix(r, "/revision/publish")) {
			policyEditPerm(next).ServeHTTP(w, r)
			return
		}
		policyPerms(next).ServeHTTP(w, r)
	})))

	// Policy export/import (bor.dev/v1 YAML envelope). Export needs view;
	// import creates drafts and needs create. Both are audit-logged by the
	// handler itself (exports are GETs, which the audit middleware skips).
	exportHandler := api.NewExportHandler(policySvc, policyBindingSvc, nodeGroupSvc, auditSvc).WithAuthorizer(az)
	exportHandler.OnBindingChange = func(b *models.PolicyBinding) {
		policyHub.PublishResync(b.GroupID)
	}
	mux.Handle("/api/v1/policies/export", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(exportHandler.Export))))
	mux.Handle("/api/v1/policies/import", authMiddleware(gate.RequireScoped("policy", "create")(http.HandlerFunc(exportHandler.Import))))

	// Node routes — method-based permission checking
	nodePerms := gate.RequireScopedMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "node", Action: "view"},
		{Method: http.MethodPost, Resource: "node", Action: "create"},
		{Method: http.MethodPut, Resource: "node", Action: "edit"},
		{Method: http.MethodDelete, Resource: "node", Action: "delete"},
	})
	// Manifest for the deploy-agent wizard (gated like the node screens it
	// serves; the raw files above stay public for package managers).
	mux.Handle("/api/v1/agent-packages", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(agentRepoHandler.ManifestAPI))))

	mux.Handle("/api/v1/nodes", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(nodeHandler.List))))
	mux.Handle("/api/v1/nodes/status-counts", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(nodeHandler.CountByStatus))))
	mux.Handle("/api/v1/nodes/crypto-readiness", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(nodeHandler.CryptoReadiness))))
	mux.Handle("/api/v1/nodes/filter-options", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(nodeHandler.FilterOptions))))
	mux.Handle("/api/v1/nodes/", authMiddleware(nodePerms(auditMw(http.HandlerFunc(nodeHandler.ServeHTTP)))))
	// Revoking the certificate of a node ends its access: the permission
	// to delete nodes, which the handler checks for the groups of the node.
	mux.Handle("POST /api/v1/nodes/{id}/revoke", authMiddleware(gate.RequireScoped("node", "delete")(auditMw(http.HandlerFunc(nodeHandler.ServeHTTP)))))
	// A lost or stolen machine: its network unlock and its agent access
	// end. The service writes the audit event.
	nodeLostHandler := api.NewNodeLostHandler(nodeHandler, services.NewNodeLostService(database.NewTangResponderRepository(db), enrollSvc, tangResponderSvc, auditSvc), tangResponderSvc, cfg.Audit.AnonymizeIPs)
	mux.Handle("GET /api/v1/nodes/{id}/network-unlock", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(nodeLostHandler.Get))))
	mux.Handle("POST /api/v1/nodes/{id}/mark-lost", authMiddleware(gate.RequireScoped("node", "mark_lost")(http.HandlerFunc(nodeLostHandler.MarkLost))))
	mux.Handle("POST /api/v1/nodes/{id}/restore-lost", authMiddleware(gate.RequireScoped("node", "mark_lost")(http.HandlerFunc(nodeLostHandler.Restore))))
	// The Services & timers section of the node details. The unit list is
	// a node view; an action runs on the node and needs systemd:operate.
	// The action handler writes its own audit event with the outcome, so
	// it bypasses the generic audit middleware.
	mux.Handle("GET /api/v1/nodes/{id}/systemd/units", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(systemdNodeHandler.ListUnits))))
	mux.Handle("POST /api/v1/nodes/{id}/systemd/actions", authMiddleware(gate.RequireScoped("systemd", "operate")(cluster.atNode(systemdNodeHandler.Action))))
	// The Mandatory access control section of the node details: status,
	// denial summary and inventory are a node view; a proposal runs a tool
	// on the node and needs mac:operate. The action handler audits itself.
	mux.Handle("GET /api/v1/nodes/{id}/mac", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(macNodeHandler.Get))))
	mux.Handle("GET /api/v1/nodes/{id}/mac/items", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(macNodeHandler.ListItems))))
	mux.Handle("POST /api/v1/nodes/{id}/mac/actions", authMiddleware(gate.RequireScoped("mac", "operate")(cluster.atNode(macNodeHandler.Action))))
	// Remote shell of a node. The handler confines every route to nodes
	// whose groups are all in the caller's scope and the service writes
	// the audit events; the WebSocket route must stay outside the audit
	// middleware and is open to the operator who requested the session.
	mux.Handle("GET /api/v1/nodes/{id}/remote-shell", authMiddleware(gate.RequireScoped("remote_shell", "connect")(http.HandlerFunc(remoteShellHandler.Status))))
	mux.Handle("GET /api/v1/nodes/{id}/remote-shell/sessions", authMiddleware(gate.RequireScoped("remote_shell", "connect")(http.HandlerFunc(remoteShellHandler.History))))
	mux.Handle("POST /api/v1/nodes/{id}/remote-shell/sessions", authMiddleware(gate.RequireScoped("remote_shell", "connect")(cluster.atNode(remoteShellHandler.Start))))
	mux.Handle("POST /api/v1/nodes/{id}/remote-shell/requests", authMiddleware(gate.RequireScoped("remote_shell", "connect")(http.HandlerFunc(remoteShellHandler.Request))))
	// A caller's own requests, of either kind: the handlers confine both
	// routes to the requests the caller filed.
	mux.Handle("GET /api/v1/remote-shell/requests", authMiddleware(gate.Authenticated()(http.HandlerFunc(remoteShellHandler.MyRequests))))
	mux.Handle("DELETE /api/v1/remote-shell/requests/{rid}", authMiddleware(gate.Authenticated()(http.HandlerFunc(remoteShellHandler.CancelRequest))))
	mux.Handle("GET /api/v1/remote-shell/overview", authMiddleware(gate.Authenticated()(http.HandlerFunc(remoteShellHandler.Overview))))
	mux.Handle("POST /api/v1/remote-shell/requests/{rid}/decision", authMiddleware(gate.RequireScoped("remote_shell", "approve")(http.HandlerFunc(remoteShellHandler.AdminDecision))))
	mux.Handle("POST /api/v1/remote-shell/sessions/{sid}/terminate", authMiddleware(gate.RequireScoped("remote_shell", "audit")(cluster.atSession(remoteShellHandler.Terminate))))
	mux.Handle("GET /api/v1/remote-shell/sessions/{sid}/recording", authMiddleware(gate.RequireScoped("remote_shell", "audit")(http.HandlerFunc(remoteShellHandler.Recording))))
	mux.Handle("GET /api/v1/remote-shell/sessions/{sid}/attach", authMiddleware(gate.RequireScoped("remote_shell", "connect")(cluster.atSession(remoteShellHandler.Attach))))
	// Desktop assistance: the screen of the logged-in user, shown after
	// that user allowed it. Requests are withdrawn, approved and listed
	// through the remote shell's routes above.
	mux.Handle("GET /api/v1/nodes/{id}/remote-desktop", authMiddleware(gate.RequireScoped("remote_desktop", "view")(http.HandlerFunc(remoteDesktopHandler.Status))))
	mux.Handle("GET /api/v1/nodes/{id}/remote-desktop/sessions", authMiddleware(gate.RequireScoped("remote_desktop", "view")(http.HandlerFunc(remoteDesktopHandler.History))))
	mux.Handle("POST /api/v1/nodes/{id}/remote-desktop/sessions", authMiddleware(gate.RequireScoped("remote_desktop", "view")(cluster.atNode(remoteDesktopHandler.Start))))
	mux.Handle("POST /api/v1/nodes/{id}/remote-desktop/requests", authMiddleware(gate.RequireScoped("remote_desktop", "view")(http.HandlerFunc(remoteDesktopHandler.Request))))
	mux.Handle("GET /api/v1/remote-desktop/sessions/{sid}/attach", authMiddleware(gate.RequireScoped("remote_desktop", "view")(cluster.atSession(remoteDesktopHandler.Attach))))
	// Software updates state of a node.
	mux.Handle("GET /api/v1/nodes/{id}/updates", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(updatesNodeHandler.Get))))
	mux.Handle("GET /api/v1/nodes/{id}/updates/pending", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(updatesNodeHandler.ListPending))))
	mux.Handle("POST /api/v1/nodes/{id}/updates/actions", authMiddleware(gate.RequireScoped("updates", "operate")(cluster.atNode(updatesNodeHandler.Action))))
	mux.Handle("GET /api/v1/updates/summary", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(updatesNodeHandler.Summary))))
	mux.Handle("GET /api/v1/updates/export", authMiddleware(gate.RequireScoped("node", "view")(http.HandlerFunc(updatesNodeHandler.Export))))

	// Node group routes — method-based permission checking
	groupPerms := gate.RequireScopedMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "node_group", Action: "view"},
		{Method: http.MethodPost, Resource: "node_group", Action: "create"},
		{Method: http.MethodPut, Resource: "node_group", Action: "edit"},
		{Method: http.MethodDelete, Resource: "node_group", Action: "delete"},
	})
	mux.Handle("/api/v1/node-groups", authMiddleware(groupPerms(auditMw(http.HandlerFunc(nodeGroupHandler.ServeHTTP)))))
	mux.Handle("/api/v1/node-groups/", authMiddleware(groupPerms(auditMw(http.HandlerFunc(nodeGroupHandler.ServeHTTP)))))
	// Membership from the group side. It changes nodes, so it is gated by the
	// node permissions of the per-node membership endpoints, not node_group.
	mux.Handle("POST /api/v1/node-groups/{id}/nodes", authMiddleware(nodePerms(auditMw(http.HandlerFunc(nodeGroupMembersHandler.Add)))))
	mux.Handle("DELETE /api/v1/node-groups/{id}/nodes/{node_id}", authMiddleware(nodePerms(auditMw(http.HandlerFunc(nodeGroupMembersHandler.Remove)))))

	// User group routes — identity domain (separate from node groups)
	userGroupPerms := gate.RequireMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "user_group", Action: "view"},
		{Method: http.MethodPost, Resource: "user_group", Action: "create"},
		{Method: http.MethodPut, Resource: "user_group", Action: "edit"},
		{Method: http.MethodDelete, Resource: "user_group", Action: "delete"},
	})
	mux.Handle("/api/v1/user-groups", authMiddleware(userGroupPerms(auditMw(http.HandlerFunc(userGroupHandler.ServeHTTP)))))
	mux.Handle("/api/v1/user-groups/", authMiddleware(userGroupPerms(auditMw(http.HandlerFunc(userGroupHandler.ServeHTTP)))))

	// Policy binding routes — method-based permission checking
	bindingPerms := gate.RequireScopedMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "binding", Action: "view"},
		{Method: http.MethodPost, Resource: "binding", Action: "create"},
		{Method: http.MethodPut, Resource: "binding", Action: "toggle"},
		{Method: http.MethodPatch, Resource: "binding", Action: "toggle"},
		{Method: http.MethodDelete, Resource: "binding", Action: "toggle"},
	})
	mux.Handle("/api/v1/policy-bindings", authMiddleware(bindingPerms(auditMw(http.HandlerFunc(policyBindingHandler.ServeHTTP)))))
	mux.Handle("/api/v1/policy-bindings/", authMiddleware(bindingPerms(auditMw(http.HandlerFunc(policyBindingHandler.ServeHTTP)))))

	// User management routes — per-action permissions (view/create/edit/delete).
	// user:manage still grants all of these (migration 000028 grants the granular
	// perms to every role that holds user:manage).
	userPerms := gate.RequireMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "user", Action: "view"},
		{Method: http.MethodPost, Resource: "user", Action: "create"},
		{Method: http.MethodPut, Resource: "user", Action: "edit"},
		{Method: http.MethodDelete, Resource: "user", Action: "delete"},
	})
	mux.Handle("/api/v1/users", authMiddleware(userPerms(auditMw(userHandler))))
	mux.Handle("/api/v1/users/", authMiddleware(userPerms(auditMw(userHandler))))

	// Role management routes — per-action permissions.
	rolePerms := gate.RequireMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "role", Action: "view"},
		{Method: http.MethodPost, Resource: "role", Action: "create"},
		{Method: http.MethodPut, Resource: "role", Action: "edit"},
		{Method: http.MethodDelete, Resource: "role", Action: "delete"},
	})
	mux.Handle("/api/v1/roles", authMiddleware(rolePerms(auditMw(roleHandler))))
	mux.Handle("/api/v1/roles/", authMiddleware(rolePerms(auditMw(roleHandler))))
	// Listing the permission catalogue is a read — gated by role:view.
	mux.Handle("/api/v1/permissions", authMiddleware(gate.Require("role", "view")(http.HandlerFunc(roleHandler.ListAllPermissions))))

	// User role binding routes remain admin-level (managing who has which role).
	adminMiddleware := gate.Require("user", "manage")
	mux.Handle("/api/v1/user-role-bindings", authMiddleware(adminMiddleware(auditMw(bindingHandler))))
	mux.Handle("/api/v1/user-role-bindings/", authMiddleware(adminMiddleware(auditMw(bindingHandler))))

	// Audit log routes
	mux.Handle("/api/v1/audit-logs", authMiddleware(gate.Require("audit_log", "view")(http.HandlerFunc(auditLogHandler.List))))
	mux.Handle("/api/v1/audit-logs/filter-values", authMiddleware(gate.Require("audit_log", "view")(http.HandlerFunc(auditLogHandler.FilterValues))))
	mux.Handle("/api/v1/audit-logs/export", authMiddleware(gate.Require("audit_log", "export")(http.HandlerFunc(auditLogHandler.Export))))

	// Settings routes
	mux.Handle("/api/v1/settings/agent-notifications", authMiddleware(gate.Require("settings", "manage")(auditMw(http.HandlerFunc(settingsHandler.AgentNotifications)))))
	mux.Handle("/api/v1/settings/remote-shell", authMiddleware(gate.Require("settings", "manage")(auditMw(http.HandlerFunc(remoteShellHandler.Settings)))))
	mux.Handle("/api/v1/settings/remote-desktop", authMiddleware(gate.Require("settings", "manage")(auditMw(http.HandlerFunc(remoteDesktopHandler.Settings)))))
	mux.Handle("/api/v1/settings/mfa", authMiddleware(gate.Require("settings", "manage")(auditMw(http.HandlerFunc(settingsHandler.MFASettings)))))

	// Flatpak repositories (server catalog sources) and the read-only catalog
	// used by the policy editor.
	flatpakRepoPerms := gate.RequireMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "flatpak_repo", Action: "view"},
		{Method: http.MethodPost, Resource: "flatpak_repo", Action: "create"},
		{Method: http.MethodPut, Resource: "flatpak_repo", Action: "edit"},
		{Method: http.MethodDelete, Resource: "flatpak_repo", Action: "delete"},
	})
	flatpakRepoActionPerms := gate.Require("flatpak_repo", "refresh")
	mux.Handle("/api/v1/flatpak-repos", authMiddleware(flatpakRepoPerms(auditMw(flatpakReposHandler))))
	mux.Handle("/api/v1/flatpak-repos/", authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (api.HasPathSuffix(r, "/refresh") || api.HasPathSuffix(r, "/catalog-upload")) {
			flatpakRepoActionPerms(auditMw(flatpakReposHandler)).ServeHTTP(w, r)
			return
		}
		flatpakRepoPerms(auditMw(flatpakReposHandler)).ServeHTTP(w, r)
	})))
	mux.Handle("/api/v1/flatpak-catalog/", authMiddleware(gate.RequireScoped("policy", "view")(flatpakCatalogHandler)))
	mux.Handle("/api/v1/flatpak-remote-info", authMiddleware(gate.RequireScoped("policy", "view")(flatpakRemoteInfoHandler)))

	// Step-up re-authentication: a single-use token for privileged actions
	// (recovery-key reveal). Rate limited like the other credential endpoints.
	mux.Handle("/api/v1/auth/step-up", authRateLimit(authMiddleware(stepUpHandler)))
	mux.Handle("/api/v1/auth/step-up/begin", authRateLimit(authMiddleware(http.HandlerFunc(stepUpHandler.Begin))))
	mux.Handle("/api/v1/auth/step-up/method", authMiddleware(http.HandlerFunc(stepUpHandler.Method)))
	mux.Handle("/api/v1/auth/step-up/collect", authRateLimit(authMiddleware(http.HandlerFunc(stepUpHandler.Collect))))

	// Disk encryption: the fleet recovery-key directory, per-node detail,
	// reveal (own permission + step-up; emits explicit audit events instead
	// of the generic middleware, so no duplicate rows and no key material in
	// request logs) and rotate.
	diskEncViewPerm := gate.Require("disk_encryption", "view")
	diskEncRevealPerm := gate.Require("disk_encryption", "reveal")
	diskEncRotatePerm := gate.Require("disk_encryption", "rotate")
	mux.Handle("/api/v1/disk-encryption/summary", authMiddleware(diskEncViewPerm(http.HandlerFunc(diskEncHandler.Summary))))
	mux.Handle("/api/v1/disk-encryption/volumes", authMiddleware(diskEncViewPerm(http.HandlerFunc(diskEncHandler.Volumes))))
	mux.Handle("/api/v1/disk-encryption/volumes/", authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case api.IsRevealPath(r):
			diskEncRevealPerm(http.HandlerFunc(diskEncHandler.Volumes)).ServeHTTP(w, r)
		case api.IsRotatePath(r):
			diskEncRotatePerm(auditMw(http.HandlerFunc(diskEncHandler.Volumes))).ServeHTTP(w, r)
		default:
			diskEncViewPerm(http.HandlerFunc(diskEncHandler.Volumes)).ServeHTTP(w, r)
		}
	})))
	// Reveal requests: asking needs the reveal permission, deciding its own
	// one. The handler writes the audit events.
	diskEncApprovePerm := gate.Require("disk_encryption", "approve_reveal")
	mux.Handle("/api/v1/disk-encryption/reveal-requests", authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			diskEncRevealPerm(http.HandlerFunc(diskEncHandler.RevealRequests)).ServeHTTP(w, r)
			return
		}
		diskEncViewPerm(http.HandlerFunc(diskEncHandler.RevealRequests)).ServeHTTP(w, r)
	})))
	mux.Handle("/api/v1/disk-encryption/reveal-requests/", authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if api.IsRevealDecisionPath(r) {
			diskEncApprovePerm(http.HandlerFunc(diskEncHandler.RevealRequests)).ServeHTTP(w, r)
			return
		}
		diskEncRevealPerm(http.HandlerFunc(diskEncHandler.RevealRequests)).ServeHTTP(w, r)
	})))
	mux.Handle("/api/v1/disk-encryption/nodes/", authMiddleware(diskEncViewPerm(http.HandlerFunc(diskEncHandler.NodeDetail))))

	// Tang server registry (Settings -> Tang servers).
	tangServerPerms := gate.RequireMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "tang_server", Action: "view"},
		{Method: http.MethodPost, Resource: "tang_server", Action: "create"},
		{Method: http.MethodPut, Resource: "tang_server", Action: "edit"},
		{Method: http.MethodDelete, Resource: "tang_server", Action: "delete"},
	})
	tangCheckPerm := gate.Require("tang_server", "edit")
	mux.Handle("/api/v1/tang-servers", authMiddleware(tangServerPerms(auditMw(tangServersHandler))))
	mux.Handle("/api/v1/tang-servers/", authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && api.HasPathSuffix(r, "/check") {
			tangCheckPerm(auditMw(tangServersHandler)).ServeHTTP(w, r)
			return
		}
		tangServerPerms(auditMw(tangServersHandler)).ServeHTTP(w, r)
	})))

	// The built-in Tang responder on the same settings page.
	tangResponderAdmin := api.NewTangResponderAdminHandler(tangResponderSvc, cfg.Audit.AnonymizeIPs)
	mux.Handle("GET /api/v1/tang-responder", authMiddleware(gate.Require("tang_server", "view")(http.HandlerFunc(tangResponderAdmin.Status))))
	mux.Handle("POST /api/v1/tang-responder/rotate-signing-key", authMiddleware(tangCheckPerm(http.HandlerFunc(tangResponderAdmin.RotateSigningKey))))

	// DConf schema catalogue — readable by anyone with policy:view
	mux.Handle("/api/v1/dconf/schemas", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(dconfHandler.ListSchemas))))

	// KDE settings catalogue (built-in and node-reported) - readable by anyone with policy:view
	mux.Handle("/api/v1/kconfig/catalogue", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(kconfigHandler.ListCatalogue))))
	mux.Handle("/api/v1/kconfig/kcms", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(kconfigHandler.ListKCMs))))
	mux.Handle("/api/v1/kconfig/themes", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(kconfigHandler.ListThemes))))
	mux.Handle("/api/v1/systemd/units", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(systemdHandler.ListUnits))))
	mux.Handle("/api/v1/systemd/calendar-preview", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(systemdHandler.CalendarPreview))))
	// Helpers of the network policy editor; neither stores anything.
	networkHandler := api.NewNetworkHandler().WithStore(networkRepo, policyHub.PublishResync).WithPolicyAccess(policyHandler.MayUse)
	networkPolicyPerms := gate.RequireScopedMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "policy", Action: "view"},
		{Method: http.MethodPost, Resource: "policy", Action: "edit"},
	})
	mux.Handle("/api/v1/network/policies/", authMiddleware(networkPolicyPerms(auditMw(http.HandlerFunc(networkHandler.Policy)))))
	mux.Handle("/api/v1/network/import-profile", authMiddleware(gate.RequireScoped("policy", "edit")(http.HandlerFunc(networkHandler.ImportProfile))))
	mux.Handle("/api/v1/network/inspect-certificates", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(networkHandler.InspectCertificates))))
	// SELinux booleans and modules, AppArmor profiles (node-reported and
	// curated) for the policy editors.
	mux.Handle("/api/v1/mac/catalogue", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(macHandler.ListCatalogue))))

	// Compliance results — readable by anyone with compliance:view
	mux.Handle("/api/v1/compliance", authMiddleware(gate.RequireScoped("compliance", "view")(http.HandlerFunc(complianceHandler.List))))

	// Polkit action catalogue — readable by anyone with policy:view
	mux.Handle("/api/v1/polkit/actions", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(polkitHandler.ListActions))))

	// Ubuntu PPA info proxy — avoids browser CORS when fetching from Launchpad/keyserver
	mux.Handle("/api/v1/ppa-info", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(ppaHandler.ServeHTTP))))

	// OpenSUSE .ymp (1-click install) parser — extracts repos/packages from uploaded file
	mux.Handle("/api/v1/ymp-import", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(ympHandler.ServeHTTP))))

	// Fedora COPR proxy — resolves chroot baseurl and signing key server-side
	mux.Handle("/api/v1/copr-info", authMiddleware(gate.RequireScoped("policy", "view")(http.HandlerFunc(coprHandler.ServeHTTP))))

	// Secrets manager. Not behind the audit middleware, which stores
	// request bodies: the store audits every change without the value.
	secretPerms := gate.RequireScopedMethod([]api.MethodPermission{
		{Method: http.MethodGet, Resource: "secret", Action: "view"},
		{Method: http.MethodPost, Resource: "secret", Action: "manage"},
		{Method: http.MethodPut, Resource: "secret", Action: "manage"},
		{Method: http.MethodPatch, Resource: "secret", Action: "manage"},
		{Method: http.MethodDelete, Resource: "secret", Action: "manage"},
	})
	secretsHandler := api.NewSecretsHandler(secretStore)
	mux.Handle("/api/v1/secrets", authMiddleware(secretPerms(secretsHandler)))
	mux.Handle("/api/v1/secrets/", authMiddleware(secretPerms(secretsHandler)))

	// Extension modules mount their routes under /api/v1/ext/<module>/.
	mux.Handle("/api/v1/sso-link-approvals/", authMiddleware(gate.Require("user", "edit")(auditMw(api.NewSSOLinkApprovalHandler(authSvc, userRepo)))))
	mux.Handle("/api/v1/ext-panels", authMiddleware(gate.Authenticated()(http.HandlerFunc(extLogins.Panels))))
	var siem ext.SIEM
	if syslogSink != nil {
		siem = syslogSIEM{syslogSink}
	}
	// The module that connects this server to others may wait in Init, so
	// work in the background starts after it.
	var pqCACert *x509.Certificate
	if pqCA != nil && cfg.CA.PostQuantum {
		pqCACert = pqCA.Chain.Signing
	}
	nodeMoves := exthost.NewMoves(exthost.MoveDeps{
		DB: db.DB,
		Endpoint: func() ext.AgentEndpoint {
			e := ext.AgentEndpoint{EnrollmentPort: cfg.Server.EnrollmentPort, PolicyPort: cfg.Server.PolicyPort, CABundlePEM: enrollSvc.GetCACertPEM()}
			if len(cfg.Server.Hostnames) > 0 {
				e.Address = cfg.Server.Hostnames[0]
			}
			return e
		},
		RevokeNode: enrollSvc.RevokeNode,
		// Reaches the agent also when it is connected to another server.
		// One that is not connected gets the order with its first heartbeat.
		Nudge:   func(nodeName string) { policyHub.SendMetadataRefreshRequest(nodeName) },
		Volumes: diskEncSvc,
		Secrets: &exthost.Deps{SecretRoot: cfg.Security.JWTSecret, Keyring: escrowSvc},
	})
	if extErr := exthost.Init(context.Background(), &exthost.Deps{
		Mux:               mux,
		AuthMiddleware:    authMiddleware,
		Gate:              gate,
		AuditMiddleware:   auditMw,
		DB:                db,
		Users:             userRepo,
		Identities:        externalIdentityRepo,
		Groups:            userGroupRepo,
		Members:           userGroupMemberRepo,
		Auth:              authSvc,
		StepUp:            stepUpSvc,
		AuditSvc:          auditSvc,
		AnonymizeIPs:      cfg.Audit.AnonymizeIPs,
		SecretRoot:        cfg.Security.JWTSecret,
		Keyring:           escrowSvc,
		SecretStore:       secretStore,
		Agents:            hubAgents{policyHub},
		Moves:             nodeMoves,
		ResyncGroups:      policyHub.PublishResync,
		Cluster:           cluster,
		SIEM:              siem,
		CACert:            caCert,
		CAKey:             caKey,
		CATrust:           caTrust,
		PostQuantumCACert: pqCACert,
		CAManager:         &platformpki.CAManager{Store: caStoreInUse, Key: caKey},
		ServerNames:       serverNames,
		CATrustStats:      nodeRepo.CATrustStats,
		RequestMetadata:   policyHub.RequestMetadataFromAll,
		CALifetime:        cfg.CA.Lifetime,
		CAAgentTrust:      cfg.CA.AgentTrust,
		CAKeyStorage:      caKeyStorage,
	}, extLogins, opts.Extensions); extErr != nil {
		log.Fatalf("Failed to initialize extensions: %v", extErr)
	}
	if cluster.attached == nil {
		remoteShellSvc.CloseStale(context.Background())
		// No agent is connected yet. Nodes this server was serving when it
		// last stopped, a crash included, are not online any more.
		if n, resetErr := nodeRepo.MarkAllOffline(context.Background()); resetErr != nil {
			log.Printf("Failed to reset the status of the nodes: %v", resetErr)
		} else if n > 0 {
			log.Printf("%d nodes were recorded as online from before the start; they are offline until they connect", n)
		}
	}
	go remoteShellSvc.RunSweeper(context.Background(), time.Minute)
	flatpakManager.Start(context.Background())
	diskEncSvc.StartJanitor(context.Background())

	// Serve embedded frontend on root path
	mux.Handle("/", api.FrontendHandler(web.StaticFiles))

	// ─── TLS: load server cert (always needed for the agent port :8444) ───
	// When ACME is enabled, tlsCertFile/tlsKeyFile point to the internal
	// CA-signed cert (auto-generated above); the UI port (:8443) will use
	// a dynamically obtained ACME certificate instead.
	serverCert, err := platformpki.LoadTLSCert(tlsCertFile, tlsKeyFile)
	if err != nil {
		log.Fatalf("Failed to load TLS certificate: %v", err) //nolint:gocritic // process is exiting, deferred cleanup not needed
	}
	var pqServerCert *tls.Certificate
	if pqCA != nil && cfg.CA.PostQuantum {
		pqCertFile, pqKeyFile, pqErr := platformpki.EnsurePostQuantumServerCert(cfg.TLS.AutogenDir, pqCA, cfg.Server.Hostnames)
		if pqErr != nil {
			log.Fatalf("Failed to ensure the ML-DSA server certificate: %v", pqErr)
		}
		cert, pqErr := platformpki.LoadTLSCert(pqCertFile, pqKeyFile)
		if pqErr != nil {
			log.Fatalf("Failed to load the ML-DSA server certificate: %v", pqErr)
		}
		pqServerCert = &cert
	}

	// ─── UI certificate source: ACME or static ───────────────────────────
	// uiGetCertificate is called for every TLS handshake on port 8443.
	// When ACME is enabled it delegates to autocert, which issues and
	// renews certificates automatically. Otherwise it returns the static
	// server cert loaded above.
	var uiGetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	uiNextProtos := []string{"h2", "http/1.1"}

	if cfg.ACME.Enabled {
		acmeMgr, acmeErr := platformpki.NewACMEManager(platformpki.ACMEManagerConfig{
			DirectoryURL: cfg.ACME.DirectoryURL,
			Email:        cfg.ACME.Email,
			Domains:      cfg.ACME.Domains,
			CacheDir:     cfg.ACME.CacheDir,
		})
		if acmeErr != nil {
			log.Fatalf("Failed to initialize ACME manager: %v", acmeErr)
		}
		// Clients without SNI (e.g. IP scanners) get the internal cert so the
		// autocert manager is not invoked and no error is logged.
		acmeGetCert := acmeMgr.GetCertificate
		fallbackCert := serverCert
		uiGetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName == "" {
				return &fallbackCert, nil
			}
			return acmeGetCert(hello)
		}
		// Include TLS-ALPN-01 protocol so the ACME CA can validate ownership
		// via a TLS handshake in addition to the HTTP-01 challenge.
		uiNextProtos = append(uiNextProtos, platformpki.ALPNProto)

		caLabel := cfg.ACME.DirectoryURL
		if caLabel == "" {
			caLabel = "Let's Encrypt"
		}
		log.Printf("ACME certificate provisioning enabled (CA=%s domains=%s)",
			caLabel, strings.Join(cfg.ACME.Domains, ", "))

		// HTTP-01 challenge listener: the ACME CA probes
		// http://<domain>/.well-known/acme-challenge/<token> on this port.
		// Firewall rules must allow inbound TCP on this port from the CA.
		challengeAddr := fmt.Sprintf("%s:%d", cfg.Server.Address, cfg.ACME.HTTPPort)
		go func() {
			log.Printf("ACME HTTP-01 challenge listener on %s", challengeAddr)
			challengeSrv := &http.Server{
				Addr:              challengeAddr,
				Handler:           acmeMgr.HTTPHandler(nil),
				ReadHeaderTimeout: 10 * time.Second,
			}
			if err := challengeSrv.ListenAndServe(); err != http.ErrServerClosed {
				log.Printf("ACME HTTP challenge server stopped: %v", err)
			}
		}()
	} else {
		// Static cert: return the same certificate for every handshake.
		cert := serverCert // capture for closure
		uiGetCertificate = func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return &cert, nil
		}
	}

	// ─── Kerberos enrollment service (optional) ───────────────────────────────
	var kerberosvc *services.KerberosService
	if cfg.Kerberos.Enabled {
		var krbErr error
		kerberosvc, krbErr = services.NewKerberosService(services.KerberosConfig{
			Enabled:            cfg.Kerberos.Enabled,
			Realm:              cfg.Kerberos.Realm,
			KeytabFile:         cfg.Kerberos.KeytabFile,
			ServicePrincipal:   cfg.Kerberos.ServicePrincipal,
			DefaultNodeGroupID: cfg.Kerberos.DefaultNodeGroupID,
		})
		if krbErr != nil {
			log.Fatalf("Failed to initialize Kerberos service: %v", krbErr)
		}
		log.Printf("Kerberos enrollment enabled (realm=%s principal=%s default_group=%s)",
			cfg.Kerberos.Realm, cfg.Kerberos.ServicePrincipal, cfg.Kerberos.DefaultNodeGroupID)
	}

	// ─── Enrollment gRPC server (no mandatory client cert at TLS layer) ──
	// Require a verified client certificate for all RPCs except Enroll and
	// KerberosEnroll (both are bootstrapping calls that exchange credentials
	// for a signed certificate).
	exemptMethods := map[string]bool{
		"/bor.enrollment.v1.EnrollmentService/Enroll":         true,
		"/bor.enrollment.v1.EnrollmentService/KerberosEnroll": true,
	}

	enrollSrvImpl := grpcserver.NewEnrollmentServer(enrollSvc, cfg.Security.AdminToken)
	enrollSrvImpl.WithNodeArrivals(nodeMoves)
	if kerberosvc != nil {
		enrollSrvImpl.WithKerberosService(kerberosvc)
	}

	// Per-IP throttle on the unauthenticated bootstrap calls and on the
	// admin-token call, so neither token guessing nor CSR signing can be
	// driven at line rate. Runs before the certificate check.
	var enrollLimiter *ratelimit.Limiter
	if cfg.Security.EnrollRateLimit > 0 {
		enrollLimiter = ratelimit.New(cfg.Security.EnrollRateLimit, time.Minute)
	}
	throttledMethods := map[string]bool{
		"/bor.enrollment.v1.EnrollmentService/Enroll":                true,
		"/bor.enrollment.v1.EnrollmentService/KerberosEnroll":        true,
		"/bor.enrollment.v1.EnrollmentService/CreateEnrollmentToken": true,
	}

	enrollGrpcSrv := grpc.NewServer(append(grpcHardeningOptions(),
		grpc.ChainUnaryInterceptor(
			grpcserver.RateLimitInterceptor(throttledMethods, enrollLimiter),
			grpcserver.RequireClientCertInterceptor(exemptMethods, revocationRepo),
		),
		grpc.StreamInterceptor(grpcserver.RequireClientCertStreamInterceptor(exemptMethods, revocationRepo)),
	)...)
	enrollpb.RegisterEnrollmentServiceServer(enrollGrpcSrv, enrollSrvImpl)

	// ─── Agent policy server (:8444) — RequireAndVerifyClientCert ────────
	// TLS 1.3 minimum: agent-only port, no browser clients, strongest TLS.
	// Always uses the internal CA-signed cert (serverCert) so agents can
	// verify it against the CA cert they received during enrollment, even
	// when ACME is active on the UI port.
	strictCrypto := cfg.Security.CryptoStrict
	agentTLSConfig := &tls.Config{
		// With the post-quantum CA, an ML-DSA-87 certificate for agents
		// that trust it; the classical one for everyone else.
		// (Certificates stays empty: Go consults GetCertificate without
		// SNI only then, and agents may connect by IP address.)
		GetCertificate: agentServerCertificate(&serverCert, pqServerCert),
		ClientCAs:      caTrust.ClientCAs(),
		ClientAuth:     tls.RequireAndVerifyClientCert,
		MinVersion:     tls.VersionTLS13,
		NextProtos:     []string{"h2"},
		// ML-KEM-1024 hybrid; P-384 only for agents released before the
		// post-quantum profile, unless BOR_CRYPTO_STRICT is set.
		CurvePreferences: tlsprofile.AgentServerCurves(strictCrypto),
	}
	agentTLSConfig.GetConfigForClient = withCurrentClientCAs(agentTLSConfig, caTrust)

	policyGrpcSrv := newAgentGRPCServer(agentTLSConfig, agentMaxConnectionAge,
		grpc.UnaryInterceptor(grpcserver.RequireClientCertInterceptor(map[string]bool{}, revocationRepo)),
		grpc.StreamInterceptor(grpcserver.RequireClientCertStreamInterceptor(map[string]bool{}, revocationRepo)),
	)
	policySrv := grpcserver.NewPolicyServer(policySvc, nodeSvc, settingsSvc, auditSvc, enrollSvc, dconfRepo, polkitRepo, policyHub).
		WithDiskEncryptionService(diskEncSvc).
		WithTangResponder(tangResponderSvc).
		WithKConfigRepository(kconfigRepo).
		WithSystemdRepository(systemdRepo).
		WithSystemdActions(systemdActions).
		WithMacRepository(macRepo).
		WithUpdatesRepository(updatesRepo).
		WithNodeFactsRepository(factsRepo).
		WithNetworkRepository(networkRepo).
		WithSecrets(secretStore).
		WithMacActions(macActions).
		WithRemoteShell(remoteShellSvc).
		WithUpdatesActions(updatesActions).
		WithComplianceListener(extLogins).
		WithCATrust(caTrust, nodeRepo).
		WithNodeMoves(nodeMoves).
		WithPostQuantumIssuing(pqCA != nil && cfg.CA.PostQuantum)
	if cluster.attached != nil {
		policySrv.WithNodeConnections(cluster.attached).WithSessionPeers(cluster)
	}
	pb.RegisterPolicyServiceServer(policyGrpcSrv, policySrv)
	// A replaced secret reaches the nodes of the policies that use it.
	secretStore.OnChanged(func(groupIDs []string) { policyHub.PublishResync(groupIDs...) })
	// Staged rollouts of Network policies are decided twice a minute.
	go policySrv.RunNetworkRollouts(context.Background(), 30*time.Second)

	// ─── UI + Enrollment server (:8443) — VerifyClientCertIfGiven ────────
	// Key exchange prefers post-quantum hybrids (ML-KEM); the only
	// classical fallback is P-384, and BOR_CRYPTO_STRICT removes it and
	// requires TLS 1.3. TLS 1.2 is limited to ECDHE + AES-GCM.
	// See the tlsprofile package of the platform module for the rationale.
	uiTLSConfig := &tls.Config{
		GetCertificate:   uiGetCertificate, // ACME or static, set above
		ClientCAs:        caTrust.ClientCAs(),
		ClientAuth:       tls.VerifyClientCertIfGiven,
		MinVersion:       platformtls.WebMinVersion(strictCrypto),
		NextProtos:       uiNextProtos, // includes ACME ALPNProto when ACME is enabled
		CipherSuites:     platformtls.TLS12CipherSuites(),
		CurvePreferences: platformtls.WebCurves(strictCrypto),
	}

	// Count what clients negotiate, to tell when strict cryptography can
	// be turned on. No client addresses are recorded.
	uiTLSConfig.VerifyConnection = func(state tls.ConnectionState) error { //nolint:gocritic // hugeParam: signature set by crypto/tls
		version, group := outboundtls.Web.Observe(&state)
		webTLSHandshakes.WithLabelValues(version, group).Inc()
		return nil
	}

	uiTLSConfig.GetConfigForClient = withCurrentClientCAs(uiTLSConfig, caTrust)

	// Security headers + CSRF applied to HTTP only, not gRPC.
	webHandler := api.SecurityHeadersMiddleware(api.CSRFMiddleware(mux))
	cluster.serve(webHandler, grpcserver.NewPeerServer(policySrv, grpcHardeningOptions()...))
	uiGrpcRouter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isGRPC(r) {
			enrollGrpcSrv.ServeHTTP(w, r)
		} else {
			webHandler.ServeHTTP(w, r)
		}
	})

	uiServer := &http.Server{
		Handler:           uiGrpcRouter,
		TLSConfig:         uiTLSConfig,
		ReadHeaderTimeout: 10 * time.Second,
		// A connection nobody uses is closed. Reading and writing have no
		// limit here: terminal and desktop sessions and uploads last long.
		// The sign-in routes limit their own bodies.
		IdleTimeout: 2 * time.Minute,
	}

	// The agent port is served by grpc-go itself, see newAgentGRPCServer.
	// A balancer in front of the ports can pass on the client address.
	listen := func(what, addr string) net.Listener {
		l, listenErr := net.Listen("tcp", addr)
		if listenErr != nil {
			log.Fatalf("%s server: listen on %s: %v", what, addr, listenErr)
		}
		return proxyproto.NewListener(l, cfg.Server.ProxyProtocolFrom)
	}
	uiListener := listen("UI", cfg.Server.EnrollmentAddr())
	agentListener := listen("Agent", cfg.Server.PolicyAddr())
	if len(cfg.Server.ProxyProtocolFrom) > 0 {
		log.Printf("PROXY protocol expected from %v", cfg.Server.ProxyProtocolFrom)
	}

	// ─── Prometheus metrics server (plain HTTP, separate port) ───────────
	metricsCollector := metrics.NewBorCollector(
		nodeRepo, policyRepo, policyBindingRepo,
		auditLogRepo, userRepo, dconfRepo, flatpakRepo, luksRepo,
	)
	healthCheck, healthErr := db.NewHealthCheck()
	if healthErr != nil {
		log.Fatalf("Failed to prepare the health check: %v", healthErr)
	}
	health := metrics.NewHealthHandler(healthCheck.Check)
	metricsServer := metrics.NewServer(cfg.Metrics.ListenAddr, cfg.Metrics.BearerToken, health, extLogins.Collectors(), metricsCollector, agentPackageDownloads, flatpakRefreshes, luksEscrowOps, luksReveals, tangRecoveries, webTLSHandshakes)

	// Start both servers.
	go func() {
		if err := uiServer.ServeTLS(uiListener, "", ""); err != http.ErrServerClosed {
			log.Fatalf("UI server error: %v", err)
		}
	}()

	go func() {
		if err := policyGrpcSrv.Serve(agentListener); err != nil {
			log.Fatalf("Agent server error: %v", err)
		}
	}()

	go func() {
		if cfg.Metrics.TLSCertFile != "" && cfg.Metrics.TLSKeyFile != "" {
			log.Printf("Metrics (Prometheus) listening on https://%s/metrics (TLS)", cfg.Metrics.ListenAddr)
			if err := metricsServer.ListenAndServeTLS(cfg.Metrics.TLSCertFile, cfg.Metrics.TLSKeyFile); err != http.ErrServerClosed {
				log.Printf("Metrics server error: %v", err)
			}
		} else {
			log.Printf("Metrics (Prometheus) listening on http://%s/metrics", cfg.Metrics.ListenAddr)
			if err := metricsServer.ListenAndServe(); err != http.ErrServerClosed {
				log.Printf("Metrics server error: %v", err)
			}
		}
	}()

	if tangResponderServer != nil {
		go func() {
			log.Printf("Tang responder listening on http://%s (clients use %s)", cfg.DiskEncryption.TangListen, cfg.DiskEncryption.TangURL)
			if err := tangResponderServer.ListenAndServe(); err != http.ErrServerClosed {
				log.Fatalf("Tang responder error: %v", err)
			}
		}()
	}

	log.Printf("HTTPS + enrollment gRPC listening on %s", cfg.Server.EnrollmentAddr())
	log.Printf("Agent policy gRPC (mTLS) listening on %s", cfg.Server.PolicyAddr())

	// Block until shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down server...")
	// The monitoring port answers until the other ones are closed.
	health.Stopping()
	flatpakManager.Stop()
	diskEncSvc.StopJanitor()
	// The policy streams of the agents never end by themselves, so waiting
	// for them always takes all the time it is given. They get a short
	// time of their own, and the requests of the web UI and the API a full
	// one after it: before, the streams used up the one budget and every
	// request in flight was cut off.
	streamCtx, streamCancel := context.WithTimeout(context.Background(), 3*time.Second)
	stopGRPC(streamCtx, enrollGrpcSrv)
	stopGRPC(streamCtx, policyGrpcSrv)
	streamCancel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := uiServer.Shutdown(ctx); err != nil {
		log.Printf("UI server shutdown error: %v", err)
	}
	if tangResponderServer != nil {
		if err := tangResponderServer.Shutdown(ctx); err != nil {
			log.Printf("Tang responder shutdown error: %v", err)
		}
	}
	if err := metricsServer.Shutdown(ctx); err != nil {
		log.Printf("Metrics server shutdown error: %v", err)
	}
	// Modules end the work they started themselves, after the last
	// request: what is in flight there gets a time of its own to finish.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	exthost.Stop(stopCtx, opts.Extensions)
	stopCancel()
	if cluster.attached != nil {
		// The shutdown above may have used up its time.
		leaveCtx, leaveCancel := context.WithTimeout(context.Background(), 5*time.Second)
		cluster.attached.Leave(leaveCtx)
		leaveCancel()
	}
	if syslogSink != nil {
		syslogSink.Close()
	}

	log.Println("Server stopped")
}

// hubAgents lets extension modules ask connected agents to re-sync.
type hubAgents struct{ hub *grpcserver.PolicyHub }

func (a hubAgents) Resync(nodeName string) bool { return a.hub.PublishNodeResync(nodeName) }

// syslogSIEM forwards extension module messages through the audit syslog
// sink.
type syslogSIEM struct{ sink *platformaudit.SyslogSink }

func (s syslogSIEM) Format() string                    { return string(s.sink.Format()) }
func (s syslogSIEM) Forward(body string, severity int) { s.sink.ForwardRaw(body, severity) }

// ResetMFA connects to the database using environment config, looks up the
// user by username, and deletes their MFA record (the -reset-mfa recovery
// path for a locked-out administrator).
func ResetMFA(username string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	db, err := database.New(&database.Config{
		Host:     cfg.Database.Host,
		Port:     cfg.Database.Port,
		User:     cfg.Database.User,
		Password: cfg.Database.Password,
		Database: cfg.Database.Database,
		SSLMode:  cfg.Database.SSLMode,
	})
	if err != nil {
		return fmt.Errorf("connect to database: %w", err)
	}
	defer func() { _ = db.Close() }()

	userRepo := database.NewUserRepository(db)
	ctx := context.Background()
	user, err := userRepo.GetByUsername(ctx, username)
	if err != nil {
		return fmt.Errorf("look up user: %w", err)
	}
	if user == nil {
		return fmt.Errorf("user %q not found", username)
	}

	// The reset is recorded before it happens: if the audit log cannot be
	// written, the reset is refused, so a second factor is never removed
	// without a trace.
	auditRepo := database.NewAuditLogRepository(db)
	if err := auditRepo.Create(ctx, resetMFAAuditEntry(user.Username, "requested")); err != nil {
		return fmt.Errorf("write audit record (MFA not reset): %w", err)
	}

	mfaRepo := database.NewMFARepository(db)
	if err := mfaRepo.Delete(ctx, user.ID); err != nil {
		if aerr := auditRepo.Create(ctx, resetMFAAuditEntry(user.Username, "failed")); aerr != nil {
			log.Printf("reset-mfa: write failure audit record: %v", aerr)
		}
		return fmt.Errorf("delete MFA record: %w", err)
	}
	if err := auditRepo.Create(ctx, resetMFAAuditEntry(user.Username, "completed")); err != nil {
		log.Printf("reset-mfa: write completion audit record: %v", err)
	}

	log.Printf("MFA disabled for user %q (id=%s)", username, user.ID)
	return nil
}

// resetMFAAuditEntry builds the audit record for the -reset-mfa command.
// The actor is the operating system account that ran the command, since no
// Bor user is signed in.
func resetMFAAuditEntry(target, stage string) *models.AuditLog {
	osUser := "unknown"
	if u, err := userdb.Current(); err == nil {
		osUser = u.Name
	}
	host, _ := os.Hostname()
	details, _ := json.Marshal(map[string]string{
		"via":     "bor-server -reset-mfa",
		"stage":   stage,
		"os_user": osUser,
		"host":    host,
	})
	return &models.AuditLog{
		Username:     "local:" + osUser,
		Action:       "auth.mfa.reset",
		ResourceType: "auth",
		ResourceID:   target,
		Details:      string(details),
	}
}
