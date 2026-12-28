// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package config provides server configuration loading.
package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds application configuration.
type Config struct {
	Database       DatabaseConfig
	Server         ServerConfig
	Security       SecurityConfig
	LDAP           LDAPConfig
	Kerberos       KerberosConfig
	TLS            TLSConfig
	CA             CAConfig
	WebAuthn       WebAuthnConfig
	Metrics        MetricsConfig
	Audit          AuditConfig
	UI             UIConfig
	ACME           ACMEConfig
	AgentRepo      AgentRepoConfig
	FlatpakCatalog FlatpakCatalogConfig
	DiskEncryption DiskEncryptionConfig
	Secrets        SecretsConfig
	RemoteShell    RemoteShellConfig
	RemoteDesktop  RemoteDesktopConfig
}

// RemoteDesktopConfig is the configuration-file switch of desktop
// assistance.
type RemoteDesktopConfig struct {
	// Enabled false removes the feature whatever the settings in the
	// console say. Default true (the feature still has to be switched on
	// in Settings).
	Enabled bool // BOR_REMOTE_DESKTOP
}

// RemoteShellConfig is the configuration-file switch of the remote shell.
type RemoteShellConfig struct {
	// Enabled false removes the feature whatever the settings in the
	// console say: no session can be requested and the switch in Settings
	// is locked. Default true (the feature still has to be switched on in
	// Settings).
	Enabled bool // BOR_REMOTE_SHELL
}

// SecretsConfig configures where the secrets manager keeps values. The
// key that encrypts them in the database is the server's key-encryption
// key (DiskEncryptionConfig.EscrowKEKFile, also BOR_MASTER_KEY_FILE).
type SecretsConfig struct {
	// Backend protects new secrets: builtin (default), vault-transit or
	// vault-kv.
	Backend string // BOR_SECRETS_BACKEND
	Vault   VaultConfig
}

// VaultConfig reaches a HashiCorp Vault or OpenBao server. It is used
// when Address is set.
type VaultConfig struct {
	Address           string // BOR_VAULT_ADDR
	Namespace         string // BOR_VAULT_NAMESPACE
	CAFile            string // BOR_VAULT_CA_FILE
	AuthMethod        string // BOR_VAULT_AUTH_METHOD: token (default), approle, kubernetes
	AuthMount         string // BOR_VAULT_AUTH_MOUNT
	TokenFile         string // BOR_VAULT_TOKEN_FILE
	RoleID            string // BOR_VAULT_ROLE_ID
	SecretIDFile      string // BOR_VAULT_SECRET_ID_FILE
	KubernetesRole    string // BOR_VAULT_KUBERNETES_ROLE
	KubernetesJWTFile string // BOR_VAULT_KUBERNETES_JWT_FILE
	TransitMount      string // BOR_VAULT_TRANSIT_MOUNT (default transit)
	TransitKey        string // BOR_VAULT_TRANSIT_KEY
	KVMount           string // BOR_VAULT_KV_MOUNT (default secret)
	KVPrefix          string // BOR_VAULT_KV_PREFIX (default bor)
	TimeoutSeconds    int    // BOR_VAULT_TIMEOUT_SECONDS (default 10)
}

// DiskEncryptionConfig configures LUKS recovery-key escrow and the
// built-in Tang responder. Without a
// KEK the escrow RPCs fail closed and the policy editor shows a blocking
// warning.
type DiskEncryptionConfig struct {
	// EscrowKEKFile holds 32 random bytes (raw or base64) and must not be
	// group- or world-readable. Required for recovery-key escrow.
	EscrowKEKFile string // BOR_ESCROW_KEK_FILE
	// EscrowKEKID is the label stored per record (default "file-1").
	EscrowKEKID string // BOR_ESCROW_KEK_ID
	// EscrowKEKPreviousFiles keeps old KEKs readable during rotation.
	// Comma-separated "id=path" entries; a background job rewraps records.
	EscrowKEKPreviousFiles []string // BOR_ESCROW_KEK_PREVIOUS_FILES
	// EscrowPKCS11KeyLabel selects an AES KEK on the HSM that already holds
	// the CA key (requires the pkcs11 build tag).
	EscrowPKCS11KeyLabel string // BOR_MASTER_KEY_PKCS11_KEY_LABEL, BOR_ESCROW_PKCS11_KEY_LABEL
	// EscrowPKCS11 is the token that holds the key-encryption key. Its
	// library, token label and PIN default to those of the CA key; its
	// KeyLabel is not used (EscrowPKCS11KeyLabel is).
	EscrowPKCS11 PKCS11Config // BOR_MASTER_KEY_PKCS11_LIB, _TOKEN_LABEL, _PIN
	// EscrowPKCS11PreviousKeyLabels are earlier key-encryption keys on
	// the same token, readable until their records are rewrapped.
	EscrowPKCS11PreviousKeyLabels []string // BOR_MASTER_KEY_PKCS11_PREVIOUS_KEY_LABELS
	// RequireMFAForReveal demands a second factor during step-up before a
	// recovery key is revealed (NIS2: MFA for privileged access).
	RequireMFAForReveal bool // BOR_ESCROW_REQUIRE_MFA - default true
	// RequireRevealApproval makes every reveal wait for the approval of a
	// second person who holds disk_encryption:approve_reveal.
	RequireRevealApproval bool // BOR_ESCROW_REQUIRE_APPROVAL - default false
	// RetiredRetentionDays keeps retired keys revealable before they are
	// crypto-shredded (covers disks restored from older header backups).
	RetiredRetentionDays int // BOR_ESCROW_RETIRED_RETENTION_DAYS - default 30
	// OrphanRetentionDays keeps keys of volumes whose node was deleted.
	OrphanRetentionDays int // BOR_ESCROW_ORPHAN_RETENTION_DAYS - default 90
	// TangListen is the address the built-in Tang responder listens on,
	// plain HTTP like any Tang server ("" = off).
	TangListen string // BOR_TANG_LISTEN
	// TangURL is the address clients reach the responder at from their
	// initramfs, e.g. http://bor.example.com:8445. Required with TangListen.
	TangURL string // BOR_TANG_URL
	// TangAllowedNetworks are the CIDRs recovery requests are answered
	// for; empty allows every network.
	TangAllowedNetworks []string // BOR_TANG_ALLOWED_NETWORKS
}

// AgentRepoConfig locates the static agent package repository that the
// server offers at /agent/* (download links, the deploy wizard and the
// locally-hosted apt/dnf repositories). The tree is assembled and signed at
// release build time (scripts/assemble-agent-repo.sh) and shipped inside the
// bor-server package and container image. When the directory is missing or
// holds no manifest.json the feature is off and /agent/* returns 404.
type AgentRepoConfig struct {
	Dir string // BOR_AGENT_REPO_DIR – default /usr/share/bor/agent-repo
}

// FlatpakCatalogConfig controls the server-side Flatpak application catalog
// (Settings → Flatpak repositories). RefreshEnabled=false disables every
// outbound AppStream download — the right setting for air-gapped servers;
// catalogs can still be uploaded by hand through the UI.
type FlatpakCatalogConfig struct {
	RefreshEnabled bool // BOR_FLATPAK_CATALOG_REFRESH – default true
	MaxDownloadMB  int  // BOR_FLATPAK_CATALOG_MAX_DOWNLOAD_MB – default 64
	// AllowPrivateNetworks lets catalog fetches contact repositories on
	// RFC 1918 / CGNAT addresses (LAN mirrors). Loopback, link-local and
	// multicast addresses are refused regardless (SSRF hardening).
	AllowPrivateNetworks bool // BOR_FLATPAK_CATALOG_ALLOW_PRIVATE_NETWORKS – default false
}

// AuditConfig holds configuration for audit event forwarding.
type AuditConfig struct {
	Syslog        SyslogConfig
	RetentionDays int  // BOR_AUDIT_RETENTION_DAYS – purge audit logs older than N days (default 365; 0 disables)
	AnonymizeIPs  bool // BOR_AUDIT_ANONYMIZE_IPS – truncate IPs to /24 (v4) or /48 (v6) before storing
	// TrustedProxies lists the reverse proxies whose X-Forwarded-For and
	// X-Real-IP headers are believed when recording a client IP. A request
	// from any other peer is recorded with its TCP peer address.
	TrustedProxies []netip.Prefix // BOR_TRUSTED_PROXIES - comma-separated IPs or CIDRs (default: none)
}

// SyslogConfig holds configuration for the syslog audit sink.
type SyslogConfig struct {
	Enabled   bool   // BOR_AUDIT_SYSLOG_ENABLED
	Network   string // BOR_AUDIT_SYSLOG_NETWORK  "udp" | "tcp" | "tcp+tls" (default: "udp")
	Addr      string // BOR_AUDIT_SYSLOG_ADDR      host:port (default: "localhost:514")
	Format    string // BOR_AUDIT_SYSLOG_FORMAT    "cef" | "ocsf" (default: "cef")
	Facility  int    // BOR_AUDIT_SYSLOG_FACILITY  0-23 (default: 16 = local0)
	TLSCAFile string // BOR_AUDIT_SYSLOG_TLS_CA    path to PEM CA cert for tcp+tls
}

// MetricsConfig holds Prometheus metrics endpoint configuration.
type MetricsConfig struct {
	// ListenAddr is the host:port for the Prometheus /metrics endpoint.
	// Defaults to "127.0.0.1:9090". Set BOR_METRICS_ADDR (or metrics.listen_addr
	// in server.yaml) to expose on a management network interface instead, e.g.
	// "192.168.1.10:9090". Leave the host part empty ("":9090) to bind all interfaces.
	// The endpoint serves plain HTTP — protect it with a firewall when not on localhost.
	ListenAddr string // BOR_METRICS_ADDR, default "127.0.0.1:9090"

	// BearerToken, when non-empty, requires every scrape request to carry
	// "Authorization: Bearer <token>". Leave unset for unauthenticated access
	// (appropriate when the listener is bound to localhost only).
	BearerToken string // BOR_METRICS_TOKEN, optional

	// TLSCertFile and TLSKeyFile, when both set, enable HTTPS on the metrics
	// endpoint. Useful when the scraper is on a different host.
	TLSCertFile string // BOR_METRICS_TLS_CERT_FILE, optional
	TLSKeyFile  string // BOR_METRICS_TLS_KEY_FILE, optional
}

// UIConfig holds configuration for the web frontend.
type UIConfig struct {
	// PrivacyPolicyURL, when set, shows a privacy policy link in the sidebar footer.
	// Complies with GDPR Article 13 transparency requirements.
	PrivacyPolicyURL string // BOR_PRIVACY_POLICY_URL, optional
}

// ACMEConfig holds ACME (RFC 8555) automatic certificate provisioning settings
// for the UI HTTPS port. Supports Let's Encrypt and any other ACME-compatible
// certificate authority.
type ACMEConfig struct {
	// Enabled activates ACME certificate provisioning for the UI port (8443).
	// When true, BOR_TLS_CERT_FILE and BOR_TLS_KEY_FILE must not be set, and
	// at least one domain must be configured via BOR_ACME_DOMAINS.
	Enabled bool // BOR_ACME_ENABLED

	// DirectoryURL is the ACME directory URL of the certificate authority.
	// When empty, Let's Encrypt production is used. Any RFC 8555-compliant CA
	// is supported by providing its directory URL here.
	// Well-known values:
	//   Let's Encrypt production: https://acme-v02.api.letsencrypt.org/directory
	//   Let's Encrypt staging:    https://acme-staging-v02.api.letsencrypt.org/directory
	//   ZeroSSL:                  https://acme.zerossl.com/v2/DV90
	//   Buypass:                  https://api.buypass.com/acme/directory
	//   Google Trust Services:    https://dv.acme-v02.api.pki.goog/directory
	DirectoryURL string // BOR_ACME_DIRECTORY

	// Email is the contact address registered with the ACME CA.
	// Required; used by CAs for expiry notifications and account recovery.
	Email string // BOR_ACME_EMAIL

	// Domains is the whitelist of domain names the server may request
	// certificates for. At least one entry is required when ACME is enabled.
	Domains []string // BOR_ACME_DOMAINS (comma-separated)

	// CacheDir is the directory where ACME account keys and issued
	// certificates are persisted across restarts.
	// Default: /var/lib/bor/acme
	CacheDir string // BOR_ACME_CACHE_DIR

	// HTTPPort is the local port for the ACME HTTP-01 challenge listener.
	// The ACME CA must be able to reach this port over plain HTTP on each
	// validated domain (typically port 80, or via a reverse-proxy forward).
	// Default: 80
	HTTPPort int // BOR_ACME_HTTP_PORT
}

// WebAuthnConfig holds WebAuthn (FIDO2) relying party configuration.
type WebAuthnConfig struct {
	RPID        string   // BOR_WEBAUTHN_RPID        — relying party ID (domain, e.g. "bor.example.com")
	RPOrigins   []string // BOR_WEBAUTHN_ORIGINS      — comma-separated allowed origins
	DisplayName string   // BOR_WEBAUTHN_DISPLAY_NAME — human-readable RP name
}

// DatabaseConfig holds database configuration.
type DatabaseConfig struct {
	Host     string
	Port     int
	User     string
	Password string
	Database string
	SSLMode  string
}

// ServerConfig holds server configuration.
type ServerConfig struct {
	Address        string   // BOR_ADDRESS – server hostname or IP (no port; default "")
	EnrollmentPort int      // BOR_ENROLLMENT_PORT – UI + enrollment gRPC listen port (default 8443)
	PolicyPort     int      // BOR_POLICY_PORT – mTLS agent policy gRPC listen port (default 8444)
	Hostnames      []string // BOR_HOSTNAMES – additional SANs for the auto-generated TLS cert
	// ProxyProtocolFrom lists the load balancers that begin every
	// connection to the two ports with a PROXY protocol header.
	ProxyProtocolFrom []netip.Prefix // BOR_PROXY_PROTOCOL_FROM - comma-separated IPs or CIDRs (default: none)
}

// EnrollmentAddr returns the host:port for the UI + enrollment server.
func (s *ServerConfig) EnrollmentAddr() string {
	return fmt.Sprintf("%s:%d", s.Address, s.EnrollmentPort)
}

// PolicyAddr returns the host:port for the mTLS agent policy server.
func (s *ServerConfig) PolicyAddr() string {
	return fmt.Sprintf("%s:%d", s.Address, s.PolicyPort)
}

// SecurityConfig holds security configuration.
type SecurityConfig struct {
	JWTSecret       string
	JWTLifetime     time.Duration // BOR_JWT_LIFETIME, default 1h
	RefreshLifetime time.Duration // BOR_REFRESH_LIFETIME, default 24h
	TLSEnabled      bool
	TLSCertFile     string
	TLSKeyFile      string
	AdminToken      string // BOR_ADMIN_TOKEN – static admin token for gRPC enrollment calls
	AdminPassword   string // BOR_ADMIN_PASSWORD – initial admin password (used once on first startup when no users exist)
	// EnrollRateLimit caps Enroll, KerberosEnroll and CreateEnrollmentToken
	// calls per client IP per minute. 0 disables the limit.
	EnrollRateLimit int // BOR_ENROLL_RATE_LIMIT, default 60
	// LoginLockoutAttempts closes an account after this many wrong
	// passwords or codes inside LoginLockoutWindow, for the same time.
	// 0 switches the lockout off.
	LoginLockoutAttempts int           // BOR_LOGIN_LOCKOUT_ATTEMPTS, default 10
	LoginLockoutWindow   time.Duration // BOR_LOGIN_LOCKOUT_WINDOW, default 15m
	// PolicyRevisionSecondPerson makes the revision of a released policy
	// need a second person: whoever saved it last cannot publish it.
	PolicyRevisionSecondPerson bool // BOR_POLICY_REVISION_SECOND_PERSON - default false
	// CryptoStrict refuses classical-only key exchange on the server's own
	// listeners (post-quantum hybrids only, TLS 1.3 on the web UI port) and
	// refuses agent certificate requests whose key is not ECDSA P-384/P-521
	// or RSA-3072+. Agents released before the post-quantum TLS profile can
	// no longer connect or renew once this is enabled.
	CryptoStrict bool // BOR_CRYPTO_STRICT, default false
	// CryptoStrictOutbound limits the connections the server opens to other
	// services (directory, log collector, Tang, secrets manager, identity
	// provider, mail relay, webhooks) to TLS 1.3 with post-quantum hybrid
	// key exchange. A service that does not offer one can no longer be
	// reached. It is separate from CryptoStrict because those services are
	// upgraded on their own schedule.
	CryptoStrictOutbound bool // BOR_CRYPTO_STRICT_OUTBOUND, default false
}

// TLSConfig holds UI HTTPS TLS configuration.
type TLSConfig struct {
	CertFile   string // BOR_TLS_CERT_FILE – path to TLS certificate
	KeyFile    string // BOR_TLS_KEY_FILE  – path to TLS private key
	AutogenDir string // BOR_TLS_AUTOGEN_DIR – dir for auto-generated self-signed cert
}

// PKCS11Config holds PKCS#11 HSM configuration for the CA private key.
// When set, the CA private key is accessed via the HSM rather than a file on disk.
// The binary must be compiled with -tags pkcs11 to activate HSM support.
type PKCS11Config struct {
	Lib        string // BOR_CA_PKCS11_LIB        – path to PKCS#11 shared library (.so)
	TokenLabel string // BOR_CA_PKCS11_TOKEN_LABEL – label of the HSM token
	KeyLabel   string // BOR_CA_PKCS11_KEY_LABEL   – label of the CA private key object on the token
	PIN        string // BOR_CA_PKCS11_PIN         – token PIN (prefer env var; never commit to YAML)
}

// IsConfigured returns true when the minimum required PKCS#11 fields are all non-empty.
func (p PKCS11Config) IsConfigured() bool {
	return p.Lib != "" && p.TokenLabel != "" && p.KeyLabel != ""
}

// CAConfig holds internal CA configuration for issuing agent certs (mTLS).
type CAConfig struct {
	CertFile   string       // BOR_CA_CERT_FILE   – path to CA certificate
	KeyFile    string       // BOR_CA_KEY_FILE    – path to CA private key (unused when PKCS11 is set)
	AutogenDir string       // BOR_CA_AUTOGEN_DIR – dir for auto-generated CA
	PKCS11     PKCS11Config // optional: load CA key from PKCS#11 HSM instead of a file
	// Lifetime is the validity of the auto-generated CA certificate
	// (BOR_CA_LIFETIME, default 10y). It is applied only when the CA
	// certificate is first generated; an existing CA is never re-issued.
	Lifetime time.Duration
	// AgentTrust selects the CA certificates agents receive at enrollment
	// and verify the server against (BOR_CA_AGENT_TRUST): AgentTrustSigning
	// (default) or AgentTrustChain.
	AgentTrust string
	// PostQuantum runs an ML-DSA-87 CA next to the classical one
	// (BOR_CA_POST_QUANTUM, default false). Agents that support ML-DSA
	// move to it at their next heartbeat; see pki.PostQuantumCA. Needs a
	// build whose Go FIPS module implements ML-DSA (GOFIPS140=v1.26.0+).
	PostQuantum bool
}

// Values of CAConfig.AgentTrust.
const (
	// AgentTrustSigning hands agents the Bor signing certificate only.
	AgentTrustSigning = "signing"
	// AgentTrustChain hands agents the signing certificate and the external
	// authorities above it, so they accept a server certificate issued by
	// any CA under that root.
	AgentTrustChain = "chain"
)

// LDAPConfig holds LDAP connection configuration.
type LDAPConfig struct {
	Enabled bool
	Host    string
	Port    int
	// UseTLS enables LDAPS (TLS from the start, default port 636).
	UseTLS bool
	// StartTLS upgrades a plain LDAP connection (port 389) to TLS.
	// Mutually exclusive with UseTLS; UseTLS takes precedence when both are set.
	StartTLS bool
	// TLSCAFile is an optional path to a PEM CA certificate used to verify
	// the LDAP server certificate for LDAPS or StartTLS connections.
	// When empty the system cert pool is used.
	TLSCAFile string
	// TLSSkipVerify disables all TLS certificate verification for the LDAP
	// connection.  Intended for development / testing only.
	TLSSkipVerify bool
	BindDN        string
	BindPassword  string
	BaseDN        string
	// UserFilter is the LDAP search filter for locating users.
	// Use %s as a placeholder for the (escaped) username.
	// FreeIPA default: "(uid=%s)"
	// Active Directory default: "(sAMAccountName=%s)"
	UserFilter string
	// UPNSuffix, when set, attempts an additional bind as username+UPNSuffix
	// (e.g. "@EXAMPLE.COM") when the primary bind with a service account fails
	// to locate the user.  This is the UPN-style bind used by Active Directory.
	UPNSuffix    string
	AttrUsername string
	AttrEmail    string
	AttrFullName string
	// GroupBaseDN is the base DN for group membership searches.
	// Defaults to BaseDN when empty.
	GroupBaseDN string
	// GroupFilter is the LDAP filter used to retrieve the groups a user belongs
	// to.  Use %s as a placeholder for the (escaped) user DN.
	// Example (AD/FreeIPA): "(&(objectClass=group)(member=%s))"
	GroupFilter string
	// GroupMemberAttr is the attribute on a group object that lists its member
	// DNs.  Typically "member" (AD, FreeIPA) or "uniqueMember" (OpenLDAP).
	GroupMemberAttr string
	// AttrMemberOf is the user attribute that lists the group DNs the user
	// belongs to.  Typically "memberOf" (AD, FreeIPA).  When set, group
	// membership is resolved via this attribute instead of a separate search.
	AttrMemberOf string
	// PageSize controls LDAP result paging (RFC 2696).  0 disables paging.
	PageSize int
	// GroupRoleMap maps LDAP group CNs to Bor role names.
	// Set via BOR_LDAP_GROUP_ROLE_MAP="Domain Admins=Super Admin,IT Staff=Org Admin"
	// or the ldap.group_role_map YAML map.
	GroupRoleMap map[string]string
	// SyncUserGroups makes users join the Bor user groups that name one of
	// their LDAP groups (BOR_LDAP_SYNC_USER_GROUPS, default false).
	SyncUserGroups bool
}

// KerberosConfig holds Kerberos/GSSAPI configuration for token-free agent enrollment.
// Domain-joined nodes authenticate using the machine keytab (/etc/krb5.keytab)
// and a Kerberos service ticket, eliminating the need for manually generated
// enrollment tokens.  Supported by FreeIPA and Active Directory (Samba AD).
type KerberosConfig struct {
	// Enabled activates the KerberosEnroll gRPC endpoint.
	Enabled bool // BOR_KERBEROS_ENABLED
	// Realm is the Kerberos realm, e.g. "EXAMPLE.COM".
	Realm string // BOR_KERBEROS_REALM
	// KeytabFile is the path to the service keytab file on disk.
	// The keytab must contain a key for ServicePrincipal.
	KeytabFile string // BOR_KERBEROS_KEYTAB
	// ServicePrincipal is the full Kerberos principal for the Bor service,
	// e.g. "HTTP/bor.example.com@EXAMPLE.COM".
	ServicePrincipal string // BOR_KERBEROS_PRINCIPAL
	// DefaultNodeGroupID is the node group ID that newly-enrolled Kerberos
	// agents are placed into when no group can be inferred from the principal.
	DefaultNodeGroupID string // BOR_KERBEROS_DEFAULT_NODE_GROUP
}

// fileConfig mirrors Config for YAML unmarshalling.
// Field names use lowercase_underscore YAML keys.
type fileConfig struct {
	Server struct {
		Address           string   `yaml:"address"`
		EnrollmentPort    int      `yaml:"enrollment_port"`
		PolicyPort        int      `yaml:"policy_port"`
		Hostnames         []string `yaml:"hostnames"`
		ProxyProtocolFrom []string `yaml:"proxy_protocol_from"`
	} `yaml:"server"`
	Database struct {
		Host     string `yaml:"host"`
		Port     int    `yaml:"port"`
		User     string `yaml:"user"`
		Password string `yaml:"password"`
		Name     string `yaml:"name"`
		SSLMode  string `yaml:"sslmode"`
	} `yaml:"database"`
	Security struct {
		JWTSecret       string `yaml:"jwt_secret"`
		JWTLifetime     string `yaml:"jwt_lifetime"`
		RefreshLifetime string `yaml:"refresh_lifetime"`
		AdminToken      string `yaml:"admin_token"`
		AdminPassword   string `yaml:"admin_password"`
		EnrollRateLimit *int   `yaml:"enroll_rate_limit"`
		// LoginLockoutAttempts, LoginLockoutWindow: see SecurityConfig.
		LoginLockoutAttempts *int   `yaml:"login_lockout_attempts"`
		LoginLockoutWindow   string `yaml:"login_lockout_window"`
		// PolicyRevisionSecondPerson: see SecurityConfig.
		PolicyRevisionSecondPerson bool `yaml:"policy_revision_second_person"`
		CryptoStrict               bool `yaml:"crypto_strict"`
		CryptoStrictOutbound       bool `yaml:"crypto_strict_outbound"`
		// The key-encryption key of the secrets manager and the
		// recovery-key escrow (same as disk_encryption.escrow_kek_*).
		MasterKeyFile          string   `yaml:"master_key_file"`
		MasterKeyID            string   `yaml:"master_key_id"`
		MasterKeyPreviousFiles []string `yaml:"master_key_previous_files"`
		MasterKeyPKCS11        struct {
			Lib               string   `yaml:"lib"`
			TokenLabel        string   `yaml:"token_label"`
			KeyLabel          string   `yaml:"key_label"`
			PIN               string   `yaml:"pin"` // prefer BOR_MASTER_KEY_PKCS11_PIN; avoid storing the PIN in YAML
			PreviousKeyLabels []string `yaml:"previous_key_labels"`
		} `yaml:"master_key_pkcs11"`
	} `yaml:"security"`
	TLS struct {
		CertFile   string `yaml:"cert_file"`
		KeyFile    string `yaml:"key_file"`
		AutogenDir string `yaml:"autogen_dir"`
	} `yaml:"tls"`
	CA struct {
		CertFile    string `yaml:"cert_file"`
		KeyFile     string `yaml:"key_file"`
		AutogenDir  string `yaml:"autogen_dir"`
		Lifetime    string `yaml:"lifetime"`
		AgentTrust  string `yaml:"agent_trust"`
		PostQuantum bool   `yaml:"post_quantum"`
		PKCS11      struct {
			Lib        string `yaml:"lib"`
			TokenLabel string `yaml:"token_label"`
			KeyLabel   string `yaml:"key_label"`
			PIN        string `yaml:"pin"` // prefer BOR_CA_PKCS11_PIN env var; avoid storing PIN in YAML
		} `yaml:"pkcs11"`
	} `yaml:"ca"`
	LDAP struct {
		Enabled         bool              `yaml:"enabled"`
		Host            string            `yaml:"host"`
		Port            int               `yaml:"port"`
		UseTLS          bool              `yaml:"use_tls"`
		StartTLS        bool              `yaml:"start_tls"`
		TLSCAFile       string            `yaml:"tls_ca_file"`
		TLSSkipVerify   bool              `yaml:"tls_skip_verify"`
		BindDN          string            `yaml:"bind_dn"`
		BindPassword    string            `yaml:"bind_password"`
		BaseDN          string            `yaml:"base_dn"`
		UserFilter      string            `yaml:"user_filter"`
		UPNSuffix       string            `yaml:"upn_suffix"`
		AttrUsername    string            `yaml:"attr_username"`
		AttrEmail       string            `yaml:"attr_email"`
		AttrFullName    string            `yaml:"attr_full_name"`
		GroupBaseDN     string            `yaml:"group_base_dn"`
		GroupFilter     string            `yaml:"group_filter"`
		GroupMemberAttr string            `yaml:"group_member_attr"`
		AttrMemberOf    string            `yaml:"attr_member_of"`
		PageSize        int               `yaml:"page_size"`
		GroupRoleMap    map[string]string `yaml:"group_role_map"`
		SyncUserGroups  bool              `yaml:"sync_user_groups"`
	} `yaml:"ldap"`
	Kerberos struct {
		Enabled            bool   `yaml:"enabled"`
		Realm              string `yaml:"realm"`
		KeytabFile         string `yaml:"keytab_file"`
		ServicePrincipal   string `yaml:"service_principal"`
		DefaultNodeGroupID string `yaml:"default_node_group_id"`
	} `yaml:"kerberos"`
	WebAuthn struct {
		RPID        string   `yaml:"rpid"`
		Origins     []string `yaml:"origins"`
		DisplayName string   `yaml:"display_name"`
	} `yaml:"webauthn"`
	Metrics struct {
		ListenAddr  string `yaml:"listen_addr"`
		BearerToken string `yaml:"bearer_token"`
		TLSCertFile string `yaml:"tls_cert_file"`
		TLSKeyFile  string `yaml:"tls_key_file"`
	} `yaml:"metrics"`
	UI struct {
		PrivacyPolicyURL string `yaml:"privacy_policy_url"`
	} `yaml:"ui"`
	AgentRepo struct {
		Dir string `yaml:"dir"`
	} `yaml:"agent_repo"`
	FlatpakCatalog struct {
		RefreshEnabled       bool `yaml:"refresh_enabled"`
		MaxDownloadMB        int  `yaml:"max_download_mb"`
		AllowPrivateNetworks bool `yaml:"allow_private_networks"`
	} `yaml:"flatpak_catalog"`
	RemoteShell struct {
		Enabled *bool `yaml:"enabled"`
	} `yaml:"remote_shell"`
	RemoteDesktop struct {
		Enabled *bool `yaml:"enabled"`
	} `yaml:"remote_desktop"`
	Secrets struct {
		Backend string `yaml:"backend"`
		Vault   struct {
			Address           string `yaml:"address"`
			Namespace         string `yaml:"namespace"`
			CAFile            string `yaml:"ca_file"`
			AuthMethod        string `yaml:"auth_method"`
			AuthMount         string `yaml:"auth_mount"`
			TokenFile         string `yaml:"token_file"`
			RoleID            string `yaml:"role_id"`
			SecretIDFile      string `yaml:"secret_id_file"`
			KubernetesRole    string `yaml:"kubernetes_role"`
			KubernetesJWTFile string `yaml:"kubernetes_jwt_file"`
			TransitMount      string `yaml:"transit_mount"`
			TransitKey        string `yaml:"transit_key"`
			KVMount           string `yaml:"kv_mount"`
			KVPrefix          string `yaml:"kv_prefix"`
			TimeoutSeconds    int    `yaml:"timeout_seconds"`
		} `yaml:"vault"`
	} `yaml:"secrets"`
	DiskEncryption struct {
		EscrowKEKFile          string   `yaml:"escrow_kek_file"`
		EscrowKEKID            string   `yaml:"escrow_kek_id"`
		EscrowKEKPreviousFiles []string `yaml:"escrow_kek_previous_files"`
		EscrowPKCS11KeyLabel   string   `yaml:"escrow_pkcs11_key_label"`
		RequireMFAForReveal    *bool    `yaml:"require_mfa_for_reveal"`
		RequireRevealApproval  bool     `yaml:"require_reveal_approval"`
		RetiredRetentionDays   int      `yaml:"retired_retention_days"`
		OrphanRetentionDays    int      `yaml:"orphan_retention_days"`
		TangListen             string   `yaml:"tang_listen"`
		TangURL                string   `yaml:"tang_url"`
		TangAllowedNetworks    []string `yaml:"tang_allowed_networks"`
	} `yaml:"disk_encryption"`
	ACME struct {
		Enabled      bool     `yaml:"enabled"`
		DirectoryURL string   `yaml:"directory_url"`
		Email        string   `yaml:"email"`
		Domains      []string `yaml:"domains"`
		CacheDir     string   `yaml:"cache_dir"`
		HTTPPort     int      `yaml:"http_port"`
	} `yaml:"acme"`
	Audit struct {
		RetentionDays  int      `yaml:"retention_days"`
		TrustedProxies []string `yaml:"trusted_proxies"`
		Syslog         struct {
			Enabled   bool   `yaml:"enabled"`
			Network   string `yaml:"network"`
			Addr      string `yaml:"addr"`
			Format    string `yaml:"format"`
			Facility  int    `yaml:"facility"`
			TLSCAFile string `yaml:"tls_ca"`
		} `yaml:"syslog"`
	} `yaml:"audit"`
}

// Load loads configuration from a YAML file (optional) and environment
// variables. Environment variables take precedence over the YAML file.
// The YAML file path is taken from BOR_CONFIG, defaulting to
// /etc/bor/server.yaml. A missing file is silently ignored.
func Load() (*Config, error) {
	fc := defaultFileConfig()

	cfgPath := getEnv("BOR_CONFIG", "/etc/bor/server.yaml")
	if data, err := os.ReadFile(cfgPath); err == nil { //nolint:gosec // config file path is admin-controlled
		if err := yaml.Unmarshal(data, &fc); err != nil {
			return nil, fmt.Errorf("failed to parse config file %s: %w", cfgPath, err)
		}
	}

	// ─── Database ──────────────────────────────────────────────────────────
	dbPortStr := getEnv("DB_PORT", strconv.Itoa(fc.Database.Port))
	dbPort, err := strconv.Atoi(dbPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid DB_PORT: %w", err)
	}

	// ─── Server ports ──────────────────────────────────────────────────────
	enrollPortStr := getEnv("BOR_ENROLLMENT_PORT", strconv.Itoa(fc.Server.EnrollmentPort))
	enrollPort, err := strconv.Atoi(enrollPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_ENROLLMENT_PORT: %w", err)
	}
	policyPortStr := getEnv("BOR_POLICY_PORT", strconv.Itoa(fc.Server.PolicyPort))
	policyPort, err := strconv.Atoi(policyPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_POLICY_PORT: %w", err)
	}

	// ─── LDAP ──────────────────────────────────────────────────────────────
	ldapEnabled := getEnvBool("LDAP_ENABLED", fc.LDAP.Enabled)
	ldapPortStr := getEnv("LDAP_PORT", strconv.Itoa(fc.LDAP.Port))
	ldapPort, err := strconv.Atoi(ldapPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP_PORT: %w", err)
	}
	ldapUseTLS := getEnvBool("LDAP_USE_TLS", fc.LDAP.UseTLS)
	ldapStartTLS := getEnvBool("LDAP_START_TLS", fc.LDAP.StartTLS)
	ldapTLSSkipVerify := getEnvBool("LDAP_TLS_SKIP_VERIFY", fc.LDAP.TLSSkipVerify)
	ldapPageSizeStr := getEnv("LDAP_PAGE_SIZE", strconv.Itoa(fc.LDAP.PageSize))
	ldapPageSize, err := strconv.Atoi(ldapPageSizeStr)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP_PAGE_SIZE: %w", err)
	}
	// BOR_LDAP_GROUP_ROLE_MAP overrides the YAML map entirely when set.
	ldapGroupRoleMap := fc.LDAP.GroupRoleMap
	if envMap := os.Getenv("BOR_LDAP_GROUP_ROLE_MAP"); envMap != "" {
		ldapGroupRoleMap = parseGroupRoleMap(envMap)
	}

	// ─── TLS ───────────────────────────────────────────────────────────────
	tlsCertFile := getEnv("BOR_TLS_CERT_FILE", fc.TLS.CertFile)
	tlsKeyFile := getEnv("BOR_TLS_KEY_FILE", fc.TLS.KeyFile)
	if (tlsCertFile != "" && tlsKeyFile == "") || (tlsCertFile == "" && tlsKeyFile != "") {
		return nil, fmt.Errorf("both BOR_TLS_CERT_FILE and BOR_TLS_KEY_FILE must be set, or neither")
	}

	// ─── ACME ──────────────────────────────────────────────────────────────
	acmeEnabled := getEnvBool("BOR_ACME_ENABLED", fc.ACME.Enabled)
	acmeDirectoryURL := getEnv("BOR_ACME_DIRECTORY", fc.ACME.DirectoryURL)
	acmeEmail := getEnv("BOR_ACME_EMAIL", fc.ACME.Email)
	acmeDomains := fc.ACME.Domains
	if envDomains := os.Getenv("BOR_ACME_DOMAINS"); envDomains != "" {
		acmeDomains = splitComma(envDomains)
	}
	acmeCacheDir := getEnv("BOR_ACME_CACHE_DIR", fc.ACME.CacheDir)
	acmeHTTPPortStr := getEnv("BOR_ACME_HTTP_PORT", strconv.Itoa(fc.ACME.HTTPPort))
	acmeHTTPPort, err := strconv.Atoi(acmeHTTPPortStr)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_ACME_HTTP_PORT: %w", err)
	}
	if acmeEnabled && (tlsCertFile != "" || tlsKeyFile != "") {
		return nil, fmt.Errorf("BOR_ACME_ENABLED and BOR_TLS_CERT_FILE/BOR_TLS_KEY_FILE are mutually exclusive")
	}
	if acmeEnabled && len(acmeDomains) == 0 {
		return nil, fmt.Errorf("BOR_ACME_ENABLED requires BOR_ACME_DOMAINS to be set (comma-separated list of domain names)")
	}
	if acmeEnabled && acmeEmail == "" {
		return nil, fmt.Errorf("BOR_ACME_ENABLED requires BOR_ACME_EMAIL to be set")
	}

	// ─── CA ────────────────────────────────────────────────────────────────
	caCertFile := getEnv("BOR_CA_CERT_FILE", fc.CA.CertFile)
	caKeyFile := getEnv("BOR_CA_KEY_FILE", fc.CA.KeyFile)
	if (caCertFile != "" && caKeyFile == "") || (caCertFile == "" && caKeyFile != "") {
		return nil, fmt.Errorf("both BOR_CA_CERT_FILE and BOR_CA_KEY_FILE must be set, or neither")
	}

	caLifetime, err := parseCALifetime(getEnv("BOR_CA_LIFETIME", fc.CA.Lifetime))
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_CA_LIFETIME: %w", err)
	}

	caAgentTrust := getEnv("BOR_CA_AGENT_TRUST", fc.CA.AgentTrust)
	if caAgentTrust != AgentTrustSigning && caAgentTrust != AgentTrustChain {
		return nil, fmt.Errorf("invalid BOR_CA_AGENT_TRUST %q: use %q or %q", caAgentTrust, AgentTrustSigning, AgentTrustChain)
	}

	// ─── CA PKCS#11 (optional HSM) ─────────────────────────────────────────
	pkcs11Lib := getEnv("BOR_CA_PKCS11_LIB", fc.CA.PKCS11.Lib)
	pkcs11TokenLabel := getEnv("BOR_CA_PKCS11_TOKEN_LABEL", fc.CA.PKCS11.TokenLabel)
	pkcs11KeyLabel := getEnv("BOR_CA_PKCS11_KEY_LABEL", fc.CA.PKCS11.KeyLabel)
	pkcs11PIN := getEnv("BOR_CA_PKCS11_PIN", fc.CA.PKCS11.PIN)

	// ─── Hostnames ─────────────────────────────────────────────────────────
	// BOR_HOSTNAMES env var accepts a comma-separated list and overrides the
	// YAML hostnames list entirely when set.
	hostnames := fc.Server.Hostnames
	if envHostnames := os.Getenv("BOR_HOSTNAMES"); envHostnames != "" {
		hostnames = splitComma(envHostnames)
	}

	// ─── WebAuthn ──────────────────────────────────────────────────────────
	webAuthnRPID := getEnv("BOR_WEBAUTHN_RPID", fc.WebAuthn.RPID)
	webAuthnOrigins := fc.WebAuthn.Origins
	if envOrigins := os.Getenv("BOR_WEBAUTHN_ORIGINS"); envOrigins != "" {
		webAuthnOrigins = splitComma(envOrigins)
	}
	webAuthnDisplayName := getEnv("BOR_WEBAUTHN_DISPLAY_NAME", fc.WebAuthn.DisplayName)
	if webAuthnDisplayName == "" {
		webAuthnDisplayName = "Bor Policy Manager"
	}

	// ─── Metrics ───────────────────────────────────────────────────────────
	metricsAddr := getEnv("BOR_METRICS_ADDR", fc.Metrics.ListenAddr)
	metricsToken := getEnv("BOR_METRICS_TOKEN", fc.Metrics.BearerToken)
	metricsTLSCert := getEnv("BOR_METRICS_TLS_CERT_FILE", fc.Metrics.TLSCertFile)
	metricsTLSKey := getEnv("BOR_METRICS_TLS_KEY_FILE", fc.Metrics.TLSKeyFile)
	if (metricsTLSCert != "" && metricsTLSKey == "") || (metricsTLSCert == "" && metricsTLSKey != "") {
		return nil, fmt.Errorf("both BOR_METRICS_TLS_CERT_FILE and BOR_METRICS_TLS_KEY_FILE must be set, or neither")
	}

	// ─── Audit syslog ──────────────────────────────────────────────────────
	syslogEnabled := getEnvBool("BOR_AUDIT_SYSLOG_ENABLED", fc.Audit.Syslog.Enabled)
	syslogNetwork := getEnv("BOR_AUDIT_SYSLOG_NETWORK", fc.Audit.Syslog.Network)
	syslogAddr := getEnv("BOR_AUDIT_SYSLOG_ADDR", fc.Audit.Syslog.Addr)
	syslogFormat := getEnv("BOR_AUDIT_SYSLOG_FORMAT", fc.Audit.Syslog.Format)
	syslogFacilityStr := getEnv("BOR_AUDIT_SYSLOG_FACILITY", strconv.Itoa(fc.Audit.Syslog.Facility))
	syslogFacility, err := strconv.Atoi(syslogFacilityStr)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_AUDIT_SYSLOG_FACILITY: %w", err)
	}
	syslogTLSCA := getEnv("BOR_AUDIT_SYSLOG_TLS_CA", fc.Audit.Syslog.TLSCAFile)

	// ─── Audit retention ───────────────────────────────────────────────────
	auditRetentionStr := getEnv("BOR_AUDIT_RETENTION_DAYS", strconv.Itoa(fc.Audit.RetentionDays))
	auditRetentionDays, err := strconv.Atoi(auditRetentionStr)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_AUDIT_RETENTION_DAYS: %w", err)
	}
	enrollRateLimit := 60
	if fc.Security.EnrollRateLimit != nil {
		enrollRateLimit = *fc.Security.EnrollRateLimit
	}
	if env := os.Getenv("BOR_ENROLL_RATE_LIMIT"); env != "" {
		if enrollRateLimit, err = strconv.Atoi(env); err != nil {
			return nil, fmt.Errorf("invalid BOR_ENROLL_RATE_LIMIT: %w", err)
		}
	}
	if enrollRateLimit < 0 {
		return nil, fmt.Errorf("invalid BOR_ENROLL_RATE_LIMIT: must be >= 0")
	}

	lockoutAttempts := 10
	if fc.Security.LoginLockoutAttempts != nil {
		lockoutAttempts = *fc.Security.LoginLockoutAttempts
	}
	if env := os.Getenv("BOR_LOGIN_LOCKOUT_ATTEMPTS"); env != "" {
		if lockoutAttempts, err = strconv.Atoi(env); err != nil {
			return nil, fmt.Errorf("invalid BOR_LOGIN_LOCKOUT_ATTEMPTS: %w", err)
		}
	}
	if lockoutAttempts < 0 {
		return nil, fmt.Errorf("invalid BOR_LOGIN_LOCKOUT_ATTEMPTS: must be >= 0")
	}
	lockoutWindowStr := fc.Security.LoginLockoutWindow
	if lockoutWindowStr == "" {
		lockoutWindowStr = "15m"
	}
	lockoutWindow, err := time.ParseDuration(getEnv("BOR_LOGIN_LOCKOUT_WINDOW", lockoutWindowStr))
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_LOGIN_LOCKOUT_WINDOW: %w", err)
	}
	if lockoutWindow < time.Minute {
		return nil, fmt.Errorf("invalid BOR_LOGIN_LOCKOUT_WINDOW: must be at least 1m")
	}

	trustedProxyList := fc.Audit.TrustedProxies
	if env := os.Getenv("BOR_TRUSTED_PROXIES"); env != "" {
		trustedProxyList = splitComma(env)
	}
	trustedProxies, err := parsePrefixes(trustedProxyList)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_TRUSTED_PROXIES: %w", err)
	}

	balancerList := fc.Server.ProxyProtocolFrom
	if env := os.Getenv("BOR_PROXY_PROTOCOL_FROM"); env != "" {
		balancerList = splitComma(env)
	}
	proxyProtocolFrom, err := parsePrefixes(balancerList)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_PROXY_PROTOCOL_FROM: %w", err)
	}

	// ─── JWT lifetimes ────────────────────────────────────────────────────
	jwtLifetimeStr := getEnv("BOR_JWT_LIFETIME", fc.Security.JWTLifetime)
	jwtLifetime, err := time.ParseDuration(jwtLifetimeStr)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_JWT_LIFETIME: %w", err)
	}
	refreshLifetimeStr := getEnv("BOR_REFRESH_LIFETIME", fc.Security.RefreshLifetime)
	refreshLifetime, err := time.ParseDuration(refreshLifetimeStr)
	if err != nil {
		return nil, fmt.Errorf("invalid BOR_REFRESH_LIFETIME: %w", err)
	}

	flatpakMaxDownloadMB := fc.FlatpakCatalog.MaxDownloadMB
	if v := os.Getenv("BOR_FLATPAK_CATALOG_MAX_DOWNLOAD_MB"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid BOR_FLATPAK_CATALOG_MAX_DOWNLOAD_MB: %q", v)
		}
		flatpakMaxDownloadMB = n
	}
	if flatpakMaxDownloadMB <= 0 {
		flatpakMaxDownloadMB = 64
	}

	// ─── Disk encryption / recovery-key escrow ─────────────────────────────
	// The key-encryption key protects escrowed recovery keys and the
	// secrets manager alike; BOR_MASTER_KEY_* and security.master_key_*
	// are the neutral names of the same settings.
	escrowPreviousFiles := fc.DiskEncryption.EscrowKEKPreviousFiles
	if len(escrowPreviousFiles) == 0 {
		escrowPreviousFiles = fc.Security.MasterKeyPreviousFiles
	}
	if v := os.Getenv("BOR_ESCROW_KEK_PREVIOUS_FILES"); v != "" {
		escrowPreviousFiles = splitComma(v)
	} else if v := os.Getenv("BOR_MASTER_KEY_PREVIOUS_FILES"); v != "" {
		escrowPreviousFiles = splitComma(v)
	}
	kekFile := getEnv("BOR_ESCROW_KEK_FILE", getEnv("BOR_MASTER_KEY_FILE", firstNonEmpty(fc.DiskEncryption.EscrowKEKFile, fc.Security.MasterKeyFile)))
	// The key-encryption key on a PKCS#11 token. Library, token and PIN
	// default to those of the CA key: one token often holds both.
	kekPKCS11 := PKCS11Config{
		Lib:        getEnv("BOR_MASTER_KEY_PKCS11_LIB", firstNonEmpty(fc.Security.MasterKeyPKCS11.Lib, pkcs11Lib)),
		TokenLabel: getEnv("BOR_MASTER_KEY_PKCS11_TOKEN_LABEL", firstNonEmpty(fc.Security.MasterKeyPKCS11.TokenLabel, pkcs11TokenLabel)),
		PIN:        getEnv("BOR_MASTER_KEY_PKCS11_PIN", firstNonEmpty(fc.Security.MasterKeyPKCS11.PIN, pkcs11PIN)),
	}
	kekPKCS11Label := getEnv("BOR_MASTER_KEY_PKCS11_KEY_LABEL", getEnv("BOR_ESCROW_PKCS11_KEY_LABEL",
		firstNonEmpty(fc.Security.MasterKeyPKCS11.KeyLabel, fc.DiskEncryption.EscrowPKCS11KeyLabel)))
	kekPKCS11Previous := fc.Security.MasterKeyPKCS11.PreviousKeyLabels
	if v := os.Getenv("BOR_MASTER_KEY_PKCS11_PREVIOUS_KEY_LABELS"); v != "" {
		kekPKCS11Previous = splitComma(v)
	}
	kekID := getEnv("BOR_ESCROW_KEK_ID", getEnv("BOR_MASTER_KEY_ID", firstNonEmpty(fc.DiskEncryption.EscrowKEKID, fc.Security.MasterKeyID)))
	vaultTimeout := fc.Secrets.Vault.TimeoutSeconds
	if v := os.Getenv("BOR_VAULT_TIMEOUT_SECONDS"); v != "" {
		if n, convErr := strconv.Atoi(v); convErr == nil {
			vaultTimeout = n
		}
	}
	escrowRequireMFA := true
	if fc.DiskEncryption.RequireMFAForReveal != nil {
		escrowRequireMFA = *fc.DiskEncryption.RequireMFAForReveal
	}
	escrowRequireMFA = getEnvBool("BOR_ESCROW_REQUIRE_MFA", escrowRequireMFA)
	escrowRetiredDays := fc.DiskEncryption.RetiredRetentionDays
	if escrowRetiredDays <= 0 {
		escrowRetiredDays = 30
	}
	if v := os.Getenv("BOR_ESCROW_RETIRED_RETENTION_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid BOR_ESCROW_RETIRED_RETENTION_DAYS: %q", v)
		}
		escrowRetiredDays = n
	}
	escrowOrphanDays := fc.DiskEncryption.OrphanRetentionDays
	if escrowOrphanDays <= 0 {
		escrowOrphanDays = 90
	}
	if v := os.Getenv("BOR_ESCROW_ORPHAN_RETENTION_DAYS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid BOR_ESCROW_ORPHAN_RETENTION_DAYS: %q", v)
		}
		escrowOrphanDays = n
	}
	tangAllowedNetworks := fc.DiskEncryption.TangAllowedNetworks
	if v := os.Getenv("BOR_TANG_ALLOWED_NETWORKS"); v != "" {
		tangAllowedNetworks = splitComma(v)
	}

	return &Config{
		Database: DatabaseConfig{
			Host:     getEnv("DB_HOST", fc.Database.Host),
			Port:     dbPort,
			User:     getEnv("DB_USER", fc.Database.User),
			Password: getEnv("DB_PASSWORD", fc.Database.Password),
			Database: getEnv("DB_NAME", fc.Database.Name),
			SSLMode:  getEnv("DB_SSLMODE", fc.Database.SSLMode),
		},
		Server: ServerConfig{
			Address:           getEnv("BOR_ADDRESS", fc.Server.Address),
			EnrollmentPort:    enrollPort,
			PolicyPort:        policyPort,
			Hostnames:         hostnames,
			ProxyProtocolFrom: proxyProtocolFrom,
		},
		Security: SecurityConfig{
			JWTSecret: resolveJWTSecret(getEnv("JWT_SECRET", fc.Security.JWTSecret),
				filepath.Join(filepath.Dir(getEnv("BOR_CA_AUTOGEN_DIR", fc.CA.AutogenDir)), "server-secret")),
			JWTLifetime:                jwtLifetime,
			RefreshLifetime:            refreshLifetime,
			TLSEnabled:                 getEnvBool("TLS_ENABLED", false),
			TLSCertFile:                getEnv("TLS_CERT_FILE", ""),
			TLSKeyFile:                 getEnv("TLS_KEY_FILE", ""),
			AdminToken:                 getEnv("BOR_ADMIN_TOKEN", fc.Security.AdminToken),
			AdminPassword:              getEnv("BOR_ADMIN_PASSWORD", fc.Security.AdminPassword),
			EnrollRateLimit:            enrollRateLimit,
			LoginLockoutAttempts:       lockoutAttempts,
			LoginLockoutWindow:         lockoutWindow,
			PolicyRevisionSecondPerson: getEnvBool("BOR_POLICY_REVISION_SECOND_PERSON", fc.Security.PolicyRevisionSecondPerson),
			CryptoStrict:               getEnvBool("BOR_CRYPTO_STRICT", fc.Security.CryptoStrict),
			CryptoStrictOutbound:       getEnvBool("BOR_CRYPTO_STRICT_OUTBOUND", fc.Security.CryptoStrictOutbound),
		},
		TLS: TLSConfig{
			CertFile:   tlsCertFile,
			KeyFile:    tlsKeyFile,
			AutogenDir: getEnv("BOR_TLS_AUTOGEN_DIR", fc.TLS.AutogenDir),
		},
		CA: CAConfig{
			CertFile:    caCertFile,
			KeyFile:     caKeyFile,
			AutogenDir:  getEnv("BOR_CA_AUTOGEN_DIR", fc.CA.AutogenDir),
			Lifetime:    caLifetime,
			AgentTrust:  caAgentTrust,
			PostQuantum: getEnvBool("BOR_CA_POST_QUANTUM", fc.CA.PostQuantum),
			PKCS11: PKCS11Config{
				Lib:        pkcs11Lib,
				TokenLabel: pkcs11TokenLabel,
				KeyLabel:   pkcs11KeyLabel,
				PIN:        pkcs11PIN,
			},
		},
		LDAP: LDAPConfig{
			Enabled:         ldapEnabled,
			Host:            getEnv("LDAP_HOST", fc.LDAP.Host),
			Port:            ldapPort,
			UseTLS:          ldapUseTLS,
			StartTLS:        ldapStartTLS,
			TLSCAFile:       getEnv("LDAP_TLS_CA_FILE", fc.LDAP.TLSCAFile),
			TLSSkipVerify:   ldapTLSSkipVerify,
			BindDN:          getEnv("LDAP_BIND_DN", fc.LDAP.BindDN),
			BindPassword:    getEnv("LDAP_BIND_PASSWORD", fc.LDAP.BindPassword),
			BaseDN:          getEnv("LDAP_BASE_DN", fc.LDAP.BaseDN),
			UserFilter:      getEnv("LDAP_USER_FILTER", fc.LDAP.UserFilter),
			UPNSuffix:       getEnv("LDAP_UPN_SUFFIX", fc.LDAP.UPNSuffix),
			AttrUsername:    getEnv("LDAP_ATTR_USERNAME", fc.LDAP.AttrUsername),
			AttrEmail:       getEnv("LDAP_ATTR_EMAIL", fc.LDAP.AttrEmail),
			AttrFullName:    getEnv("LDAP_ATTR_FULL_NAME", fc.LDAP.AttrFullName),
			GroupBaseDN:     getEnv("LDAP_GROUP_BASE_DN", fc.LDAP.GroupBaseDN),
			GroupFilter:     getEnv("LDAP_GROUP_FILTER", fc.LDAP.GroupFilter),
			GroupMemberAttr: getEnv("LDAP_GROUP_MEMBER_ATTR", fc.LDAP.GroupMemberAttr),
			AttrMemberOf:    getEnv("LDAP_ATTR_MEMBER_OF", fc.LDAP.AttrMemberOf),
			PageSize:        ldapPageSize,
			GroupRoleMap:    ldapGroupRoleMap,
			SyncUserGroups:  getEnvBool("BOR_LDAP_SYNC_USER_GROUPS", fc.LDAP.SyncUserGroups),
		},
		Kerberos: KerberosConfig{
			Enabled:            getEnvBool("BOR_KERBEROS_ENABLED", fc.Kerberos.Enabled),
			Realm:              getEnv("BOR_KERBEROS_REALM", fc.Kerberos.Realm),
			KeytabFile:         getEnv("BOR_KERBEROS_KEYTAB", fc.Kerberos.KeytabFile),
			ServicePrincipal:   getEnv("BOR_KERBEROS_PRINCIPAL", fc.Kerberos.ServicePrincipal),
			DefaultNodeGroupID: getEnv("BOR_KERBEROS_DEFAULT_NODE_GROUP", fc.Kerberos.DefaultNodeGroupID),
		},
		WebAuthn: WebAuthnConfig{
			RPID:        webAuthnRPID,
			RPOrigins:   webAuthnOrigins,
			DisplayName: webAuthnDisplayName,
		},
		Metrics: MetricsConfig{
			ListenAddr:  metricsAddr,
			BearerToken: metricsToken,
			TLSCertFile: metricsTLSCert,
			TLSKeyFile:  metricsTLSKey,
		},
		AgentRepo: AgentRepoConfig{
			Dir: getEnv("BOR_AGENT_REPO_DIR", fc.AgentRepo.Dir),
		},
		FlatpakCatalog: FlatpakCatalogConfig{
			RefreshEnabled:       getEnvBool("BOR_FLATPAK_CATALOG_REFRESH", fc.FlatpakCatalog.RefreshEnabled),
			MaxDownloadMB:        flatpakMaxDownloadMB,
			AllowPrivateNetworks: getEnvBool("BOR_FLATPAK_CATALOG_ALLOW_PRIVATE_NETWORKS", fc.FlatpakCatalog.AllowPrivateNetworks),
		},
		RemoteShell: RemoteShellConfig{
			Enabled: getEnvBool("BOR_REMOTE_SHELL", fc.RemoteShell.Enabled == nil || *fc.RemoteShell.Enabled),
		},
		RemoteDesktop: RemoteDesktopConfig{
			Enabled: getEnvBool("BOR_REMOTE_DESKTOP", fc.RemoteDesktop.Enabled == nil || *fc.RemoteDesktop.Enabled),
		},
		Secrets: SecretsConfig{
			Backend: getEnv("BOR_SECRETS_BACKEND", fc.Secrets.Backend),
			Vault: VaultConfig{
				Address:           getEnv("BOR_VAULT_ADDR", fc.Secrets.Vault.Address),
				Namespace:         getEnv("BOR_VAULT_NAMESPACE", fc.Secrets.Vault.Namespace),
				CAFile:            getEnv("BOR_VAULT_CA_FILE", fc.Secrets.Vault.CAFile),
				AuthMethod:        getEnv("BOR_VAULT_AUTH_METHOD", fc.Secrets.Vault.AuthMethod),
				AuthMount:         getEnv("BOR_VAULT_AUTH_MOUNT", fc.Secrets.Vault.AuthMount),
				TokenFile:         getEnv("BOR_VAULT_TOKEN_FILE", fc.Secrets.Vault.TokenFile),
				RoleID:            getEnv("BOR_VAULT_ROLE_ID", fc.Secrets.Vault.RoleID),
				SecretIDFile:      getEnv("BOR_VAULT_SECRET_ID_FILE", fc.Secrets.Vault.SecretIDFile),
				KubernetesRole:    getEnv("BOR_VAULT_KUBERNETES_ROLE", fc.Secrets.Vault.KubernetesRole),
				KubernetesJWTFile: getEnv("BOR_VAULT_KUBERNETES_JWT_FILE", fc.Secrets.Vault.KubernetesJWTFile),
				TransitMount:      getEnv("BOR_VAULT_TRANSIT_MOUNT", fc.Secrets.Vault.TransitMount),
				TransitKey:        getEnv("BOR_VAULT_TRANSIT_KEY", fc.Secrets.Vault.TransitKey),
				KVMount:           getEnv("BOR_VAULT_KV_MOUNT", fc.Secrets.Vault.KVMount),
				KVPrefix:          getEnv("BOR_VAULT_KV_PREFIX", fc.Secrets.Vault.KVPrefix),
				TimeoutSeconds:    vaultTimeout,
			},
		},
		DiskEncryption: DiskEncryptionConfig{
			EscrowKEKFile:          kekFile,
			EscrowKEKID:            kekID,
			EscrowKEKPreviousFiles: escrowPreviousFiles,
			EscrowPKCS11KeyLabel:   kekPKCS11Label,
			EscrowPKCS11:           kekPKCS11,

			EscrowPKCS11PreviousKeyLabels: kekPKCS11Previous,
			RequireMFAForReveal:           escrowRequireMFA,
			RequireRevealApproval:         getEnvBool("BOR_ESCROW_REQUIRE_APPROVAL", fc.DiskEncryption.RequireRevealApproval),
			RetiredRetentionDays:          escrowRetiredDays,
			OrphanRetentionDays:           escrowOrphanDays,
			TangListen:                    getEnv("BOR_TANG_LISTEN", fc.DiskEncryption.TangListen),
			TangURL:                       strings.TrimRight(getEnv("BOR_TANG_URL", fc.DiskEncryption.TangURL), "/"),
			TangAllowedNetworks:           tangAllowedNetworks,
		},
		UI: UIConfig{
			PrivacyPolicyURL: getEnv("BOR_PRIVACY_POLICY_URL", fc.UI.PrivacyPolicyURL),
		},
		ACME: ACMEConfig{
			Enabled:      acmeEnabled,
			DirectoryURL: acmeDirectoryURL,
			Email:        acmeEmail,
			Domains:      acmeDomains,
			CacheDir:     acmeCacheDir,
			HTTPPort:     acmeHTTPPort,
		},
		Audit: AuditConfig{
			RetentionDays:  auditRetentionDays,
			AnonymizeIPs:   getEnvBool("BOR_AUDIT_ANONYMIZE_IPS", false),
			TrustedProxies: trustedProxies,
			Syslog: SyslogConfig{
				Enabled:   syslogEnabled,
				Network:   syslogNetwork,
				Addr:      syslogAddr,
				Format:    syslogFormat,
				Facility:  syslogFacility,
				TLSCAFile: syslogTLSCA,
			},
		},
	}, nil
}

// defaultFileConfig returns a fileConfig pre-populated with built-in defaults.
func defaultFileConfig() fileConfig {
	var fc fileConfig
	fc.Server.Address = ""
	fc.Server.EnrollmentPort = 8443
	fc.Server.PolicyPort = 8444
	fc.Database.Host = "localhost"
	fc.Database.Port = 5432
	fc.Database.User = "bor"
	fc.Database.Password = "bor"
	fc.Database.Name = "bor"
	fc.Database.SSLMode = "require"
	fc.Security.JWTSecret = defaultJWTSecret
	fc.Security.JWTLifetime = "1h"
	fc.Security.RefreshLifetime = "24h"
	fc.TLS.AutogenDir = "/var/lib/bor/pki/ui"
	fc.CA.AutogenDir = "/var/lib/bor/pki/ca"
	fc.CA.Lifetime = "10y"
	fc.CA.AgentTrust = AgentTrustSigning
	fc.LDAP.Host = "localhost"
	fc.LDAP.Port = 389
	fc.LDAP.UserFilter = "(uid=%s)"
	fc.LDAP.AttrUsername = "uid"
	fc.LDAP.AttrEmail = "mail"
	fc.LDAP.AttrFullName = "cn"
	fc.LDAP.GroupMemberAttr = "member"
	fc.LDAP.AttrMemberOf = "memberOf"
	fc.LDAP.PageSize = 500
	fc.Metrics.ListenAddr = "127.0.0.1:9090"
	fc.AgentRepo.Dir = "/usr/share/bor/agent-repo"
	fc.FlatpakCatalog.RefreshEnabled = true
	fc.FlatpakCatalog.MaxDownloadMB = 64
	fc.ACME.HTTPPort = 80
	fc.ACME.CacheDir = "/var/lib/bor/acme"
	fc.Audit.RetentionDays = 365
	fc.Audit.Syslog.Network = "udp"
	fc.Audit.Syslog.Addr = "localhost:514"
	fc.Audit.Syslog.Format = "cef"
	fc.Audit.Syslog.Facility = 16 // local0
	return fc
}

const defaultJWTSecret = "change-me-in-production"

// resolveJWTSecret validates the JWT secret. When none is configured it
// uses the one kept in secretFile and creates that file at the first
// start: the secret signs the sessions, and it also protects what the
// server stores encrypted without a key-encryption key (the secrets of
// authenticator apps among them). A secret made anew at every start
// signed everybody out and made those stored values unreadable.
func resolveJWTSecret(secret, secretFile string) string {
	if secret != defaultJWTSecret && len(secret) >= 32 {
		return secret
	}
	if secret != defaultJWTSecret {
		// Secret was set explicitly but is too short.
		log.Fatalf("JWT_SECRET is too short (%d bytes); minimum 32 bytes required", len(secret))
	}

	if kept, err := os.ReadFile(secretFile); err == nil { //nolint:gosec // G304: a path from the configuration of the server
		if kept = bytes.TrimSpace(kept); len(kept) >= 32 {
			log.Printf("JWT_SECRET not set - using the secret generated earlier in %s", secretFile)
			return string(kept)
		}
		log.Printf("WARNING: %s holds no usable secret; it is replaced", secretFile)
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// Extremely unlikely; crypto/rand should always succeed.
		log.Fatalf("Failed to generate random JWT secret: %v", err)
	}
	generated := hex.EncodeToString(b)
	if err := writeSecretFile(secretFile, generated); err != nil {
		log.Printf("WARNING: JWT_SECRET not set and the generated secret cannot be kept (%v): sessions will not survive restarts, and authenticator apps set up now stop working at the next start unless a key-encryption key is configured", err)
		return generated
	}
	log.Printf("JWT_SECRET not set - generated a secret and kept it in %s; include that file in backups, or set JWT_SECRET", secretFile)
	return generated
}

// writeSecretFile creates the file for its owner alone and never replaces
// one that another start of the server made meanwhile.
func writeSecretFile(path, secret string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".server-secret-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err = tmp.WriteString(secret + "\n"); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// Bounds for the auto-generated CA lifetime. The lower bound keeps the CA
// valid for longer than the server certificate it signs (1 year); the upper
// bound rejects lifetimes that no key of this strength should be trusted for.
const (
	minCALifetime = 2 * 365 * 24 * time.Hour
	maxCALifetime = 30 * 365 * 24 * time.Hour
)

// parseCALifetime parses a CA lifetime. Besides Go durations ("87600h") it
// accepts a whole number of years ("10y", 365 days each) or days ("3650d").
func parseCALifetime(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	var d time.Duration
	switch {
	case strings.HasSuffix(s, "y"), strings.HasSuffix(s, "d"):
		n, err := strconv.Atoi(s[:len(s)-1])
		if err != nil {
			return 0, fmt.Errorf("%q is not a whole number of years or days", s)
		}
		// Guard the multiplication below against overflow.
		if n < 0 || n > 100*365 {
			return 0, fmt.Errorf("%q is out of range", s)
		}
		unit := 24 * time.Hour
		if strings.HasSuffix(s, "y") {
			unit *= 365
		}
		d = time.Duration(n) * unit
	default:
		var err error
		d, err = time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("%q: use years (10y), days (3650d) or a duration (87600h)", s)
		}
	}
	if d < minCALifetime || d > maxCALifetime {
		return 0, fmt.Errorf("%q is outside the allowed range of 2 to 30 years", s)
	}
	return d, nil
}

func getEnvBool(key string, defaultValue bool) bool {
	val := os.Getenv(key)
	switch val {
	case "true", "1", "yes":
		return true
	case "false", "0", "no":
		return false
	default:
		return defaultValue
	}
}

// splitComma splits a comma-separated string and trims whitespace from each token.
func splitComma(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// parsePrefixes parses IP addresses and CIDR prefixes. A bare address
// becomes a single-host prefix.
func parsePrefixes(items []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("%q: %w", item, err)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", item, err)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// parseGroupRoleMap parses a string like "Domain Admins=Super Admin,IT Staff=Org Admin"
// into a map[string]string. Entries with no '=' separator are silently skipped.
func parseGroupRoleMap(s string) map[string]string {
	if s == "" {
		return nil
	}
	m := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		idx := strings.Index(part, "=")
		if idx < 1 {
			continue
		}
		group := strings.TrimSpace(part[:idx])
		role := strings.TrimSpace(part[idx+1:])
		if group != "" && role != "" {
			m[group] = role
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}
