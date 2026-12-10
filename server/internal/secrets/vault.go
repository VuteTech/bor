// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package secrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/VuteTech/Bor/server/internal/database"
	"github.com/VuteTech/Bor/server/pkg/outboundtls"
)

// VaultConfig is how the server reaches a HashiCorp Vault or OpenBao
// server.
type VaultConfig struct {
	// Address, for example https://vault.example.org:8200.
	Address string
	// Namespace is sent with every request when set.
	Namespace string
	// CAFile holds the CA certificates the Vault server's certificate
	// must come from. Empty: the operating system's.
	CAFile string

	// AuthMethod is token, approle or kubernetes.
	AuthMethod string
	// AuthMount is the mount of the auth method. Empty: its name.
	AuthMount string
	// TokenFile holds a token (token).
	TokenFile string
	// RoleID and SecretIDFile sign in with AppRole (approle).
	RoleID       string
	SecretIDFile string
	// KubernetesRole and KubernetesJWTFile sign in with the service
	// account of the pod (kubernetes).
	KubernetesRole    string
	KubernetesJWTFile string

	// TransitMount and TransitKey name the key of the transit engine.
	TransitMount string
	TransitKey   string
	// KVMount is a KV version 2 mount; KVPrefix is the path under which
	// the server keeps the values it writes.
	KVMount  string
	KVPrefix string

	Timeout time.Duration
}

// ErrVaultUnavailable is returned when the external secret store did
// not answer or refused the request.
var ErrVaultUnavailable = errors.New("the external secret store cannot be used")

const (
	vaultMaxBody        = 1 << 20
	vaultDefaultTimeout = 10 * time.Second
)

// VaultClient talks to the HTTP API of Vault. Responses and request
// bodies carry secrets, so nothing of them is ever put into an error.
type VaultClient struct {
	cfg  VaultConfig
	http *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// NewVaultClient checks the configuration and prepares a client. It
// does not contact the server.
func NewVaultClient(in *VaultConfig) (*VaultClient, error) {
	cfg := *in
	u, err := url.Parse(cfg.Address)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, errors.New("secrets: vault.address must be an http(s) URL")
	}
	cfg.Address = strings.TrimRight(cfg.Address, "/")
	switch cfg.AuthMethod {
	case "", "token":
		cfg.AuthMethod = "token"
		if cfg.TokenFile == "" {
			return nil, errors.New("secrets: vault.token_file is required for token authentication")
		}
	case "approle":
		if cfg.RoleID == "" || cfg.SecretIDFile == "" {
			return nil, errors.New("secrets: vault.role_id and vault.secret_id_file are required for approle authentication")
		}
	case "kubernetes":
		if cfg.KubernetesRole == "" {
			return nil, errors.New("secrets: vault.kubernetes_role is required for kubernetes authentication")
		}
		if cfg.KubernetesJWTFile == "" {
			cfg.KubernetesJWTFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
		}
	default:
		return nil, fmt.Errorf("secrets: unknown vault.auth_method %q", cfg.AuthMethod)
	}
	if cfg.AuthMount == "" {
		cfg.AuthMount = cfg.AuthMethod
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = vaultDefaultTimeout
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, rerr := os.ReadFile(cfg.CAFile)
		if rerr != nil {
			return nil, fmt.Errorf("secrets: vault.ca_file: %w", rerr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("secrets: vault.ca_file holds no certificate")
		}
		tlsCfg.RootCAs = pool
	}
	return &VaultClient{
		cfg: cfg,
		http: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: &http.Transport{TLSClientConfig: outboundtls.Observe(tlsCfg, "Secrets manager (Vault)"), Proxy: http.ProxyFromEnvironment},
			// A redirect would carry the token to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func readSecretFile(path string) (string, error) {
	b, err := os.ReadFile(path) //nolint:gosec // path from the server configuration
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// login obtains a token. The caller holds c.mu.
func (c *VaultClient) login(ctx context.Context) error {
	switch c.cfg.AuthMethod {
	case "token":
		tok, err := readSecretFile(c.cfg.TokenFile)
		if err != nil || tok == "" {
			return fmt.Errorf("%w: the token file cannot be read", ErrVaultUnavailable)
		}
		// The file is read again now and then, so a renewed token is picked up.
		c.token, c.expires = tok, time.Now().Add(5*time.Minute)
		return nil
	case "approle":
		sid, err := readSecretFile(c.cfg.SecretIDFile)
		if err != nil {
			return fmt.Errorf("%w: the secret id file cannot be read", ErrVaultUnavailable)
		}
		return c.loginWith(ctx, map[string]string{"role_id": c.cfg.RoleID, "secret_id": sid})
	default:
		jwt, err := readSecretFile(c.cfg.KubernetesJWTFile)
		if err != nil {
			return fmt.Errorf("%w: the service account token cannot be read", ErrVaultUnavailable)
		}
		return c.loginWith(ctx, map[string]string{"role": c.cfg.KubernetesRole, "jwt": jwt})
	}
}

func (c *VaultClient) loginWith(ctx context.Context, body map[string]string) error {
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	status, err := c.raw(ctx, http.MethodPost, "auth/"+c.cfg.AuthMount+"/login", "", body, &out)
	if err != nil {
		return err
	}
	if status != http.StatusOK || out.Auth.ClientToken == "" {
		return fmt.Errorf("%w: signing in was refused (HTTP %d)", ErrVaultUnavailable, status)
	}
	ttl := time.Duration(out.Auth.LeaseDuration) * time.Second
	if ttl <= 0 {
		ttl = time.Hour
	}
	// Sign in again well before the token ends.
	c.token, c.expires = out.Auth.ClientToken, time.Now().Add(ttl*2/3)
	return nil
}

// raw sends one request. It returns the HTTP status; the response body
// is decoded into out only on 200.
func (c *VaultClient) raw(ctx context.Context, method, path, token string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		enc, err := json.Marshal(body)
		if err != nil {
			return 0, fmt.Errorf("%w: the request cannot be built", ErrVaultUnavailable)
		}
		rd = bytes.NewReader(enc)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.cfg.Address+"/v1/"+path, rd)
	if err != nil {
		return 0, fmt.Errorf("%w: the request cannot be built", ErrVaultUnavailable)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.cfg.Namespace)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// The error of the HTTP client names the URL, never the body.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return 0, fmt.Errorf("%w: %v", ErrVaultUnavailable, uerr.Err)
		}
		return 0, ErrVaultUnavailable
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, vaultMaxBody))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("%w: the answer cannot be read", ErrVaultUnavailable)
	}
	if resp.StatusCode == http.StatusOK && out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: the answer cannot be understood", ErrVaultUnavailable)
		}
	}
	return resp.StatusCode, nil
}

// do sends an authenticated request, signing in first when needed and
// once more when the token was refused.
func (c *VaultClient) do(ctx context.Context, method, path string, body, out any) (int, error) {
	for attempt := 0; ; attempt++ {
		c.mu.Lock()
		if c.token == "" || time.Now().After(c.expires) {
			if err := c.login(ctx); err != nil {
				c.mu.Unlock()
				return 0, err
			}
		}
		token := c.token
		c.mu.Unlock()

		status, err := c.raw(ctx, method, path, token, body, out)
		if err != nil {
			return status, err
		}
		if status == http.StatusForbidden && attempt == 0 {
			c.mu.Lock()
			c.token = ""
			c.mu.Unlock()
			continue
		}
		return status, nil
	}
}

func vaultStatusError(what string, status int) error {
	return fmt.Errorf("%w: %s failed (HTTP %d)", ErrVaultUnavailable, what, status)
}

// Health reports whether the server is reachable and the token works.
func (c *VaultClient) Health(ctx context.Context) error {
	status, err := c.do(ctx, http.MethodGet, "auth/token/lookup-self", nil, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return vaultStatusError("checking the token", status)
	}
	return nil
}

// ─── Transit ─────────────────────────────────────────────────────────────

type vaultTransit struct {
	c *VaultClient
}

// NewVaultTransitBackend keeps the encrypted values in the database and
// lets the transit engine of Vault do the encryption. The server holds
// no key.
func NewVaultTransitBackend(c *VaultClient) (Backend, error) {
	if c.cfg.TransitMount == "" {
		c.cfg.TransitMount = "transit"
	}
	if !vaultPathRE.MatchString(c.cfg.TransitMount) || !vaultPathRE.MatchString(c.cfg.TransitKey) {
		return nil, errors.New("secrets: vault.transit_key is required and may hold letters, digits and . _ - /")
	}
	return &vaultTransit{c: c}, nil
}

func (b *vaultTransit) Name() string { return BackendVaultTransit }

// The transit engine has no associated data for every key type, so the
// id and version of the secret are encrypted together with the value
// and checked when it is read.
func transitPlaintext(rec *database.SecretRow, v Value) string {
	head := fmt.Sprintf("%s\x00%d\x00", rec.ID, rec.Version)
	buf := make([]byte, 0, len(head)+v.Len())
	buf = append(buf, head...)
	buf = append(buf, v.Reveal()...)
	return base64.StdEncoding.EncodeToString(buf)
}

func (b *vaultTransit) Put(ctx context.Context, rec *database.SecretRow, v Value) error {
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	path := b.c.cfg.TransitMount + "/encrypt/" + b.c.cfg.TransitKey
	status, err := b.c.do(ctx, http.MethodPost, path, map[string]string{"plaintext": transitPlaintext(rec, v)}, &out)
	if err != nil {
		return err
	}
	if status != http.StatusOK || out.Data.Ciphertext == "" {
		return vaultStatusError("encrypting", status)
	}
	rec.WrappedDEK, rec.Ciphertext, rec.KEKID, rec.ExternalRef = nil, []byte(out.Data.Ciphertext), b.c.cfg.TransitKey, ""
	return nil
}

func (b *vaultTransit) Get(ctx context.Context, rec *database.SecretRow) (Value, error) {
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	path := b.c.cfg.TransitMount + "/decrypt/" + rec.KEKID
	status, err := b.c.do(ctx, http.MethodPost, path, map[string]string{"ciphertext": string(rec.Ciphertext)}, &out)
	if err != nil {
		return Value{}, err
	}
	if status != http.StatusOK {
		return Value{}, vaultStatusError("decrypting", status)
	}
	raw, err := base64.StdEncoding.DecodeString(out.Data.Plaintext)
	if err != nil {
		return Value{}, fmt.Errorf("%w: the answer cannot be understood", ErrVaultUnavailable)
	}
	head := []byte(fmt.Sprintf("%s\x00%d\x00", rec.ID, rec.Version))
	if !bytes.HasPrefix(raw, head) {
		return Value{}, errors.New("the stored value belongs to another secret or version")
	}
	return NewValueBytes(raw[len(head):]), nil
}

func (b *vaultTransit) Delete(context.Context, *database.SecretRow) error { return nil }

func (b *vaultTransit) Rewrap(ctx context.Context, rec *database.SecretRow) (bool, error) {
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	path := b.c.cfg.TransitMount + "/rewrap/" + rec.KEKID
	status, err := b.c.do(ctx, http.MethodPost, path, map[string]string{"ciphertext": string(rec.Ciphertext)}, &out)
	if err != nil {
		return false, err
	}
	if status != http.StatusOK || out.Data.Ciphertext == "" {
		return false, vaultStatusError("rewrapping", status)
	}
	if out.Data.Ciphertext == string(rec.Ciphertext) {
		return false, nil
	}
	rec.Ciphertext = []byte(out.Data.Ciphertext)
	return true, nil
}

func (b *vaultTransit) Health(ctx context.Context) error {
	status, err := b.c.do(ctx, http.MethodGet, b.c.cfg.TransitMount+"/keys/"+b.c.cfg.TransitKey, nil, nil)
	if err != nil {
		return err
	}
	// A policy that only allows encrypt and decrypt answers 403 here;
	// that is a least-privilege setup, not a failure.
	if status != http.StatusOK && status != http.StatusForbidden {
		return vaultStatusError("reading the transit key", status)
	}
	return nil
}

// ─── KV version 2 ────────────────────────────────────────────────────────

var vaultPathRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)

// kvDefaultField is the key of the value in the KV entry.
const kvDefaultField = "value"

type vaultKV struct {
	c *VaultClient
}

// NewVaultKVBackend keeps the values in a KV version 2 mount of Vault.
// The database holds only the path.
func NewVaultKVBackend(c *VaultClient) (Backend, error) {
	if c.cfg.KVMount == "" {
		c.cfg.KVMount = "secret"
	}
	if c.cfg.KVPrefix == "" {
		c.cfg.KVPrefix = "bor"
	}
	if !vaultPathRE.MatchString(c.cfg.KVMount) || !vaultPathRE.MatchString(c.cfg.KVPrefix) {
		return nil, errors.New("secrets: vault.kv_mount and vault.kv_prefix may hold letters, digits and . _ - /")
	}
	return &vaultKV{c: c}, nil
}

func (b *vaultKV) Name() string { return BackendVaultKV }

// ParseExternalRef splits "path" or "path#field" and checks the path.
func ParseExternalRef(ref string) (path, field string, err error) {
	path, field, _ = strings.Cut(ref, "#")
	if field == "" {
		field = kvDefaultField
	}
	if !vaultPathRE.MatchString(path) || len(path) > 512 || len(field) > 128 || strings.ContainsAny(field, "\x00\n\r") {
		return "", "", errors.New("write the path as folder/name, optionally followed by # and the name of the field")
	}
	return path, field, nil
}

func (b *vaultKV) Put(ctx context.Context, rec *database.SecretRow, v Value) error {
	if rec.External {
		return ErrExternal
	}
	path := b.c.cfg.KVPrefix + "/" + rec.ID
	body := map[string]any{"data": map[string]string{kvDefaultField: v.RevealString()}}
	status, err := b.c.do(ctx, http.MethodPost, b.c.cfg.KVMount+"/data/"+path, body, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return vaultStatusError("writing the value", status)
	}
	rec.WrappedDEK, rec.Ciphertext, rec.KEKID, rec.ExternalRef = nil, nil, "", path
	return nil
}

func (b *vaultKV) Get(ctx context.Context, rec *database.SecretRow) (Value, error) {
	path, field, err := ParseExternalRef(rec.ExternalRef)
	if err != nil {
		return Value{}, errors.New("the secret has no usable path in the external secret store")
	}
	var out struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	status, err := b.c.do(ctx, http.MethodGet, b.c.cfg.KVMount+"/data/"+path, nil, &out)
	if err != nil {
		return Value{}, err
	}
	if status == http.StatusNotFound {
		return Value{}, errors.New("the external secret store has no entry at the path of the secret")
	}
	if status != http.StatusOK {
		return Value{}, vaultStatusError("reading the value", status)
	}
	s, ok := out.Data.Data[field].(string)
	if !ok || s == "" {
		return Value{}, errors.New("the entry in the external secret store has no text in the field of the secret")
	}
	return NewValue(s), nil
}

func (b *vaultKV) Delete(ctx context.Context, rec *database.SecretRow) error {
	if rec.External || rec.ExternalRef == "" {
		// What others maintain is theirs to delete.
		return nil
	}
	status, err := b.c.do(ctx, http.MethodDelete, b.c.cfg.KVMount+"/metadata/"+rec.ExternalRef, nil, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent && status != http.StatusNotFound {
		return vaultStatusError("deleting the value", status)
	}
	return nil
}

func (b *vaultKV) Rewrap(context.Context, *database.SecretRow) (bool, error) { return false, nil }

func (b *vaultKV) Health(ctx context.Context) error { return b.c.Health(ctx) }
