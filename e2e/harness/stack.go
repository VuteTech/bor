// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package harness

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// NodeImage is the image the server and the agents run in. It is built
// from images/node/Containerfile.
const NodeImage = "localhost/bor-e2e-node:latest"

// PostgresImage is the database image.
const PostgresImage = "docker.io/library/postgres:18"

// Stack is one Bor server with its database on a private container
// network. Agents join it with StartAgent.
type Stack struct {
	RT *Runtime
	// ID prefixes every container and the network of this run.
	ID      string
	Network string
	// BinDir holds bor-server and bor-agent, mounted read-only at /opt/bor.
	BinDir string
	// KeyDir holds the server's key-encryption key, mounted read-only at
	// /etc/bor-keys in the server container only.
	KeyDir string
	// API is signed in as the admin user.
	API *API
	// Base is the web port URL seen from the host; PolicyAddr the policy
	// port (mTLS) seen from the host.
	Base       string
	PolicyAddr string

	adminPassword string
	containers    []string
}

// Server is the server container's name, also its host name on the network.
func (s *Stack) Server() string { return s.ID + "-server" }

func (s *Stack) postgres() string { return s.ID + "-pg" }

// repoRoot is the repository root (the parent of the e2e module).
func repoRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", fmt.Errorf("cannot locate harness source")
	}
	return filepath.Abs(filepath.Join(filepath.Dir(file), "..", ".."))
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Start builds the server and agent binaries and the node image, then
// starts PostgreSQL and the server and signs in as admin. workDir receives
// the binaries. On error everything started so far is removed.
func Start(ctx context.Context, workDir string) (*Stack, error) {
	return StartWithServer(ctx, workDir, nil)
}

// StartWithServer is Start for another build of the server: build writes a
// static server binary to out. nil builds the one of this repository.
func StartWithServer(ctx context.Context, workDir string, build func(ctx context.Context, out string) error) (_ *Stack, err error) {
	rt, err := DetectRuntime()
	if err != nil {
		return nil, err
	}
	root, err := repoRoot()
	if err != nil {
		return nil, err
	}
	s := &Stack{
		RT:            rt,
		ID:            "bor-e2e-" + randomHex(3),
		BinDir:        filepath.Join(workDir, "bin"),
		KeyDir:        filepath.Join(workDir, "keys"),
		adminPassword: "E2e-" + randomHex(12),
	}
	s.Network = s.ID
	defer func() {
		if err != nil {
			s.Close()
		}
	}()

	if err := buildBinaries(ctx, root, s.BinDir); err != nil {
		return nil, err
	}
	if build != nil {
		if err := build(ctx, filepath.Join(s.BinDir, "bor-server")); err != nil {
			return nil, err
		}
	}
	log.Printf("e2e: building %s", NodeImage)
	imageDir := filepath.Join(root, "e2e", "images", "node")
	if _, err := rt.Run(ctx, "build", "-t", NodeImage, "-f", filepath.Join(imageDir, "Containerfile"), imageDir); err != nil {
		return nil, err
	}
	if err := writeMasterKey(s.KeyDir); err != nil {
		return nil, err
	}
	if _, err := rt.Run(ctx, "network", "create", s.Network); err != nil {
		return nil, err
	}
	if err := s.startPostgres(ctx); err != nil {
		return nil, err
	}
	if err := s.startServer(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

// buildBinaries compiles static server and agent binaries into dir.
func buildBinaries(ctx context.Context, root, dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	for _, b := range []struct{ module, pkg, out string }{
		{"server", "./cmd/server", "bor-server"},
		{"agent", "./cmd/agent", "bor-agent"},
		{"e2e", "./cmd/tlsendpoints", "tls-endpoints"},
	} {
		log.Printf("e2e: building %s", b.out)
		cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", filepath.Join(dir, b.out), b.pkg) //nolint:gosec // G204: fixed arguments
		cmd.Dir = filepath.Join(root, b.module)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s: %w\n%s", b.out, err, out)
		}
	}
	return nil
}

// serverCAPath is the internal CA certificate inside a server container.
const serverCAPath = "/var/lib/bor/pki/ca/ca.crt"

// masterKeyPath is the key-encryption key inside the server container.
const masterKeyPath = "/etc/bor-keys/master.key"

// writeMasterKey creates a random key-encryption key in dir. The server
// refuses a key file that others can read.
func writeMasterKey(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "master.key"), []byte(hex.EncodeToString(key)[:32]), 0o600)
}

func (s *Stack) track(name string) { s.containers = append(s.containers, name) }

func (s *Stack) startPostgres(ctx context.Context) error {
	s.track(s.postgres())
	if _, err := s.RT.Run(ctx, "run", "-d", "--name", s.postgres(), "--network", s.Network,
		"-e", "POSTGRES_USER=bor", "-e", "POSTGRES_PASSWORD=bor-e2e", "-e", "POSTGRES_DB=bor",
		PostgresImage); err != nil {
		return err
	}
	return Eventually(ctx, time.Minute, time.Second, func() (bool, string) {
		out, err := s.RT.Exec(ctx, s.postgres(), "pg_isready", "-U", "bor", "-d", "bor", "-h", "127.0.0.1")
		return err == nil, out
	})
}

func (s *Stack) startServer(ctx context.Context) error {
	if err := s.RunServer(ctx, s.Server(), "bor", nil); err != nil {
		return err
	}
	return s.connect(ctx)
}

// RunServer starts a server container named name on database db. extra
// adds to, or replaces, the environment of the default server; runArgs are
// further options of the container run command.
func (s *Stack) RunServer(ctx context.Context, name, db string, extra map[string]string, runArgs ...string) error {
	s.track(name)
	args := []string{
		"run", "-d", "--name", name, "--hostname", name, "--network", s.Network,
		"-p", "127.0.0.1::8443", "-p", "127.0.0.1::8444", "-p", "127.0.0.1::9090",
		"-v", s.BinDir + ":/opt/bor:ro,z",
		"-v", s.KeyDir + ":/etc/bor-keys:ro,z",
	}
	args = append(args, runArgs...)
	env := map[string]string{
		"BOR_MASTER_KEY_FILE": masterKeyPath,
		"DB_HOST":             s.postgres(), "DB_PORT": "5432", "DB_USER": "bor", "DB_PASSWORD": "bor-e2e",
		"DB_NAME": db, "DB_SSLMODE": "disable",
		"JWT_SECRET":          randomHex(32),
		"BOR_ADMIN_PASSWORD":  s.adminPassword,
		"BOR_ENROLLMENT_PORT": "8443", "BOR_POLICY_PORT": "8444",
		"BOR_HOSTNAMES":    name + ",localhost,127.0.0.1",
		"BOR_METRICS_ADDR": ":9090",
		// The admin of a test run has no second factor to step up with.
		"BOR_ESCROW_REQUIRE_MFA": "false",
	}
	for k, v := range extra {
		env[k] = v
	}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(args, NodeImage, "/opt/bor/bor-server")
	_, err := s.RT.Run(ctx, args...)
	return err
}

// connect finds the published ports of the default server, waits for it
// and signs in.
func (s *Stack) connect(ctx context.Context) error {
	api, base, policyAddr, err := s.ConnectTo(ctx, s.Server(), "")
	if err != nil {
		return err
	}
	s.API, s.Base, s.PolicyAddr = api, base, policyAddr
	return nil
}

// ConnectTo finds the published ports of the server container name, waits
// for the server and signs in as admin. caPEM is the CA of the server, read
// from the container when empty.
func (s *Stack) ConnectTo(ctx context.Context, name, caPEM string) (api *API, base, policyAddr string, err error) {
	web, err := s.RT.HostPort(ctx, name, 8443)
	if err != nil {
		return nil, "", "", err
	}
	pol, err := s.RT.HostPort(ctx, name, 8444)
	if err != nil {
		return nil, "", "", err
	}
	base = "https://127.0.0.1:" + web
	policyAddr = "127.0.0.1:" + pol
	// The server writes its CA at the first start, before it listens.
	if err := Eventually(ctx, 2*time.Minute, time.Second, func() (bool, string) {
		if api == nil {
			ca := caPEM
			var caErr error
			if ca == "" {
				if ca, caErr = s.RT.ReadFile(ctx, name, serverCAPath); caErr != nil {
					return false, "server CA: " + caErr.Error()
				}
			}
			if api, caErr = NewAPI(base, []byte(ca)); caErr != nil {
				api = nil
				return false, caErr.Error()
			}
		}
		err := api.Do(ctx, "GET", "/api/v1/config", nil, nil)
		if err != nil {
			return false, err.Error()
		}
		return true, ""
	}); err != nil {
		return nil, "", "", fmt.Errorf("server did not come up: %w\n%s", err, s.RT.Logs(ctx, name))
	}
	if err := api.Login(ctx, "admin", s.adminPassword); err != nil {
		return nil, "", "", err
	}
	return api, base, policyAddr, nil
}

// StartExtraServer starts a second server with its own database and the
// given additions to the environment, and returns an API signed in as its
// admin. It shares nothing with the default server but the network. suffix
// makes the names unique in the run.
func (s *Stack) StartExtraServer(ctx context.Context, suffix string, env map[string]string) (*API, error) {
	db := "bor_" + suffix
	if err := s.CreateDatabase(ctx, db); err != nil {
		return nil, err
	}
	name := s.extraServer(suffix)
	if err := s.RunServer(ctx, name, db, env); err != nil {
		return nil, err
	}
	api, _, _, err := s.ConnectTo(ctx, name, "")
	return api, err
}

func (s *Stack) extraServer(suffix string) string { return s.ID + "-server-" + suffix }

// MonitoringURL is the monitoring port of a server started with
// StartExtraServer, seen from the host.
func (s *Stack) MonitoringURL(ctx context.Context, suffix string) (string, error) {
	port, err := s.RT.HostPort(ctx, s.extraServer(suffix), 9090)
	return "http://127.0.0.1:" + port, err
}

// TLSEndpoints is a container with two HTTPS listeners that differ in the
// key exchange they accept. Their certificate is trusted by nobody.
type TLSEndpoints struct {
	// ClassicalURL accepts ECDH P-384 only, HybridURL X25519MLKEM768 only.
	ClassicalURL, HybridURL string
}

// StartTLSEndpoints starts the listeners on the network of the stack.
func (s *Stack) StartTLSEndpoints(ctx context.Context, suffix string) (*TLSEndpoints, error) {
	name := s.ID + "-tls-" + suffix
	s.track(name)
	if _, err := s.RT.Run(ctx, "run", "-d", "--name", name, "--hostname", name, "--network", s.Network,
		"-v", s.BinDir+":/opt/bor:ro,z", NodeImage, "/opt/bor/tls-endpoints"); err != nil {
		return nil, err
	}
	if err := Eventually(ctx, time.Minute, time.Second, func() (bool, string) {
		logs := s.RT.Logs(ctx, name)
		return strings.Contains(logs, "classical key exchange on"), logs
	}); err != nil {
		return nil, fmt.Errorf("TLS endpoints did not start: %w", err)
	}
	return &TLSEndpoints{
		ClassicalURL: "https://" + name + ":9441",
		HybridURL:    "https://" + name + ":9442",
	}, nil
}

// RestartServer restarts the server container (database and PKI are kept)
// and signs in again.
func (s *Stack) RestartServer(ctx context.Context) error {
	if _, err := s.RT.Run(ctx, "restart", "-t", "5", s.Server()); err != nil {
		return err
	}
	return s.connect(ctx)
}

// ServerCA returns the PEM of the server's internal CA.
func (s *Stack) ServerCA(ctx context.Context) (string, error) {
	return s.RT.ReadFile(ctx, s.Server(), serverCAPath)
}

// DatabaseDump returns the whole database as SQL text.
func (s *Stack) DatabaseDump(ctx context.Context) (string, error) {
	return s.RT.Exec(ctx, s.postgres(), "pg_dump", "-U", "bor", "-d", "bor", "--inserts")
}

// ServerLogs returns the server's log output.
func (s *Stack) ServerLogs(ctx context.Context) string { return s.RT.Logs(ctx, s.Server()) }

// Close removes every container of the run and the network. Set
// BOR_E2E_KEEP=1 to leave them for inspection.
func (s *Stack) Close() {
	if os.Getenv("BOR_E2E_KEEP") != "" {
		log.Printf("e2e: BOR_E2E_KEEP set, leaving containers %v and network %s", s.containers, s.Network)
		return
	}
	s.RT.Remove(s.containers...)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := s.RT.Run(ctx, "network", "rm", s.Network); err != nil {
		log.Printf("e2e: remove network: %v", err)
	}
}

// CreateDatabase creates an empty database for a server.
func (s *Stack) CreateDatabase(ctx context.Context, db string) error {
	if out, err := s.RT.Exec(ctx, s.postgres(), "createdb", "-U", "bor", db); err != nil {
		return fmt.Errorf("create database %s: %w\n%s", db, err, out)
	}
	return nil
}

// Query runs SQL on a database and returns the plain result.
func (s *Stack) Query(ctx context.Context, db, sql string) (string, error) {
	out, err := s.RT.Exec(ctx, s.postgres(), "psql", "-U", "bor", "-d", db, "-tAc", sql)
	return strings.TrimSpace(out), err
}

// AdminSQL runs SQL as the superuser of the database server, outside the
// databases of the Bor servers.
func (s *Stack) AdminSQL(ctx context.Context, sql string) error {
	if out, err := s.RT.Exec(ctx, s.postgres(), "psql", "-U", "bor", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", sql); err != nil {
		return fmt.Errorf("%w\n%s", err, out)
	}
	return nil
}

// PausePostgres freezes the database server: its connections stay open
// and nothing answers. Every server of the stack is affected.
func (s *Stack) PausePostgres(ctx context.Context) error {
	_, err := s.RT.Run(ctx, "pause", s.postgres())
	return err
}

// ResumePostgres ends PausePostgres.
func (s *Stack) ResumePostgres(ctx context.Context) error {
	_, err := s.RT.Run(ctx, "unpause", s.postgres())
	return err
}
