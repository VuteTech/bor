// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package harness

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Agent is one enrolled node: a container running bor-agent as root.
type Agent struct {
	stack *Stack
	// Name is the container name, the host name and the node name.
	Name string
}

const (
	agentConfigPath = "/etc/bor/config.yaml"
	agentLogPath    = "/var/log/bor-agent.log"
	// AgentDataDir is where the agent keeps its certificate and key.
	AgentDataDir = "/var/lib/bor/agent"
	enrollCAPath = "/etc/bor/server-ca.crt"
)

// AgentServer is a server other than the default one, as an agent sees it.
type AgentServer struct {
	// API issues the enrollment token.
	API *API
	// Address is the host name on the network, CA the PEM certificate.
	Address, CA string
}

// AgentOptions tune an agent's configuration.
type AgentOptions struct {
	// Server is what the agent enrolls with, the default server when nil.
	Server *AgentServer
	// RenewBefore sets enrollment.renew_before (empty keeps the default).
	RenewBefore string
	// DeferStart enrolls the node but leaves starting the daemon to the
	// caller (StartDaemon).
	DeferStart bool
}

// StartAgent starts a node container, enrolls it into group with a fresh
// token and starts the agent daemon. suffix makes the name unique in the run.
func (s *Stack) StartAgent(ctx context.Context, suffix, groupID string, opts AgentOptions) (*Agent, error) {
	a := &Agent{stack: s, Name: s.ID + "-" + suffix}
	s.track(a.Name)
	if _, err := s.RT.Run(ctx, "run", "-d", "--name", a.Name, "--hostname", a.Name,
		"--network", s.Network, "-v", s.BinDir+":/opt/bor:ro,z",
		NodeImage, "sleep", "infinity"); err != nil {
		return nil, err
	}

	api, address, ca := s.API, s.Server(), ""
	var err error
	if srv := opts.Server; srv != nil {
		api, address, ca = srv.API, srv.Address, srv.CA
	} else if ca, err = s.ServerCA(ctx); err != nil {
		return nil, fmt.Errorf("read server CA: %w", err)
	}
	if werr := s.RT.WriteFile(ctx, a.Name, enrollCAPath, []byte(ca+"\n"), "0644"); werr != nil {
		return nil, werr
	}
	cfg := fmt.Sprintf(`server:
  address: %q
  enrollment_port: 8443
  policy_port: 8444
  ca_cert: %q
agent:
  client_id: %q
enrollment:
  data_dir: %q
`, address, AgentDataDir+"/ca.crt", a.Name, AgentDataDir)
	if opts.RenewBefore != "" {
		cfg += fmt.Sprintf("  renew_before: %q\n", opts.RenewBefore)
	}
	if werr := s.RT.WriteFile(ctx, a.Name, agentConfigPath, []byte(cfg), "0644"); werr != nil {
		return nil, werr
	}

	token, err := api.EnrollmentToken(ctx, groupID)
	if err != nil {
		return nil, err
	}
	if err := s.RT.WriteFile(ctx, a.Name, "/etc/bor/enroll-token", []byte(token), "0600"); err != nil {
		return nil, err
	}
	// Enrollment verifies the web port against the system trust store;
	// SSL_CERT_FILE points it at the server's CA instead.
	if out, err := s.RT.Run(ctx, "exec", "-e", "SSL_CERT_FILE="+enrollCAPath, a.Name,
		"/opt/bor/bor-agent", "-config", agentConfigPath, "-token-file", "/etc/bor/enroll-token"); err != nil {
		return nil, fmt.Errorf("enroll %s: %w\n%s", a.Name, err, out)
	}
	if opts.DeferStart {
		return a, nil
	}
	if err := a.StartDaemon(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

// StartDaemon starts bor-agent in the background, appending to its log.
func (a *Agent) StartDaemon(ctx context.Context) error {
	_, err := a.stack.RT.Run(ctx, "exec", "-d", a.Name, "sh", "-c",
		"exec /opt/bor/bor-agent -config "+agentConfigPath+" >>"+agentLogPath+" 2>&1")
	return err
}

// StopDaemon stops bor-agent and waits for it to exit.
func (a *Agent) StopDaemon(ctx context.Context) error {
	_, _ = a.stack.RT.Exec(ctx, a.Name, "pkill", "-TERM", "-x", "bor-agent")
	return Eventually(ctx, 30*time.Second, 500*time.Millisecond, func() (bool, string) {
		_, err := a.stack.RT.Exec(ctx, a.Name, "pgrep", "-x", "bor-agent")
		return err != nil, "bor-agent still running"
	})
}

// Log returns the agent's log so far.
func (a *Agent) Log(ctx context.Context) string {
	out, _ := a.stack.RT.ReadFile(ctx, a.Name, agentLogPath)
	return out
}

// ReadFile returns a file's content on the node, or an error if it is
// missing.
func (a *Agent) ReadFile(ctx context.Context, path string) (string, error) {
	return a.stack.RT.ReadFile(ctx, a.Name, path)
}

// WriteFile overwrites a file on the node as root (a local administrator
// tampering with it).
func (a *Agent) WriteFile(ctx context.Context, path, content string) error {
	return a.stack.RT.WriteFile(ctx, a.Name, path, []byte(content), "0644")
}

// Exists reports whether path exists on the node.
func (a *Agent) Exists(ctx context.Context, path string) bool {
	_, err := a.stack.RT.Exec(ctx, a.Name, "test", "-e", path)
	return err == nil
}

// Glob returns the paths matching a shell pattern on the node.
func (a *Agent) Glob(ctx context.Context, pattern string) []string {
	out, err := a.stack.RT.Exec(ctx, a.Name, "sh", "-c", "for f in "+pattern+"; do [ -e \"$f\" ] && echo \"$f\"; done")
	if err != nil || out == "" {
		return nil
	}
	return strings.Split(out, "\n")
}

// WaitForLog waits until the agent log contains substr.
func (a *Agent) WaitForLog(ctx context.Context, substr string, timeout time.Duration) error {
	return Eventually(ctx, timeout, time.Second, func() (bool, string) {
		return strings.Contains(a.Log(ctx), substr), "log does not contain " + substr
	})
}

// Freeze stops bor-agent from running without ending it.
func (a *Agent) Freeze(ctx context.Context) error {
	_, err := a.stack.RT.Exec(ctx, a.Name, "pkill", "-STOP", "-x", "bor-agent")
	return err
}
