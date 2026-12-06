// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package harness starts a Bor server, its database and enrolled agents in
// containers and drives them through the server's REST API, for end-to-end
// tests. Containers run with podman or docker (the CLI, no daemon library).
package harness

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Runtime runs container CLI commands. Bin is "podman" or "docker".
type Runtime struct {
	Bin string
}

// DetectRuntime returns the container runtime named by BOR_E2E_RUNTIME, or
// podman, or docker, whichever is found first.
func DetectRuntime() (*Runtime, error) {
	if bin := os.Getenv("BOR_E2E_RUNTIME"); bin != "" {
		if _, err := exec.LookPath(bin); err != nil {
			return nil, fmt.Errorf("BOR_E2E_RUNTIME=%s: %w", bin, err)
		}
		return &Runtime{Bin: bin}, nil
	}
	for _, bin := range []string{"podman", "docker"} {
		if _, err := exec.LookPath(bin); err == nil {
			return &Runtime{Bin: bin}, nil
		}
	}
	return nil, fmt.Errorf("neither podman nor docker found in PATH")
}

// Run runs the runtime with args and returns its trimmed standard output.
func (r *Runtime) Run(ctx context.Context, args ...string) (string, error) {
	return r.RunInput(ctx, nil, args...)
}

// RunInput is Run with stdin.
func (r *Runtime) RunInput(ctx context.Context, stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, r.Bin, args...) //nolint:gosec // G204: test harness runs the container CLI with arguments it builds itself
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	if err := cmd.Run(); err != nil {
		return strings.TrimSpace(stdout.String()), fmt.Errorf("%s %s: %w: %s",
			r.Bin, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// Exec runs a command in a running container.
func (r *Runtime) Exec(ctx context.Context, container string, cmd ...string) (string, error) {
	return r.Run(ctx, append([]string{"exec", container}, cmd...)...)
}

// ExecInput runs a command in a running container with stdin.
func (r *Runtime) ExecInput(ctx context.Context, container string, stdin []byte, cmd ...string) (string, error) {
	return r.RunInput(ctx, stdin, append([]string{"exec", "-i", container}, cmd...)...)
}

// WriteFile writes data to path inside the container (creating parent
// directories) with the given octal mode.
func (r *Runtime) WriteFile(ctx context.Context, container, path string, data []byte, mode string) error {
	script := fmt.Sprintf("mkdir -p \"$(dirname %q)\" && cat > %q && chmod %s %q", path, path, mode, path)
	_, err := r.ExecInput(ctx, container, data, "sh", "-c", script)
	return err
}

// ReadFile returns the content of path inside the container.
func (r *Runtime) ReadFile(ctx context.Context, container, path string) (string, error) {
	return r.Exec(ctx, container, "cat", path)
}

// Remove force-removes containers, ignoring errors.
func (r *Runtime) Remove(names ...string) {
	if len(names) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// kill first: the node containers run "sleep infinity", which ignores
	// the stop signal. "rm -f" then works the same for podman and docker.
	_, _ = r.Run(ctx, append([]string{"kill"}, names...)...)
	if _, err := r.Run(ctx, append([]string{"rm", "-f"}, names...)...); err != nil {
		log.Printf("e2e: remove containers: %v", err)
	}
}

// HostPort returns the host port a container port is published on.
func (r *Runtime) HostPort(ctx context.Context, container string, port int) (string, error) {
	out, err := r.Run(ctx, "port", container, fmt.Sprintf("%d/tcp", port))
	if err != nil {
		return "", err
	}
	// "127.0.0.1:41234" (one line per binding).
	line := strings.SplitN(out, "\n", 2)[0]
	idx := strings.LastIndex(line, ":")
	if idx < 0 {
		return "", fmt.Errorf("unexpected port output %q", out)
	}
	return line[idx+1:], nil
}

// Logs returns a container's combined output.
func (r *Runtime) Logs(ctx context.Context, container string) string {
	cmd := exec.CommandContext(ctx, r.Bin, "logs", container) //nolint:gosec // G204: see Run
	out, _ := cmd.CombinedOutput()
	return string(out)
}
