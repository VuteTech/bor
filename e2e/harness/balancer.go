// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package harness

import (
	"context"
	"fmt"
	"strings"
)

// BalancerImage is the load balancer.
const BalancerImage = "docker.io/library/haproxy:3.2-alpine"

const balancerConfigPath = "/tmp/haproxy.cfg"

// Balancer is a TCP load balancer with a server of its own behind it, to
// which it passes the addresses of the clients with the PROXY protocol.
type Balancer struct {
	// Server is the server as agents reach it, through the balancer. Its
	// API is signed in on the server directly.
	Server *AgentServer
	// API reaches the server through the balancer and is not signed in.
	API *API
	// IP is the address the server sees connections from.
	IP string
	// Database is the database of the server, for Query.
	Database string
}

// StartBalancer starts a server with its own database and a load balancer
// in front of it. suffix makes the names unique in the run.
func (s *Stack) StartBalancer(ctx context.Context, suffix string) (*Balancer, error) {
	name := s.ID + "-balancer-" + suffix
	s.track(name)
	// The server has to know the address of the balancer, and the balancer
	// finds the server when it starts, so it starts last.
	if _, err := s.RT.Run(ctx, "run", "-d", "--name", name, "--hostname", name, "--network", s.Network,
		"-p", "127.0.0.1::8443", "--entrypoint", "sleep", BalancerImage, "infinity"); err != nil {
		return nil, err
	}
	ip, err := s.Address(ctx, name)
	if err != nil {
		return nil, err
	}
	server := s.extraServer(suffix)
	direct, err := s.StartExtraServer(ctx, suffix, map[string]string{
		"BOR_PROXY_PROTOCOL_FROM": ip,
		"BOR_HOSTNAMES":           server + "," + name + ",localhost,127.0.0.1",
	})
	if err != nil {
		return nil, err
	}
	cfg := fmt.Sprintf(`defaults
    mode tcp
    timeout connect 5s
    timeout client 1h
    timeout server 1h
listen web
    bind :8443
    server bor %[1]s:8443 send-proxy-v2
listen agents
    bind :8444
    server bor %[1]s:8444 send-proxy-v2
`, server)
	if writeErr := s.RT.WriteFile(ctx, name, balancerConfigPath, []byte(cfg), "0644"); writeErr != nil {
		return nil, writeErr
	}
	if out, runErr := s.RT.Exec(ctx, name, "haproxy", "-D", "-f", balancerConfigPath); runErr != nil {
		return nil, fmt.Errorf("start the balancer: %w\n%s", runErr, out)
	}
	ca, err := s.RT.ReadFile(ctx, server, serverCAPath)
	if err != nil {
		return nil, err
	}
	port, err := s.RT.HostPort(ctx, name, 8443)
	if err != nil {
		return nil, err
	}
	api, err := NewAPI("https://127.0.0.1:"+port, []byte(ca))
	if err != nil {
		return nil, err
	}
	return &Balancer{
		Server: &AgentServer{API: direct, Address: name, CA: ca}, API: api, IP: ip, Database: "bor_" + suffix,
	}, nil
}

// Address is the IP address of a container in the network of the stack.
func (s *Stack) Address(ctx context.Context, container string) (string, error) {
	out, err := s.RT.Run(ctx, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
	return strings.TrimSpace(out), err
}
