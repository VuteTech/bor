// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/VuteTech/Bor/agent/internal/config"
	"github.com/VuteTech/Bor/agent/internal/policyclient"
)

// moveTimeout bounds the enrollment at the other server and the first
// call to it.
const moveTimeout = time.Minute

var serverName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// nodeMover makes the agent belong to another server when its own orders
// that. Until the other server works, nothing changes for the agent: the
// state file that names the other server is written last, in one step.
type nodeMover struct {
	cfg *config.Config
	// restart starts the agent again, with the other server.
	restart func()

	mu      sync.Mutex
	running bool
	// refused are the orders that failed, so that a repeated order does
	// not start the same failure again.
	refused map[string]bool
}

// mover is set once the agent is enrolled.
var mover *nodeMover

func newNodeMover(cfg *config.Config) *nodeMover {
	return &nodeMover{cfg: cfg, restart: restartAgent, refused: map[string]bool{}}
}

// restartAgent replaces the process by a new one, which reads the state
// file. Without that, systemd starts it again.
func restartAgent() {
	exe, err := os.Executable()
	if err == nil {
		err = syscall.Exec(exe, os.Args, os.Environ()) //nolint:gosec // G204: the agent itself, with its own arguments
	}
	log.Printf("Restarting the agent failed (%v); exiting so that the service manager starts it again", err)
	os.Exit(1)
}

// handle carries out an order, and tells client, the server that gave it,
// how it went.
func (m *nodeMover) handle(ctx context.Context, client *policyclient.Client, order *policyclient.MoveOrder) {
	if m == nil || order == nil {
		return
	}
	m.mu.Lock()
	if m.running || m.refused[order.ID] {
		m.mu.Unlock()
		return
	}
	m.running = true
	m.mu.Unlock()

	log.Printf("The server orders this node to move to %s", order.Address)
	site, err := m.enrollElsewhere(order)
	if err == nil {
		err = site.Save(m.cfg.Enrollment.DataDir)
	}
	if err != nil {
		log.Printf("Move to %s failed, the node stays with its server: %v", order.Address, err)
		if dir := config.CredentialsDirFor(order.ID); dir != "" {
			_ = os.RemoveAll(filepath.Join(m.cfg.Enrollment.DataDir, dir))
		}
		m.mu.Lock()
		m.running, m.refused[order.ID] = false, true
		m.mu.Unlock()
		if reportErr := client.ReportMoveResult(ctx, order.ID, false, err.Error()); reportErr != nil {
			log.Printf("The server was not told: %v", reportErr)
		}
		return
	}

	// From here on the agent belongs to the other server.
	log.Printf("This node belongs to %s from now on", order.Address)
	if reportErr := client.ReportMoveResult(ctx, order.ID, true, ""); reportErr != nil {
		log.Printf("The former server was not told: %v", reportErr)
	}
	m.removeFormerCredentials()
	m.restart()
}

// enrollElsewhere gets credentials for the server of an order and checks
// that it accepts them.
func (m *nodeMover) enrollElsewhere(order *policyclient.MoveOrder) (*config.Site, error) {
	if !m.cfg.Agent.AllowMove {
		return nil, errors.New("moving is switched off in the configuration of the agent (agent.allow_move)")
	}
	dir := config.CredentialsDirFor(order.ID)
	validPort := func(p int) bool { return p > 0 && p <= 65535 }
	if dir == "" || order.Token == "" || !validPort(order.EnrollmentPort) || !validPort(order.PolicyPort) ||
		(!serverName.MatchString(order.Address) && net.ParseIP(order.Address) == nil) {
		return nil, errors.New("the order is incomplete")
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	roots.AppendCertsFromPEM(order.CABundlePEM)

	staged := filepath.Join(m.cfg.Enrollment.DataDir, dir)
	if removeErr := os.RemoveAll(staged); removeErr != nil {
		return nil, removeErr
	}
	paths := policyclient.DefaultPaths(staged)
	enrollAddr := net.JoinHostPort(order.Address, strconv.Itoa(order.EnrollmentPort))
	if err = policyclient.EnrollWithRoots(enrollAddr, order.Token, m.cfg.Agent.ClientID, order.CABundlePEM, roots, paths); err != nil {
		return nil, fmt.Errorf("enrollment at %s: %w", enrollAddr, err)
	}
	policyAddr := net.JoinHostPort(order.Address, strconv.Itoa(order.PolicyPort))
	next, err := policyclient.New(policyAddr, m.cfg.Agent.ClientID, paths.CACert, paths.CertFile, paths.KeyFile, false)
	if err != nil {
		return nil, fmt.Errorf("connection to %s: %w", policyAddr, err)
	}
	defer func() { _ = next.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), moveTimeout)
	defer cancel()
	// A call that changes nothing there: the agent may still stay.
	if _, err = next.GetAgentConfig(ctx); err != nil {
		return nil, fmt.Errorf("first call to %s: %w", policyAddr, err)
	}
	return &config.Site{Address: order.Address, EnrollmentPort: order.EnrollmentPort, PolicyPort: order.PolicyPort,
		CredentialsDir: dir, MoveID: order.ID, MovedAt: time.Now().UTC()}, nil
}

// removeFormerCredentials deletes what the agent used for the server it
// left.
func (m *nodeMover) removeFormerCredentials() {
	var err error
	if former := m.cfg.Site; former != nil {
		err = os.RemoveAll(filepath.Join(m.cfg.Enrollment.DataDir, former.CredentialsDir))
	} else {
		err = policyclient.RemoveEnrollmentCerts(policyclient.DefaultPaths(m.cfg.Enrollment.DataDir))
	}
	if err != nil {
		log.Printf("Warning: the credentials for the former server were not removed: %v", err)
	}
}

// confirm tells the server the agent moved to that it stays, once.
func (m *nodeMover) confirm(ctx context.Context, client *policyclient.Client) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	site := m.cfg.Site
	if site == nil || site.Confirmed {
		return
	}
	final, err := client.ConfirmMove(ctx, site.MoveID)
	if err != nil {
		log.Printf("Confirming the move to this server: %v", err)
	}
	if !final {
		return // on the next connection
	}
	site.Confirmed = true
	if err := site.Save(m.cfg.Enrollment.DataDir); err != nil {
		log.Printf("Warning: %v", err)
	}
}
