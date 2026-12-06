// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package harness

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// Credentials is an agent's certificate, key and CA, as PEM.
type Credentials struct {
	CertPEM, KeyPEM, CAPEM string
}

// Credentials reads the agent's current certificate, key and CA from the
// node.
func (a *Agent) Credentials(ctx context.Context) (*Credentials, error) {
	var c Credentials
	var err error
	if c.CertPEM, err = a.ReadFile(ctx, AgentDataDir+"/agent.crt"); err != nil {
		return nil, err
	}
	if c.KeyPEM, err = a.ReadFile(ctx, AgentDataDir+"/agent.key"); err != nil {
		return nil, err
	}
	if c.CAPEM, err = a.ReadFile(ctx, AgentDataDir+"/ca.crt"); err != nil {
		return nil, err
	}
	return &c, nil
}

// Serial returns the certificate's serial number in the server's notation
// (lowercase hex).
func (c *Credentials) Serial() (string, error) {
	cert, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
	if err != nil {
		return "", err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return "", err
	}
	return leaf.SerialNumber.Text(16), nil
}

// CallPolicyPort makes one GetAgentConfig call on the policy port with
// these credentials, as the agent would, and returns the call's error.
func (s *Stack) CallPolicyPort(ctx context.Context, c *Credentials) error {
	pair, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(c.CAPEM)) {
		return fmt.Errorf("no CA certificate in credentials")
	}
	conn, err := grpc.NewClient(s.PolicyAddr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{pair},
		RootCAs:      roots,
		ServerName:   s.Server(),
		MinVersion:   tls.VersionTLS13,
	})))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, err = pb.NewPolicyServiceClient(conn).GetAgentConfig(callCtx, &pb.GetAgentConfigRequest{})
	return err
}
