// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"context"
	"fmt"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// IssueNetworkCertificate asks the server for a device certificate of
// a Network policy. The certificate comes from the server's own CA or
// from the organisation's CA, as the policy says.
func (c *Client) IssueNetworkCertificate(ctx context.Context, policyID, name string, csrPEM []byte) (certPEM, chainPEM []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	resp, err := c.client.IssueNetworkCertificate(ctx, &pb.IssueNetworkCertificateRequest{
		ClientId: c.clientID, PolicyId: policyID, Certificate: name, CsrPem: csrPEM,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("IssueNetworkCertificate RPC failed: %w", err)
	}
	return resp.GetCertificatePem(), resp.GetChainPem(), nil
}

// RelayScep passes a SCEP message to the service a device certificate
// of a Network policy names and returns the answer.
func (c *Client) RelayScep(ctx context.Context, policyID, name, operation string, message []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	resp, err := c.client.RelayScep(ctx, &pb.RelayScepRequest{
		ClientId: c.clientID, PolicyId: policyID, Certificate: name, Operation: operation, Message: message,
	})
	if err != nil {
		return nil, fmt.Errorf("RelayScep RPC failed: %w", err)
	}
	return resp.GetBody(), nil
}

// RegisterWireguardPeer tells the server the public key the node made
// for a WireGuard connection and returns the addresses reserved for it.
func (c *Client) RegisterWireguardPeer(ctx context.Context, policyID, connection, publicKey string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := c.client.RegisterWireguardPeer(ctx, &pb.RegisterWireguardPeerRequest{
		ClientId: c.clientID, PolicyId: policyID, Connection: connection, PublicKey: publicKey,
	})
	if err != nil {
		return nil, fmt.Errorf("RegisterWireguardPeer RPC failed: %w", err)
	}
	return resp.GetAddresses(), nil
}
