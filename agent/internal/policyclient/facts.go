// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package policyclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
	"google.golang.org/protobuf/proto"
)

// factsState remembers the fingerprint of the last section of each kind
// the server stored, so an unchanged section is sent without its body.
type factsState struct {
	mu   sync.Mutex
	sent map[string]string
}

// Kinds of node facts sections.
const (
	FactSystem         = "system"
	FactHardware       = "hardware"
	FactMac            = "mac"
	FactUpdates        = "updates"
	FactDiskEncryption = "disk_encryption"
	FactCrypto         = "crypto"
	FactNetwork        = "network"
	FactRemoteShell    = "remote_shell"
	FactRemoteDesktop  = "remote_desktop"
)

// FactKind returns the kind of a section from its body.
func FactKind(sec *pb.NodeFactSection) string {
	switch sec.GetBody().(type) {
	case *pb.NodeFactSection_System:
		return FactSystem
	case *pb.NodeFactSection_Hardware:
		return FactHardware
	case *pb.NodeFactSection_Mac:
		return FactMac
	case *pb.NodeFactSection_Updates:
		return FactUpdates
	case *pb.NodeFactSection_DiskEncryption:
		return FactDiskEncryption
	case *pb.NodeFactSection_Crypto:
		return FactCrypto
	case *pb.NodeFactSection_Network:
		return FactNetwork
	case *pb.NodeFactSection_RemoteShell:
		return FactRemoteShell
	case *pb.NodeFactSection_RemoteDesktop:
		return FactRemoteDesktop
	}
	return ""
}

// FactFingerprint is the SHA-256 of a section's body.
func FactFingerprint(sec *pb.NodeFactSection) (string, error) {
	body := &pb.NodeFactSection{Body: sec.GetBody()}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("fingerprint %s facts: %w", FactKind(sec), err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// ForgetSentFacts makes the next report of every kind carry its body,
// e.g. on a new policy stream.
func (c *Client) ForgetSentFacts() {
	c.facts.mu.Lock()
	defer c.facts.mu.Unlock()
	c.facts.sent = nil
}

// ReportFact sends one section, see ReportFacts.
func (c *Client) ReportFact(ctx context.Context, force bool, sec *pb.NodeFactSection) error {
	return c.ReportFacts(ctx, force, sec)
}

// ReportFacts sends sections of node facts in one ReportNodeFacts call.
// A section whose body has not changed since the server last stored it is
// sent as unchanged, without the body, unless force is set; when the
// server no longer holds it, the body is sent again.
func (c *Client) ReportFacts(ctx context.Context, force bool, sections ...*pb.NodeFactSection) error {
	full := map[string]*pb.NodeFactSection{}
	wire := make([]*pb.NodeFactSection, 0, len(sections))
	c.facts.mu.Lock()
	for _, sec := range sections {
		kind := FactKind(sec)
		sha, err := FactFingerprint(sec)
		if err != nil {
			c.facts.mu.Unlock()
			return err
		}
		sec.Kind, sec.Sha256 = kind, sha
		full[kind] = sec
		if !force && c.facts.sent[kind] == sha {
			wire = append(wire, &pb.NodeFactSection{Kind: kind, Sha256: sha, Unchanged: true})
			continue
		}
		wire = append(wire, sec)
	}
	c.facts.mu.Unlock()

	results, err := c.sendFacts(ctx, wire)
	if err != nil {
		return err
	}
	var resend []*pb.NodeFactSection
	var errs []string
	for _, r := range results {
		sec := full[r.GetKind()]
		if sec == nil {
			continue
		}
		switch {
		case r.GetResend():
			resend = append(resend, sec)
		case r.GetError() != "":
			errs = append(errs, r.GetKind()+": "+r.GetError())
			c.setSent(r.GetKind(), "")
		default:
			c.setSent(r.GetKind(), sec.GetSha256())
		}
	}
	if len(resend) > 0 {
		again, err := c.sendFacts(ctx, resend)
		if err != nil {
			return err
		}
		for _, r := range again {
			if r.GetError() != "" {
				errs = append(errs, r.GetKind()+": "+r.GetError())
				continue
			}
			if sec := full[r.GetKind()]; sec != nil {
				c.setSent(r.GetKind(), sec.GetSha256())
			}
		}
	}
	if len(errs) > 0 {
		return errors.New("node facts not stored: " + strings.Join(errs, "; "))
	}
	return nil
}

func (c *Client) sendFacts(ctx context.Context, sections []*pb.NodeFactSection) ([]*pb.NodeFactResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	resp, err := c.client.ReportNodeFacts(ctx, &pb.ReportNodeFactsRequest{ClientId: c.clientID, Sections: sections})
	if err != nil {
		return nil, fmt.Errorf("ReportNodeFacts RPC failed: %w", err)
	}
	return resp.GetResults(), nil
}

func (c *Client) setSent(kind, sha string) {
	c.facts.mu.Lock()
	defer c.facts.mu.Unlock()
	if c.facts.sent == nil {
		c.facts.sent = map[string]string{}
	}
	if sha == "" {
		delete(c.facts.sent, kind)
		return
	}
	c.facts.sent[kind] = sha
}
