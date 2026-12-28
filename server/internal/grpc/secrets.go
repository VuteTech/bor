// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package grpc

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/VuteTech/Bor/server/internal/models"
	"github.com/VuteTech/Bor/server/internal/policysecret"
	"github.com/VuteTech/Bor/server/internal/secrets"
	"github.com/VuteTech/Bor/server/internal/services"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// secretResolver is the secrets manager as the delivery of policies
// needs it (*secrets.Store implements it).
type secretResolver interface {
	ResolveForMember(ctx context.Context, id string, nodeGroupIDs []string) (secrets.Value, error)
}

// WithSecrets lets the server put the values of referenced secrets
// into the policies it delivers.
func (s *PolicyServer) WithSecrets(r secretResolver) *PolicyServer {
	s.secretStore = r
	return s
}

// policyHasSecretRefs reports whether the policy refers to secrets.
func policyHasSecretRefs(pol *pb.Policy) bool {
	return pol != nil && strings.Contains(pol.GetContent(), secrets.RefPrefix)
}

// nodeLookup resolves secrets for one node, each at most once.
func (s *PolicyServer) nodeLookup(ctx context.Context, node *models.Node) secrets.Lookup {
	cache := map[string]secrets.Value{}
	return func(id string) (secrets.Value, error) {
		if v, ok := cache[id]; ok {
			return v, nil
		}
		v, err := s.secretStore.ResolveForMember(ctx, id, node.NodeGroupIDs)
		if err != nil {
			return secrets.Value{}, err
		}
		cache[id] = v
		return v, nil
	}
}

// resolveSecrets replaces the references to secrets in a policy by
// their values, for one node. pol must be this node's own copy. A
// policy whose secrets cannot be resolved for the node is delivered
// without its content, so the agent reports it instead of applying
// half of it; the reference itself never reaches a node as a value.
func (s *PolicyServer) resolveSecrets(ctx context.Context, node *models.Node, pol *pb.Policy) {
	if !policyHasSecretRefs(pol) {
		return
	}
	withhold := func(err error) {
		// The error names the secret by id at most, never a value.
		nodeID := ""
		if node != nil {
			nodeID = node.ID
		}
		log.Printf("WARNING: policy %s is delivered to node %s without content: its secrets cannot be resolved: %v", pol.GetId(), nodeID, err)
		pol.TypedContent = nil
		pol.Content = ""
		if node != nil && errors.Is(err, secrets.ErrVaultUnavailable) {
			s.retrySecretsLater(node.NodeGroupIDs)
		}
	}
	if s.secretStore == nil || node == nil {
		withhold(secrets.ErrNotFound)
		return
	}
	lookup := s.nodeLookup(ctx, node)
	content, err := secrets.ResolveJSON(pol.GetContent(), lookup)
	if err != nil {
		withhold(err)
		return
	}
	// A reference passes the checks of the policy type in place of a
	// value. The values are known only now, so the checks run again:
	// a secret must not carry what the policy could not hold as text,
	// such as an address with a scheme that is not allowed. The reason
	// can quote the value and is therefore not logged.
	if verr := services.ValidatePolicyContentByType(pol.GetType(), content); verr != nil {
		withhold(errSecretValueRefused)
		return
	}
	// Typed content holds the same strings as fields.
	if tc := pol.ProtoReflect().WhichOneof(pol.ProtoReflect().Descriptor().Oneofs().ByName("typed_content")); tc != nil {
		if msg := pol.ProtoReflect().Get(tc).Message().Interface(); msg != nil {
			if err := secrets.ResolveMessage(msg, lookup); err != nil {
				withhold(err)
				return
			}
		}
	}
	pol.Content = content
}

// errSecretValueRefused says that a policy does not pass the checks of
// its type once its secrets are filled in.
var errSecretValueRefused = errors.New("with the values of its secrets the policy does not pass the checks of its type; " +
	"correct the value of the secret or the setting that refers to it")

// secretRetryDelay is how long after an outage of the external secret
// store the affected nodes are told to fetch their policies again.
var secretRetryDelay = 2 * time.Minute

// retrySecretsLater makes the nodes of the given groups fetch their
// policies again in a while: the external secret store did not answer,
// which passes. One retry is pending at a time.
func (s *PolicyServer) retrySecretsLater(groupIDs []string) {
	if s.hub == nil || len(groupIDs) == 0 {
		return
	}
	s.secretRetryMu.Lock()
	defer s.secretRetryMu.Unlock()
	if s.secretRetryGroups == nil {
		s.secretRetryGroups = map[string]bool{}
		time.AfterFunc(secretRetryDelay, func() {
			s.secretRetryMu.Lock()
			groups := make([]string, 0, len(s.secretRetryGroups))
			for g := range s.secretRetryGroups {
				groups = append(groups, g)
			}
			s.secretRetryGroups = nil
			s.secretRetryMu.Unlock()
			log.Printf("The external secret store did not answer earlier: %d node group(s) fetch their policies again", len(groups))
			s.hub.PublishResync(groups...)
		})
	}
	for _, g := range groupIDs {
		s.secretRetryGroups[g] = true
	}
}

// resolveNetworkSecrets resolves the references of a Network policy the
// server reads for a node's own request, such as a certificate.
func (s *PolicyServer) resolveNetworkSecrets(ctx context.Context, node *models.Node, pol *pb.NetworkPolicy) error {
	if s.secretStore == nil {
		return nil
	}
	return secrets.ResolveMessage(pol, s.nodeLookup(ctx, node))
}

// withoutSecrets removes every secret from a policy that leaves the
// server outside the policy stream. Those calls do not establish that
// the policy is bound to the caller, so they never carry a value.
func withoutSecrets(pol *pb.Policy) *pb.Policy {
	if nw := pol.GetNetworkPolicy(); nw != nil {
		policysecret.StripNetwork(nw)
	}
	if stripped, err := policysecret.StripContent(pol.GetType(), pol.GetContent()); err == nil {
		pol.Content = stripped
	} else {
		pol.Content = ""
	}
	if !policyHasSecretRefs(pol) {
		return pol
	}
	blank := func(string) (secrets.Value, error) { return secrets.Value{}, nil }
	if content, err := secrets.ResolveJSON(pol.GetContent(), blank); err == nil {
		pol.Content = content
	} else {
		pol.Content = ""
	}
	if tc := pol.ProtoReflect().WhichOneof(pol.ProtoReflect().Descriptor().Oneofs().ByName("typed_content")); tc != nil {
		if msg := pol.ProtoReflect().Get(tc).Message().Interface(); msg != nil {
			_ = secrets.ResolveMessage(msg, blank)
		}
	}
	return pol
}
