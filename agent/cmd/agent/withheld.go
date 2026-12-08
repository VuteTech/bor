// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

package main

import (
	"context"
	"log"
	"sync"

	"github.com/VuteTech/Bor/agent/internal/policyclient"
	pb "github.com/VuteTech/Bor/server/pkg/grpc/policy"
)

// A policy arrives without content when the server could not open the
// secrets it refers to for this node. Taking that for an empty policy
// would remove what the policy configured, so the agent keeps what it
// has instead:
//
//   - When it received the content of the policy earlier in this run,
//     it goes on applying that content.
//   - Otherwise (the agent was restarted since) it does not know what
//     the policy configured, and leaves the settings of the whole policy
//     type as they are until the content arrives or the policy is gone.
//
// Either way the policy is reported with an error.

const withheldMessage = "The server did not send the content of this policy: its secrets could not be opened for this node. "

const (
	withheldKeptMessage   = withheldMessage + "The content received earlier stays in force."
	withheldFrozenMessage = withheldMessage + "The settings of this policy type are left unchanged."
)

// heldPolicy is a policy that last arrived without content.
type heldPolicy struct {
	typ     string
	version int32
	// frozen is set when no earlier content is known.
	frozen bool
}

var withheldState = struct {
	mu sync.Mutex
	// good is the last content received for a policy, by id.
	good map[string]*policyclient.PolicyInfo
	held map[string]heldPolicy
	// seen are the policies of the snapshot being received.
	seen map[string]bool
}{good: map[string]*policyclient.PolicyInfo{}, held: map[string]heldPolicy{}, seen: map[string]bool{}}

// admitPolicy decides what to do with a policy the server sent. It
// returns the policy to apply, which is the earlier content when pi
// came without any, and false when the policy must not reach the cache
// of its type.
func admitPolicy(pi *policyclient.PolicyInfo, snapshot bool) (apply *policyclient.PolicyInfo, ok bool) {
	withheldState.mu.Lock()
	defer withheldState.mu.Unlock()
	if snapshot {
		withheldState.seen[pi.ID] = true
	}
	if !pi.Withheld {
		withheldState.good[pi.ID] = pi
		delete(withheldState.held, pi.ID)
		return pi, true
	}
	earlier, known := withheldState.good[pi.ID]
	withheldState.held[pi.ID] = heldPolicy{typ: pi.Type, version: pi.Version, frozen: !known}
	if known {
		log.Printf("Policy %q (%s) arrived without content: the server could not open its secrets for this node; the content received earlier stays in force", pi.Name, pi.Type)
		kept := *earlier
		kept.Priority = pi.Priority
		return &kept, true
	}
	if pi.Type == "Network" {
		// The Network type handles a policy without content itself.
		return pi, true
	}
	log.Printf("Policy %q (%s) arrived without content: the server could not open its secrets for this node; %s settings are left unchanged", pi.Name, pi.Type, pi.Type)
	return nil, false
}

// reportWithheld tells the server that the policy came without content.
func reportWithheld(ctx context.Context, client *policyclient.Client, pi *policyclient.PolicyInfo) {
	msg, _ := withheldReport(pi.ID)
	if err := client.ReportComplianceForVersion(ctx, pi.ID, pi.Version, pb.ComplianceStatus_COMPLIANCE_STATUS_ERROR, msg, nil); err != nil {
		log.Printf("Failed to report compliance for policy %q: %v", pi.Name, err)
	}
}

// withheldReport returns what to report for a policy that last arrived
// without content. Every compliance report for such a policy carries
// it, whatever the enforcement of the earlier content found.
func withheldReport(policyID string) (message string, withheld bool) {
	withheldState.mu.Lock()
	defer withheldState.mu.Unlock()
	h, ok := withheldState.held[policyID]
	switch {
	case !ok:
		return "", false
	case h.frozen:
		return withheldFrozenMessage, true
	}
	return withheldKeptMessage, true
}

// policyTypeFrozen reports whether the settings of a policy type must
// be left as they are: one of its policies came without content and
// the agent does not know what it configured.
func policyTypeFrozen(typ string) bool {
	withheldState.mu.Lock()
	defer withheldState.mu.Unlock()
	for _, h := range withheldState.held {
		if h.frozen && h.typ == typ {
			return true
		}
	}
	return false
}

// forgetPolicy drops what is known about a deleted policy. It returns
// the type whose settings were held back because of it, if any.
func forgetPolicy(id string) (thawed string) {
	withheldState.mu.Lock()
	defer withheldState.mu.Unlock()
	h, ok := withheldState.held[id]
	delete(withheldState.held, id)
	delete(withheldState.good, id)
	if ok && h.frozen {
		return h.typ
	}
	return ""
}

// snapshotReceived ends a snapshot: policies that were not part of it
// are no longer bound to this node.
func snapshotReceived() {
	withheldState.mu.Lock()
	defer withheldState.mu.Unlock()
	for id := range withheldState.good {
		if !withheldState.seen[id] {
			delete(withheldState.good, id)
		}
	}
	for id := range withheldState.held {
		if !withheldState.seen[id] {
			delete(withheldState.held, id)
		}
	}
	withheldState.seen = map[string]bool{}
}
